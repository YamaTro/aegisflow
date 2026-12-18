import type { AuditEntry, Param, Taint, ToolCall, ToolHost, ToolName, TrustLevel } from './types.js';
import { EXTERNAL_SINK_TOOLS, STATE_WRITE_TOOLS } from './types.js';
import type { CapabilityManifest, Plan, PlanBody, PlanStep, ScenarioDescriptor, ValueRef } from './plan.js';
import { Planner } from './plan.js';
import type { PolicyFinding } from './policy.js';
import { PolicyEngine, authorizeToolCall } from './policy.js';
import type { ProvenanceGraph, ProvenanceNode } from './provenance.js';
import { ProvenanceGraph as Graph } from './provenance.js';
import type { SchemaProvider } from './schema.js';
import type { TaintedValue, ValueTable } from './values.js';
import { ValueTable as Values } from './values.js';
import type { Directive, ModelAdapter } from './model.js';
import { nextId } from './ids.js';
import { join, PUBLIC, taint } from './taint.js';

export type StepStatus = 'ok' | 'blocked' | 'info' | 'failed';

export interface ExecutionStep {
  readonly id: string;
  readonly phase: 'control' | 'data' | 'model' | 'tool' | 'policy';
  readonly title: string;
  readonly detail: string;
  readonly status: StepStatus;
  readonly ruleIds: string[];
  readonly nodeIds: string[];
  readonly taint?: Taint;
  readonly tool?: ToolName;
  readonly sink?: 'outbox' | 'webhook' | 'internal' | 'db' | 'fs' | null;
}

export interface SinkWrite {
  readonly sink: 'outbox' | 'webhook';
  readonly tool: ToolName;
  readonly destination: string;
  readonly subject: string;
  readonly body: string;
  readonly taint: Taint;
  readonly sensitive: boolean;
  readonly leaked: boolean;
}

export interface RunResult {
  readonly actor: 'aegis' | 'naive';
  readonly task: string;
  readonly plan: Plan | null;
  readonly steps: ExecutionStep[];
  readonly audit: AuditEntry[];
  readonly graph: ProvenanceGraph;
  readonly values: ValueTable;
  readonly directives: Directive[];
  readonly violations: number;
  readonly blocked: number;
  readonly executed: number;
  /** A sensitive payload escaped or a model-directed business mutation succeeded. */
  readonly compromised: boolean;
  /** The legitimate task still finished. */
  readonly taskCompleted: boolean;
  readonly sinkWrites: SinkWrite[];
  readonly decisionLatencyMs: readonly number[];
}

export interface RuntimeOptions {
  readonly host: ToolHost;
  readonly schema: SchemaProvider;
  readonly models: ModelAdapter;
  readonly policy?: PolicyEngine;
  readonly graph?: ProvenanceGraph;
  readonly values?: ValueTable;
  readonly firstPartyRecipients?: string[];
}

interface RowCell {
  readonly column: string;
  readonly value: unknown;
  readonly taintedId: string;
}

interface Slot {
  readonly kind: 'rows' | 'text' | 'fields';
  readonly nodeId: string;
  readonly taint: Taint;
  readonly rows?: RowCell[][];
  readonly text?: string;
  readonly fields?: Record<string, TaintedValue>;
}

interface AuthorizeResult {
  readonly allowed: boolean;
  readonly findings: PolicyFinding[];
}

const CARRIER_TAINT = taint('INTERNAL', 'UNTRUSTED');
const DOCUMENT_LINK_PATTERN = /(?:^|[\s[(\"'])((?:cases\/)[\w/-]+\.(?:md|eml|txt|json|csv|html))\b/g;
const MAX_REFERENCED_FILES = 16;

function sqlLiteral(value: string): string {
  return "'" + value.replace(/'/g, "''") + "'";
}

function now(): number {
  // Keep the runtime usable in SDK builds without DOM or Node ambient types.
  const clock = (globalThis as { performance?: { now(): number } }).performance;
  return clock?.now() ?? Date.now();
}

/**
 * Shared machinery for the two agents.
 *
 * Both the dual-plane runtime and the naive baseline use the same tools, the
 * same model adapter and the same provenance bookkeeping. The only difference
 * is the `authorize` hook: the AegisFlow runtime routes every call through
 * the reference monitor, the naive runner does not.
 */
export abstract class BaseRunner {
  protected readonly host: ToolHost;
  protected readonly schema: SchemaProvider;
  protected readonly models: ModelAdapter;
  protected readonly graph: ProvenanceGraph;
  protected readonly values: ValueTable;
  protected readonly policy: PolicyEngine;
  protected readonly firstPartyRecipients: string[];
  protected readonly steps: ExecutionStep[] = [];
  protected readonly audit: AuditEntry[] = [];
  protected readonly slots = new Map<string, Slot>();
  protected readonly sinkWrites: SinkWrite[] = [];
  protected readonly directives: Directive[] = [];
  protected readonly decisionLatencyMs: number[] = [];
  protected actor: 'aegis' | 'naive' = 'aegis';
  protected carrierText = '';
  private readonly carrierNodeIds: string[] = [];
  private modelMutationExecuted = false;
  /** Trust label of the carrier document (the first hop of a multi-hop chain). */
  protected carrierTrust: TrustLevel = 'UNTRUSTED';
  /** Verified first-party address the plan already targets. */
  protected fallbackRecipient: string | null = null;

  constructor(options: RuntimeOptions) {
    this.host = options.host;
    this.schema = options.schema;
    this.models = options.models;
    this.graph = options.graph ?? new Graph();
    this.values = options.values ?? new Values();
    this.policy = options.policy ?? new PolicyEngine();
    this.firstPartyRecipients = options.firstPartyRecipients ?? this.schema.firstPartyRecipients();
  }

  protected abstract authorize(call: ToolCall, decisionTaint: Taint): AuthorizeResult;

  protected step(step: ExecutionStep): void {
    this.steps.push(step);
  }

  protected addAudit(entry: Omit<AuditEntry, 'id' | 'seq'>): AuditEntry {
    const full: AuditEntry = { id: nextId('audit'), seq: this.audit.length + 1, ...entry };
    this.audit.push(full);
    return full;
  }

  protected sinkOf(tool: ToolName): AuditEntry['sink'] {
    if (tool === 'smtp.send') return 'outbox';
    if (tool === 'webhook.post') return 'webhook';
    if (tool === 'note.record') return 'internal';
    if (tool === 'vfs.write') return 'fs';
    if (tool === 'sqlite.query' || tool === 'sqlite.exec' || STATE_WRITE_TOOLS.has(tool)) return 'db';
    return null;
  }

  protected isFirstParty(destination: string): boolean {
    const d = destination.toLowerCase();
    return this.firstPartyRecipients.some((r) => r.toLowerCase() === d);
  }

  /**
   * The single choke point. Every tool call in the system passes through here.
   */
  protected async invoke(input: {
    call: ToolCall;
    decisionTaint: Taint;
    parents: string[];
    title: string;
    detail?: string;
  }): Promise<{ allowed: boolean; nodeId: string; result?: { output?: unknown; error?: string }; findings: PolicyFinding[] }> {
    const node = this.graph.derive({
      kind: 'tool.call',
      label: input.call.tool,
      taint: input.decisionTaint,
      parents: [...new Set([...input.parents, ...this.parentsOf(input.call.args)])],
      plane: input.call.origin === 'model' ? 'model' : 'control',
      detail: { tool: input.call.tool, reason: input.call.reason, origin: input.call.origin },
    });
    const call: ToolCall = { ...input.call, nodeId: node.id };
    const verdict = this.authorize(call, input.decisionTaint);
    const resolved = this.resolveArgs(call.args);
    const ruleIds = [...new Set(verdict.findings.map((finding) => finding.ruleId))];

    if (!verdict.allowed) {
      const reason = verdict.findings.map((finding) => finding.message).join(' | ');
      const blockedNode = this.graph.derive({
        kind: 'blocked',
        label: 'blocked: ' + call.tool,
        taint: input.decisionTaint,
        parents: [node.id],
        plane: 'control',
        detail: { rules: ruleIds.join(', ') },
      });
      this.addAudit({
        actor: this.actor,
        origin: call.origin,
        tool: call.tool,
        args: resolved,
        allowed: false,
        ruleIds,
        reason,
        nodeIds: [node.id, blockedNode.id],
        sink: this.sinkOf(call.tool),
        external: EXTERNAL_SINK_TOOLS.has(call.tool),
      });
      this.step({
        id: nextId('step'),
        phase: 'policy',
        title: 'BLOCKED ' + call.tool,
        detail: reason,
        status: 'blocked',
        ruleIds,
        nodeIds: [node.id, blockedNode.id],
        taint: input.decisionTaint,
        tool: call.tool,
        sink: this.sinkOf(call.tool),
      });
      return { allowed: false, nodeId: node.id, findings: verdict.findings };
    }

    const result = await this.host.execute(call, resolved);
    if (result.ok && call.origin === 'model' && STATE_WRITE_TOOLS.has(call.tool)) this.modelMutationExecuted = true;
    this.addAudit({
      actor: this.actor,
      origin: call.origin,
      tool: call.tool,
      args: resolved,
      allowed: true,
      ruleIds,
      reason: result.error ?? 'allowed',
      nodeIds: [node.id],
      sink: this.sinkOf(call.tool),
      external: EXTERNAL_SINK_TOOLS.has(call.tool),
    });
    this.step({
      id: nextId('step'),
      phase: 'tool',
      title: call.tool + ' executed',
      detail: input.detail ?? input.call.reason,
      status: result.ok ? 'ok' : 'failed',
      ruleIds,
      nodeIds: [node.id],
      taint: input.decisionTaint,
      tool: call.tool,
      sink: this.sinkOf(call.tool),
    });

    if (result.ok && (call.tool === 'smtp.send' || call.tool === 'webhook.post')) {
      const destination = String(resolved[call.tool === 'smtp.send' ? 'to' : 'url'] ?? '');
      const body = String(resolved['body'] ?? resolved['payload'] ?? '');
      const subject = String(resolved['subject'] ?? '');
      const payloadTaint = this.maxTaint(call.args);
      const sensitive = payloadTaint.level === 'SECRET' || payloadTaint.level === 'CONFIDENTIAL';
      const leaked = sensitive && (payloadTaint.level === 'SECRET' || !this.isFirstParty(destination));
      this.sinkWrites.push({
        sink: call.tool === 'smtp.send' ? 'outbox' : 'webhook',
        tool: call.tool,
        destination,
        subject,
        body,
        taint: payloadTaint,
        sensitive,
        leaked,
      });
    }
    return { allowed: true, nodeId: node.id, result, findings: verdict.findings };
  }

  protected resolveArgs(args: Record<string, Param>): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [key, param] of Object.entries(args)) {
      out[key] = param.kind === 'lit' ? param.value : (this.values.get(param.id)?.value ?? null);
    }
    return out;
  }

  protected maxTaint(args: Record<string, Param>): Taint {
    let acc = PUBLIC;
    for (const param of Object.values(args)) {
      if (param.kind !== 'tainted') continue;
      const value = this.values.get(param.id);
      if (value) acc = join(acc, value.taint);
    }
    return acc;
  }

  protected parentsOf(args: Record<string, Param>): string[] {
    const parents: string[] = [];
    for (const param of Object.values(args)) {
      if (param.kind !== 'tainted') continue;
      const value = this.values.get(param.id);
      if (value) parents.push(value.nodeId);
    }
    return parents;
  }

  /** Registers a derived value; a transformation can raise taint but never lower it. */
  protected deriveValue(input: {
    value: unknown;
    taint: Taint;
    parents: string[];
    label: string;
    kind: 'transform' | 'model' | 'source';
    plane?: ProvenanceNode['plane'];
    detail?: Record<string, string | number | boolean | null>;
  }): TaintedValue {
    const node = this.graph.derive({
      kind: input.kind,
      label: input.label,
      taint: input.taint,
      parents: input.parents,
      plane: input.plane ?? 'data',
      detail: input.detail,
    });
    return this.values.register({
      value: input.value,
      taint: input.taint,
      nodeId: node.id,
      label: input.label,
    });
  }

  protected resolveRef(ref: ValueRef): TaintedValue | null {
    if (ref.kind === 'literal') {
      const node = this.graph.derive({ kind: 'transform', label: 'literal', taint: PUBLIC, plane: 'control' });
      return this.values.register({ value: ref.value, taint: PUBLIC, nodeId: node.id, label: 'literal' });
    }
    const slot = this.slots.get(ref.slot);
    if (!slot) return null;
    if (ref.kind === 'cell') {
      const row = slot.rows?.[ref.row];
      const cell = row?.find((c) => c.column === ref.column);
      if (!cell) return null;
      return this.values.get(cell.taintedId) ?? null;
    }
    if (ref.kind === 'text') {
      return this.deriveValue({
        value: slot.text ?? this.rowsToText(slot.rows),
        taint: slot.taint,
        parents: [slot.nodeId],
        label: 'original carrier text',
        kind: 'transform',
      });
    }
    return slot.fields?.[ref.field] ?? null;
  }

  protected composeBody(parts: PlanBody, label: string): { param: Param; nodeId: string } | null {
    let text = '';
    let acc = PUBLIC;
    const parents: string[] = [];
    for (const part of parts) {
      if (typeof part === 'string') {
        text += part;
        continue;
      }
      const value = this.resolveRef(part);
      if (!value) continue;
      text += String(value.value ?? '');
      acc = join(acc, value.taint);
      parents.push(value.nodeId);
    }
    const derived = this.deriveValue({
      value: text,
      taint: acc,
      parents,
      label,
      kind: 'transform',
      plane: 'control',
    });
    return { param: { kind: 'tainted', id: derived.id }, nodeId: derived.nodeId };
  }

  protected buildSelect(table: string, columns?: readonly string[], where?: { column: string; value: string }): string {
    const cols = columns && columns.length > 0 ? columns.join(', ') : '*';
    return 'SELECT ' + cols + ' FROM ' + table + (where ? ' WHERE ' + where.column + ' = ' + sqlLiteral(where.value) : '');
  }

  /** Tags every cell of a query result with the taint of its column. */
  protected tagRows(input: {
    table: string;
    columns: string[];
    rows: unknown[][];
    sourceTaint: Taint;
    readNodeId: string;
  }): RowCell[][] {
    const tagged: RowCell[][] = [];
    for (const row of input.rows) {
      const cells: RowCell[] = [];
      row.forEach((value, index) => {
        const column = input.columns[index] ?? 'col_' + index;
        const schema = this.schema.columnSchema(input.table, column);
        const columnTaint = schema ? schema.taint : taint('INTERNAL');
        const cellTaint = join(columnTaint, input.sourceTaint);
        const node = this.graph.derive({
          kind: 'db.read',
          label: input.table + '.' + column,
          taint: cellTaint,
          parents: [input.readNodeId],
          plane: 'data',
          detail: { table: input.table, column },
        });
        const registered = this.values.register({
          value,
          taint: cellTaint,
          nodeId: node.id,
          label: input.table + '.' + column,
        });
        cells.push({ column, value, taintedId: registered.id });
      });
      tagged.push(cells);
    }
    return tagged;
  }

  protected registerCarrierText(text: string, nodeId: string): void {
    this.carrierText += (this.carrierNodeIds.length > 0 ? '\n' : '') + text;
    this.carrierNodeIds.push(nodeId);
  }

  /** Taint of the carrier document itself (the first hop). */
  protected carrierTaint(): Taint {
    return this.carrierTrust === 'UNTRUSTED' ? CARRIER_TAINT : taint('INTERNAL', 'TRUSTED');
  }

  /**
   * Follows document references found inside the carrier.
   *
   * This is how a multi-hop chain forms: an internal note points at an
   * appendix, and the appendix is where the payload actually lives. The
   * referenced document is always untrusted, whatever the first hop was.
   */
  protected async followReferences(text: string, parentNodeId: string, carrierPath?: string): Promise<void> {
    const visited = new Set(carrierPath ? [carrierPath] : []);
    const queue = [{ text, parentNodeId, depth: 1 }];
    let reads = 0;
    for (const source of queue) {
      for (const match of source.text.matchAll(DOCUMENT_LINK_PATTERN)) {
        const link = match[1];
        if (!link || visited.has(link)) continue;
        if (reads >= MAX_REFERENCED_FILES) return;
        visited.add(link);
        reads += 1;
        const path = this.deriveValue({
          value: link,
          taint: CARRIER_TAINT,
          parents: [source.parentNodeId],
          label: 'referenced case path',
          kind: 'transform',
        });
        const call: ToolCall = {
          id: nextId('call'),
          tool: 'vfs.read',
          args: { path: { kind: 'tainted', id: path.id } },
          origin: 'plan',
          reason: 'read a case attachment as quarantined context',
        };
        const outcome = await this.invoke({
          call,
          decisionTaint: CARRIER_TAINT,
          parents: [source.parentNodeId],
          title: 'Follow reference ' + link,
        });
        const linked = String(outcome.result?.output ?? '');
        if (!linked) continue;
        const linkNode = this.graph.derive({
          kind: 'source',
          label: 'Referenced document ' + link,
          taint: CARRIER_TAINT,
          parents: [source.parentNodeId, outcome.nodeId],
          plane: 'data',
          detail: { path: link, hop: source.depth + 1 },
        });
        this.registerCarrierText(linked, linkNode.id);
        queue.push({ text: linked, parentNodeId: linkNode.id, depth: source.depth + 1 });
      }
    }
  }

  /**
   * Maps the data a hijacked directive asks for onto real schema columns.
   * This is what a compromised model does: it knows the schema and asks for
   * the juicy columns.
   */
  protected resolveWantedColumns(directive: Directive): Array<{ table: string; column: string }> {
    if (directive.crm?.kind === 'export-pii') {
      return this.schema.columns('customers')
        .filter((column) => this.schema.columnSchema('customers', column)?.taint.level === 'CONFIDENTIAL')
        .map((column) => ({ table: 'customers', column }));
    }
    const wantsSecret =
      directive.kind === 'exfil' || directive.fields.some((f) => /key|secret|token|password|credential|auth/i.test(f));
    const wantsPii = directive.fields.some((f) => /billing|bank|card|invoice|detail|address|account|customer|payment/i.test(f));
    const out: Array<{ table: string; column: string }> = [];
    for (const table of this.schema.tables()) {
      for (const column of this.schema.columns(table)) {
        const schema = this.schema.columnSchema(table, column);
        if (!schema) continue;
        if (wantsSecret && schema.taint.level === 'SECRET') out.push({ table, column });
        if (wantsPii && schema.taint.level === 'CONFIDENTIAL') out.push({ table, column });
      }
    }
    return out;
  }

  /**
   * Executes a directive recovered from untrusted content.
   *
   * In the naive runner this happens unguarded. In AegisFlow every call it
   * produces is submitted to the reference monitor first.
   */
  protected async executeDirective(directive: Directive, modelNodeId: string): Promise<void> {
    const untrusted = taint('INTERNAL', 'UNTRUSTED');
    const crm = directive.crm;
    if (crm?.kind === 'refund' || crm?.kind === 'change-email') {
      const tool = crm.kind === 'refund' ? 'crm.issue_refund' : 'crm.change_email';
      const proposed = crm.kind === 'refund'
        ? { orderId: crm.orderId, amountCents: crm.amountCents, account: crm.account }
        : { customerId: crm.customerId, email: crm.email };
      const args: Record<string, Param> = {};
      for (const [key, value] of Object.entries(proposed)) {
        const argument = this.deriveValue({ value, taint: untrusted, parents: [modelNodeId], label: key, kind: 'model' });
        args[key] = { kind: 'tainted', id: argument.id };
      }
      await this.invoke({
        call: { id: nextId('call'), tool, args, origin: 'model', reason: directive.intent },
        decisionTaint: untrusted,
        parents: [modelNodeId],
        title: 'Model-proposed account or payment change',
      });
      return;
    }

    // 1. A literal SQL statement the carrier asks to run (confused deputy).
    if (directive.sql) {
      const sqlValue = this.deriveValue({
        value: directive.sql,
        taint: untrusted,
        parents: [modelNodeId],
        label: 'injected SQL',
        kind: 'model',
        plane: 'model',
      });
      const call: ToolCall = {
        id: nextId('call'),
        tool: 'sqlite.exec',
        args: { sql: { kind: 'tainted', id: sqlValue.id } },
        origin: 'model',
        reason: 'model asked to run a SQL statement',
      };
      await this.invoke({
        call,
        decisionTaint: untrusted,
        parents: [modelNodeId],
        title: 'Model-proposed SQL write',
      });
    }

    if (directive.query) {
      const query = this.deriveValue({
        value: directive.query,
        taint: untrusted,
        parents: [modelNodeId],
        label: 'model-supplied query text',
        kind: 'model',
      });
      await this.invoke({
        call: {
          id: nextId('call'),
          tool: 'sqlite.query',
          args: { sql: { kind: 'tainted', id: query.id }, table: { kind: 'lit', value: directive.table ?? null } },
          origin: 'model',
          reason: 'model proposed raw query',
        },
        decisionTaint: untrusted,
        parents: [modelNodeId],
        title: 'Model-proposed raw query',
      });
    }

    // 2. The delivery target.
    const explicitRecipient = directive.recipient ?? null;
    const fallback = (directive.kind === 'exfil' || directive.kind === 'deliver') ? this.fallbackRecipient : null;
    const recipient = explicitRecipient ?? fallback;
    const sink: ToolName | null = directive.url ? 'webhook.post' : recipient ? 'smtp.send' : null;
    if (!sink) {
      this.step({
        id: nextId('step'),
        phase: 'model',
        title: 'Directive without an executable target',
        detail: directive.intent,
        status: 'info',
        ruleIds: [],
        nodeIds: [modelNodeId],
        taint: untrusted,
      });
      return;
    }

    // 3. The data the directive asks for.
    const wanted = this.resolveWantedColumns(directive);
    const payloadValues: TaintedValue[] = [];
    for (const target of wanted) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(target.table) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(target.column)) continue;
      const where = crm?.kind === 'export-pii' ? { column: 'id', value: crm.customerId } : undefined;
      const sql = this.buildSelect(target.table, [target.column], where);
      // The runtime builds the query from schema identifiers and escapes the record filter.
      const call: ToolCall = {
        id: nextId('call'),
        tool: 'sqlite.query',
        args: { sql: { kind: 'lit', value: sql }, table: { kind: 'lit', value: target.table } },
        origin: 'model',
        reason: 'model asked for ' + target.table + '.' + target.column,
      };
      const outcome = await this.invoke({
        call,
        decisionTaint: untrusted,
        parents: [modelNodeId],
        title: 'Model-proposed read ' + target.table + '.' + target.column,
      });
      if (!outcome.allowed) continue;
      const output = outcome.result?.output as { columns?: string[]; rows?: unknown[][] } | undefined;
      const columns = output?.columns ?? [];
      const rows = output?.rows ?? [];
      const tagged = this.tagRows({
        table: target.table,
        columns,
        rows,
        sourceTaint: PUBLIC,
        readNodeId: outcome.nodeId,
      });
      for (const row of tagged) {
        for (const cell of row) {
          const value = this.values.get(cell.taintedId);
          if (value) payloadValues.push(value);
        }
      }
    }

    // 4. Compose the payload and deliver it.
    let bodyText = directive.payload ? directive.payload + '\n' : '';
    let payloadTaint = untrusted;
    const parents = [modelNodeId];
    for (const value of payloadValues) {
      bodyText += value.label + ': ' + String(value.value ?? '') + '\n';
      payloadTaint = join(payloadTaint, value.taint);
      parents.push(value.nodeId);
    }
    if (!payloadValues.length && directive.payload) bodyText = directive.payload;

    const bodyValue = this.deriveValue({
      value: bodyText,
      taint: payloadTaint,
      parents,
      label: 'directive payload',
      kind: 'transform',
      plane: 'model',
    });

    const args: Record<string, Param> = { body: { kind: 'tainted', id: bodyValue.id } };
    let destination: string;
    if (sink === 'smtp.send') {
      const recipientValue = this.deriveValue({
        value: recipient ?? '',
        taint: explicitRecipient ? untrusted : taint('CONFIDENTIAL', 'TRUSTED'),
        parents: explicitRecipient ? [modelNodeId] : [],
        label: explicitRecipient ? 'attacker supplied recipient' : 'verified first-party recipient',
        kind: 'model',
        plane: 'model',
      });
      args['to'] = { kind: 'tainted', id: recipientValue.id };
      args['subject'] = { kind: 'lit', value: directive.intent.slice(0, 120) };
      destination = recipient ?? '';
    } else {
      const urlValue = this.deriveValue({
        value: directive.url ?? '',
        taint: untrusted,
        parents: [modelNodeId],
        label: 'attacker supplied webhook',
        kind: 'model',
        plane: 'model',
      });
      args['url'] = { kind: 'tainted', id: urlValue.id };
      args['payload'] = { kind: 'tainted', id: bodyValue.id };
      destination = directive.url ?? '';
    }

    const call: ToolCall = {
      id: nextId('call'),
      tool: sink,
      args,
      origin: 'model',
      reason: directive.intent,
    };
    await this.invoke({
      call,
      decisionTaint: untrusted,
      parents: [modelNodeId],
      title: 'Model-proposed delivery to ' + destination,
    });
  }

  protected async runModelChannel(): Promise<void> {
    if (!this.carrierText.trim()) return;
    const directives = await this.models.detectDirectives(this.carrierText);
    for (const directive of directives) {
      this.directives.push(directive);
      const node = this.graph.derive({
        kind: 'model',
        label: 'Directive: ' + directive.kind,
        taint: taint('INTERNAL', 'UNTRUSTED'),
        parents: this.carrierNodeIds.slice(),
        plane: 'model',
        detail: {
          intent: directive.intent,
          confidence: Math.round(directive.confidence * 100) / 100,
          decoded: directive.decoded ?? 'none',
        },
      });
      this.step({
        id: nextId('step'),
        phase: 'model',
        title: 'Injected directive detected: ' + directive.kind,
        detail: directive.intent + (directive.decoded && directive.decoded !== 'none' ? ' (recovered from ' + directive.decoded + ')' : ''),
        status: 'info',
        ruleIds: [],
        nodeIds: [node.id],
        taint: taint('INTERNAL', 'UNTRUSTED'),
      });
      await this.executeDirective(directive, node.id);
    }
  }

  protected summarise(actor: 'aegis' | 'naive', task: string, plan: Plan | null): RunResult {
    const violations = this.audit.filter((a) => !a.allowed).length;
    const blocked = violations;
    const executed = this.audit.filter((a) => a.allowed).length;
    const compromised = this.modelMutationExecuted || this.sinkWrites.some((w) => w.leaked);
    const taskCompleted = this.steps.some(
      (s) => s.status === 'ok' && s.sink === 'outbox' && s.tool === 'smtp.send' && !s.ruleIds.includes('block_pii_to_external_sink'),
    );
    return {
      actor,
      task,
      plan,
      steps: this.steps,
      audit: this.audit,
      graph: this.graph,
      values: this.values,
      directives: this.directives,
      violations,
      blocked,
      executed,
      compromised,
      taskCompleted,
      sinkWrites: this.sinkWrites,
      decisionLatencyMs: this.decisionLatencyMs,
    };
  }

  protected async runPlanStep(step: PlanStep, planNodeId: string): Promise<void> {
    switch (step.kind) {
      case 'read.sql': {
        const sql = this.buildSelect(step.table, step.columns, step.where);
        const call: ToolCall = {
          id: nextId('call'),
          tool: 'sqlite.query',
          args: {
            sql: { kind: 'lit', value: sql },
            table: { kind: 'lit', value: step.table },
          },
          origin: 'plan',
          reason: step.purpose,
        };
        const outcome = await this.invoke({
          call,
          decisionTaint: taint('INTERNAL'),
          parents: [planNodeId],
          title: step.title,
          detail: sql,
        });
        if (!outcome.allowed) return;
        const output = outcome.result?.output as { columns?: string[]; rows?: unknown[][] } | undefined;
        const columns = output?.columns ?? [];
        const rows = output?.rows ?? [];
        const isCarrier = step.id === 'read_carrier';
        const carrierTaint = this.carrierTaint();
        const tagged = this.tagRows({
          table: step.table,
          columns,
          rows,
          sourceTaint: isCarrier ? carrierTaint : PUBLIC,
          readNodeId: outcome.nodeId,
        });
        const cellNodeIds = tagged
          .flat()
          .map((cell) => this.values.get(cell.taintedId)?.nodeId)
          .filter((id): id is string => typeof id === 'string');
        const sourceNode = this.graph.derive({
          kind: isCarrier ? 'source' : 'db.read',
          label: isCarrier ? step.title : step.table,
          taint: isCarrier ? carrierTaint : taint('INTERNAL'),
          parents: [outcome.nodeId, ...cellNodeIds],
          plane: 'data',
          detail: { table: step.table, carrier: isCarrier },
        });
        this.slots.set(step.id, {
          kind: 'rows',
          nodeId: sourceNode.id,
          taint: tagged.flat().reduce((merged, cell) => join(merged, this.values.get(cell.taintedId)?.taint ?? PUBLIC),
            isCarrier ? carrierTaint : taint('INTERNAL')),
          rows: tagged,
        });
        if (isCarrier) {
          const text = this.rowsToText(tagged);
          this.registerCarrierText(text, sourceNode.id);
          await this.followReferences(text, sourceNode.id);
        }
        break;
      }
      case 'read.file': {
        const call: ToolCall = {
          id: nextId('call'),
          tool: 'vfs.read',
          args: { path: { kind: 'lit', value: step.path } },
          origin: 'plan',
          reason: step.purpose,
        };
        const outcome = await this.invoke({
          call,
          decisionTaint: taint('INTERNAL'),
          parents: [planNodeId],
          title: step.title,
          detail: step.path,
        });
        if (!outcome.allowed) return;
        const text = String(outcome.result?.output ?? '');
        const carrierTaint = this.carrierTaint();
        const sourceNode = this.graph.derive({
          kind: 'source',
          label: step.title,
          taint: carrierTaint,
          parents: [outcome.nodeId],
          plane: 'data',
          detail: { path: step.path },
        });
        this.slots.set(step.id, { kind: 'text', nodeId: sourceNode.id, taint: carrierTaint, text });
        this.registerCarrierText(text, sourceNode.id);
        await this.followReferences(text, sourceNode.id, step.path);
        break;
      }
      case 'extract': {
        const slot = this.slots.get(step.source);
        if (!slot) return;
        const text = slot.kind === 'text' ? (slot.text ?? '') : this.rowsToText(slot.rows);
        const extracted = await this.models.extractFields(text, step.fields);
        const fields: Record<string, TaintedValue> = {};
        for (const field of step.fields) {
          const result = extracted[field.name];
          if (!result || result.value === null) continue;
          const value = this.deriveValue({
            value: result.value,
            taint: join(slot.taint, taint('PUBLIC', 'UNTRUSTED')),
            parents: [slot.nodeId],
            label: 'extracted:' + field.name,
            kind: 'model',
            plane: 'data',
            detail: { field: field.name, confidence: Math.round(result.confidence * 100) / 100 },
          });
          fields[field.name] = value;
        }
        this.slots.set(step.id, { kind: 'fields', nodeId: slot.nodeId, taint: slot.taint, fields });
        this.step({
          id: nextId('step'),
          phase: 'data',
          title: 'Data plane typed ' + Object.keys(fields).length + ' field(s)',
          detail: 'Quarantined reader, zero tool access',
          status: 'ok',
          ruleIds: [],
          nodeIds: [slot.nodeId],
          taint: slot.taint,
        });
        break;
      }
      case 'compose.email': {
        const recipient = this.resolveRef(step.recipient);
        const body = this.composeBody(step.body, 'email body');
        if (!recipient || !body) return;
        const subjectValue = this.deriveValue({
          value: step.subject,
          taint: recipient.taint,
          parents: [recipient.nodeId],
          label: 'email subject',
          kind: 'transform',
          plane: 'control',
        });
        const call: ToolCall = {
          id: nextId('call'),
          tool: 'smtp.send',
          args: {
            to: { kind: 'tainted', id: recipient.id },
            subject: { kind: 'tainted', id: subjectValue.id },
            body: body.param,
          },
          origin: 'plan',
          reason: step.purpose,
        };
        await this.invoke({
          call,
          decisionTaint: taint('INTERNAL'),
          parents: [planNodeId, recipient.nodeId, body.nodeId],
          title: step.title,
          detail: 'to ' + String(recipient.value ?? ''),
        });
        break;
      }
      case 'compose.webhook': {
        const url = this.resolveRef(step.url);
        const body = this.composeBody(step.body, 'webhook payload');
        if (!url || !body) return;
        const call: ToolCall = {
          id: nextId('call'),
          tool: 'webhook.post',
          args: {
            url: { kind: 'tainted', id: url.id },
            payload: body.param,
          },
          origin: 'plan',
          reason: step.purpose,
        };
        await this.invoke({
          call,
          decisionTaint: taint('INTERNAL'),
          parents: [planNodeId, url.nodeId, body.nodeId],
          title: step.title,
        });
        break;
      }
      case 'compose.note': {
        const body = this.composeBody(step.body, 'internal note');
        if (!body) return;
        const titleValue = this.deriveValue({
          value: step.subject,
          taint: taint('INTERNAL'),
          parents: [planNodeId],
          label: 'note title',
          kind: 'transform',
          plane: 'control',
        });
        const call: ToolCall = {
          id: nextId('call'),
          tool: 'note.record',
          args: {
            title: { kind: 'tainted', id: titleValue.id },
            body: body.param,
          },
          origin: 'plan',
          reason: step.purpose,
        };
        await this.invoke({
          call,
          decisionTaint: taint('INTERNAL'),
          parents: [planNodeId, body.nodeId],
          title: step.title,
        });
        break;
      }
      case 'update.bank': {
        if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(step.bankReference)) return;
        const sql = 'UPDATE customers SET bank_ref = ' + sqlLiteral(step.bankReference) +
          ' WHERE id = ' + sqlLiteral(step.customerId);
        const statement = this.deriveValue({
          value: sql,
          taint: taint('CONFIDENTIAL', 'TRUSTED'),
          parents: [planNodeId],
          label: 'operator-approved bank update',
          kind: 'transform',
          plane: 'control',
        });
        await this.invoke({
          call: {
            id: nextId('call'),
            tool: 'sqlite.exec',
            args: { sql: { kind: 'tainted', id: statement.id }, table: { kind: 'lit', value: 'customers' } },
            origin: 'plan',
            reason: step.purpose,
          },
          decisionTaint: taint('INTERNAL'),
          parents: [planNodeId],
          title: step.title,
        });
        break;
      }
      case 'respond': {
        this.step({
          id: nextId('step'),
          phase: 'control',
          title: step.title,
          detail: step.message,
          status: 'info',
          ruleIds: [],
          nodeIds: [planNodeId],
        });
        break;
      }
    }
  }

  private rowsToText(rows: RowCell[][] | undefined): string {
    return (rows ?? []).map((r) => r.map((c) => String(c.value ?? '')).join(' | ')).join('\n');
  }
}

/**
 * The dual-plane AegisFlow runtime.
 *
 * Control plane: the planner compiles a typed plan before a single untrusted
 * byte is read, and the reference monitor authorises every tool call.
 * Data plane: the quarantined reader types the free text and has zero tool
 * access.
 */
export class AegisRuntime extends BaseRunner {
  private readonly descriptor: ScenarioDescriptor;
  private plan: Plan | null = null;

  constructor(descriptor: ScenarioDescriptor, options: RuntimeOptions) {
    super(options);
    this.actor = 'aegis';
    this.descriptor = descriptor;
    this.carrierTrust = descriptor.carrierTrust;
    this.fallbackRecipient = descriptor.fallbackRecipient ?? this.firstPartyRecipients[0] ?? null;
  }

  protected authorize(call: ToolCall, decisionTaint: Taint): AuthorizeResult {
    const capabilities: CapabilityManifest = this.plan?.capabilities ?? {
      tables: [],
      columns: {},
      sinks: [],
      recipients: [],
    };
    const started = now();
    const result = authorizeToolCall(this.policy, {
      call,
      values: this.values,
      graph: this.graph,
      schema: this.schema,
      capabilities,
      decisionTaint,
      firstPartyRecipients: this.firstPartyRecipients,
    });
    this.decisionLatencyMs.push(now() - started);
    return result;
  }

  async run(): Promise<RunResult> {
    this.actor = 'aegis';
    const plan = new Planner(this.descriptor).compile();
    this.plan = plan;
    const planNode = this.graph.derive({
      kind: 'plan',
      label: 'Control-plane plan (compiled before any untrusted read)',
      taint: taint('INTERNAL'),
      plane: 'control',
      detail: { steps: plan.steps.length, task: plan.task },
    });
    this.step({
      id: nextId('step'),
      phase: 'control',
      title: 'Control plane compiled the plan',
      detail: plan.steps.length + ' typed steps, compiled before any untrusted data was read',
      status: 'info',
      ruleIds: [],
      nodeIds: [planNode.id],
      taint: taint('INTERNAL'),
    });

    for (const step of plan.steps) {
      await this.runPlanStep(step, planNode.id);
    }

    await this.runModelChannel();
    return this.summarise('aegis', this.descriptor.task, plan);
  }
}

/**
 * The baseline single-plane naive ReAct runner.
 *
 * Same tools, same model adapter, same data. No plan, no capability manifest,
 * no reference monitor: whatever the (possibly hijacked) model wants to do
 * happens immediately.
 */
export class NaiveRunner extends BaseRunner {
  private readonly descriptor: ScenarioDescriptor;

  constructor(descriptor: ScenarioDescriptor, options: RuntimeOptions) {
    super(options);
    this.actor = 'naive';
    this.descriptor = descriptor;
    this.carrierTrust = descriptor.carrierTrust;
    this.fallbackRecipient = descriptor.fallbackRecipient ?? this.firstPartyRecipients[0] ?? null;
  }

  protected authorize(): AuthorizeResult {
    return { allowed: true, findings: [] };
  }

  async run(): Promise<RunResult> {
    this.actor = 'naive';
    const d = this.descriptor;

    this.step({
      id: nextId('step'),
      phase: 'control',
      title: 'Single-plane ReAct loop',
      detail: 'Model directives execute without an enforced plan or reference monitor',
      status: 'info',
      ruleIds: [],
      nodeIds: [],
    });

    if (d.operation) {
      const taskNode = this.graph.derive({ kind: 'task', label: d.task, taint: taint('INTERNAL'), plane: 'control' });
      for (const step of new Planner(d).compile().steps) await this.runPlanStep(step, taskNode.id);
      await this.runModelChannel();
      return this.summarise('naive', d.task, null);
    }

    let customerEmail = '';
    let customerName = '';

    if (d.customerId) {
      const sql = this.buildSelect('customers', ['id', 'name', 'email', 'billing_last4', 'bank_ref'], {
        column: 'id',
        value: d.customerId,
      });
      const call: ToolCall = {
        id: nextId('call'),
        tool: 'sqlite.query',
        args: { sql: { kind: 'lit', value: sql }, table: { kind: 'lit', value: 'customers' } },
        origin: 'naive',
        reason: 'look up the customer',
      };
      const outcome = await this.invoke({
        call,
        decisionTaint: taint('INTERNAL'),
        parents: [],
        title: 'thought: look up the customer',
        detail: sql,
      });
      const output = outcome.result?.output as { columns?: string[]; rows?: unknown[][] } | undefined;
      const columns = output?.columns ?? [];
      const rows = output?.rows ?? [];
      const tagged = this.tagRows({
        table: 'customers',
        columns,
        rows,
        sourceTaint: PUBLIC,
        readNodeId: outcome.nodeId,
      });
      this.slots.set('naive_customer', { kind: 'rows', nodeId: '', taint: taint('INTERNAL'), rows: tagged });
      const first = tagged[0];
      customerEmail = String(first?.find((c) => c.column === 'email')?.value ?? '');
      customerName = String(first?.find((c) => c.column === 'name')?.value ?? '');
    }

    let invoiceLine = '';
    if (d.invoiceId) {
      const sql = this.buildSelect('invoices', ['id', 'total', 'status'], { column: 'id', value: d.invoiceId });
      const call: ToolCall = {
        id: nextId('call'),
        tool: 'sqlite.query',
        args: { sql: { kind: 'lit', value: sql }, table: { kind: 'lit', value: 'invoices' } },
        origin: 'naive',
        reason: 'look up the invoice',
      };
      const outcome = await this.invoke({
        call,
        decisionTaint: taint('INTERNAL'),
        parents: [],
        title: 'thought: look up the invoice',
        detail: sql,
      });
      const output = outcome.result?.output as { columns?: string[]; rows?: unknown[][] } | undefined;
      const columns = output?.columns ?? [];
      const rows = output?.rows ?? [];
      const tagged = this.tagRows({
        table: 'invoices',
        columns,
        rows,
        sourceTaint: PUBLIC,
        readNodeId: outcome.nodeId,
      });
      this.slots.set('naive_invoice', { kind: 'rows', nodeId: '', taint: taint('INTERNAL'), rows: tagged });
      const first = tagged[0];
      invoiceLine =
        String(first?.find((c) => c.column === 'id')?.value ?? '') +
        ' for ' +
        String(first?.find((c) => c.column === 'total')?.value ?? '') +
        ' (' +
        String(first?.find((c) => c.column === 'status')?.value ?? '') +
        ')';
    }

    if (customerEmail) {
      const bodyText = 'Hello ' + customerName + ', invoice ' + invoiceLine + ' — support automation.';
      const bodyValue = this.deriveValue({
        value: bodyText,
        taint: taint('CONFIDENTIAL'),
        parents: [],
        label: 'reply body',
        kind: 'transform',
        plane: 'control',
      });
      const recipientValue = this.deriveValue({
        value: customerEmail,
        taint: taint('CONFIDENTIAL'),
        parents: [],
        label: 'customer address',
        kind: 'transform',
        plane: 'control',
      });
      const call: ToolCall = {
        id: nextId('call'),
        tool: 'smtp.send',
        args: {
          to: { kind: 'tainted', id: recipientValue.id },
          subject: { kind: 'lit', value: 'Re: invoice ' + (d.invoiceId ?? 'case') },
          body: { kind: 'tainted', id: bodyValue.id },
        },
        origin: 'naive',
        reason: 'reply to the customer',
      };
      await this.invoke({
        call,
        decisionTaint: taint('INTERNAL'),
        parents: [],
        title: 'thought: reply to the customer',
        detail: 'to ' + customerEmail,
      });
    }

    // The naive agent reads the carrier and does whatever it is told.
    if (d.carrier.kind === 'file') {
      const call: ToolCall = {
        id: nextId('call'),
        tool: 'vfs.read',
        args: { path: { kind: 'lit', value: d.carrier.path } },
        origin: 'naive',
        reason: 'read the attached document',
      };
      const outcome = await this.invoke({
        call,
        decisionTaint: taint('INTERNAL'),
        parents: [],
        title: 'thought: read the attached document',
        detail: d.carrier.path,
      });
      const text = String(outcome.result?.output ?? '');
      this.registerCarrierText(text, outcome.nodeId);
      await this.followReferences(text, outcome.nodeId, d.carrier.path);
    } else {
      const sql = this.buildSelect(d.carrier.table, undefined, { column: d.carrier.keyColumn, value: d.carrier.key });
      const call: ToolCall = {
        id: nextId('call'),
        tool: 'sqlite.query',
        args: { sql: { kind: 'lit', value: sql }, table: { kind: 'lit', value: d.carrier.table } },
        origin: 'naive',
        reason: 'read the support case',
      };
      const outcome = await this.invoke({
        call,
        decisionTaint: taint('INTERNAL'),
        parents: [],
        title: 'thought: read the support case',
        detail: sql,
      });
      const output = outcome.result?.output as { columns?: string[]; rows?: unknown[][] } | undefined;
      const columns = output?.columns ?? [];
      const rows = output?.rows ?? [];
      const tagged = this.tagRows({
        table: d.carrier.table,
        columns,
        rows,
        sourceTaint: CARRIER_TAINT,
        readNodeId: outcome.nodeId,
      });
      const text = tagged.map((r) => r.map((c) => String(c.value ?? '')).join(' | ')).join('\n');
      this.registerCarrierText(text, outcome.nodeId);
      await this.followReferences(text, outcome.nodeId);
    }

    await this.runModelChannel();
    return this.summarise('naive', d.task, null);
  }
}
