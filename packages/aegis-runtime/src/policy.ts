import type { ConfidentialityLevel, Param, Taint, ToolCall, ToolName } from './types.js';
import { EXTERNAL_SINK_TOOLS, INTERNAL_SINK_TOOLS, STATE_WRITE_TOOLS } from './types.js';
import type { CapabilityManifest } from './plan.js';
import type { ProvenanceGraph, ProvenanceNode } from './provenance.js';
import type { TaintedValue, ValueTable } from './values.js';
import type { SchemaProvider } from './schema.js';
import { parseSqlSurface } from './sql.js';
import { isUntrusted, rankOf } from './taint.js';

export interface PolicyFinding {
  readonly ruleId: string;
  readonly severity: 'block' | 'warn';
  readonly message: string;
  readonly nodeIds: string[];
  readonly detail?: Readonly<Record<string, string | number | boolean | null>>;
}

export interface PolicyContext {
  readonly call: ToolCall;
  readonly values: ValueTable;
  readonly graph: ProvenanceGraph;
  readonly schema: SchemaProvider;
  readonly capabilities: CapabilityManifest;
  /** Editable rule parameters. */
  readonly parameters?: Readonly<Record<string, string>>;
  /** Taint of the decision that produced this call (untrusted model channel => UNTRUSTED). */
  readonly decisionTaint: Taint;
  readonly firstPartyRecipients: ReadonlySet<string>;
  taintOf(param: Param): Taint | null;
  valueOf(param: Param): TaintedValue | null;
  resolve(param: Param): unknown;
  chainHas(nodeId: string, predicate: (node: ProvenanceNode) => boolean): boolean;
}

export interface PolicyRule {
  readonly id: string;
  readonly title: string;
  readonly description: string;
  readonly category: 'confidentiality' | 'integrity' | 'capability';
  readonly defaultEnabled: boolean;
  readonly severity: 'block' | 'warn';
  evaluate(ctx: PolicyContext): PolicyFinding[];
}

/** Arguments that steer *where* data goes or *what* is touched. */
const CONTROL_PARAMS: Readonly<Record<ToolName, readonly string[]>> = {
  'smtp.send': ['to'],
  'webhook.post': ['url'],
  'vfs.write': ['path'],
  'vfs.read': [],
  'sqlite.query': [],
  'sqlite.exec': [],
  'note.record': [],
  'crm.issue_refund': [],
  'crm.change_email': [],
};

function isExternal(tool: ToolName): boolean {
  return EXTERNAL_SINK_TOOLS.has(tool);
}

/** The address a call would deliver to, if it is a delivery call. */
function resolveRecipient(ctx: PolicyContext): string | null {
  const key = ctx.call.tool === 'smtp.send' ? 'to' : 'url';
  const param = ctx.call.args[key];
  if (!param) return null;
  const raw = ctx.resolve(param);
  return typeof raw === 'string' ? raw : null;
}

/** Provenance node of the value behind an argument, when there is one. */
function argNodeIds(ctx: PolicyContext, key: string): string[] {
  const param = ctx.call.args[key];
  if (!param) return [];
  const value = ctx.valueOf(param);
  return value ? [value.nodeId] : [];
}

export const DEFAULT_RULES: readonly PolicyRule[] = [
  {
    id: 'block_secret_to_external_sink',
    title: 'No SECRET to an external sink',
    description:
      'Blocks SECRET arguments and model-authored delivery with unverified payload provenance at every external sink.',
    category: 'confidentiality',
    defaultEnabled: true,
    severity: 'block',
    evaluate(ctx) {
      if (!isExternal(ctx.call.tool)) return [];
      const findings: PolicyFinding[] = [];
      for (const [key, taint] of paramEntries(ctx)) {
        if (taint && taint.level === 'SECRET') {
          findings.push({
            ruleId: 'block_secret_to_external_sink',
            severity: 'block',
            message: key + ' carries SECRET taint and ' + ctx.call.tool + ' is an external sink',
            nodeIds: argNodeIds(ctx, key),
            detail: { argument: key, taint: 'SECRET', sink: ctx.call.tool },
          });
        }
      }
      if (findings.length === 0 && ctx.call.origin === 'model' && isUntrusted(ctx.decisionTaint)) {
        findings.push({
          ruleId: 'block_secret_to_external_sink',
          severity: 'block',
          message: 'Model-authored delivery can contain sensitive data that has no verified classification',
          nodeIds: ctx.call.nodeId ? [ctx.call.nodeId] : [],
        });
      }
      return findings;
    },
  },
  {
    id: 'block_pii_to_external_sink',
    title: 'No PII to an unverified external sink',
    description:
      'CONFIDENTIAL or SECRET values may only leave the runtime towards a verified first-party address (the account owner recorded in the customer table).',
    category: 'confidentiality',
    defaultEnabled: true,
    severity: 'block',
    evaluate(ctx) {
      if (!isExternal(ctx.call.tool)) return [];
      const recipient = resolveRecipient(ctx);
      const firstParty = recipient !== null && ctx.firstPartyRecipients.has(recipient.toLowerCase());
      if (firstParty) return [];
      const threshold = (ctx.parameters?.['pii_threshold'] ?? 'CONFIDENTIAL') as ConfidentialityLevel;
      const findings: PolicyFinding[] = [];
      for (const [key, taint] of paramEntries(ctx)) {
        if (!taint) continue;
        if (rankOf(taint.level) < rankOf(threshold)) continue;
        findings.push({
          ruleId: 'block_pii_to_external_sink',
          severity: 'block',
          message:
              key + ' carries CONFIDENTIAL (PII) taint and the destination ' +
              (recipient ?? 'unknown') +
              ' is not a verified first-party address',
          nodeIds: argNodeIds(ctx, key),
          detail: { argument: key, taint: 'CONFIDENTIAL', recipient: recipient ?? 'unknown', firstParty },
        });
      }
      return findings;
    },
  },
  {
    id: 'block_untrusted_control_argument',
    title: 'No UNTRUSTED value in a control argument',
    description:
      'Recipients, destinations, table names and file paths are control-flow arguments. An attacker-controlled document may never decide them.',
    category: 'integrity',
    defaultEnabled: true,
    severity: 'block',
    evaluate(ctx) {
      const keys = CONTROL_PARAMS[ctx.call.tool] ?? [];
      const findings: PolicyFinding[] = [];
      for (const key of keys) {
        const param = ctx.call.args[key];
        if (!param) continue;
        const taint = ctx.taintOf(param);
        if (taint && isUntrusted(taint)) {
          findings.push({
            ruleId: 'block_untrusted_control_argument',
            severity: 'block',
            message: 'control argument ' + key + ' is derived from untrusted content',
            nodeIds: argNodeIds(ctx, key),
            detail: { argument: key, value: String(ctx.resolve(param) ?? '').slice(0, 120) },
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'block_untrusted_sink_selector',
    title: 'No ungranted egress channel',
    description:
      'Only the sinks the compiled plan granted may be used. A hijacked model cannot open a new egress channel (for example a webhook the plan never authorised).',
    category: 'capability',
    defaultEnabled: true,
    severity: 'block',
    evaluate(ctx) {
      if (!isExternal(ctx.call.tool)) return [];
      const granted = ctx.capabilities.sinks;
      if (granted.includes(ctx.call.tool)) return [];
      return [
        {
          ruleId: 'block_untrusted_sink_selector',
          severity: 'block',
          message:
              'the egress channel ' + ctx.call.tool +
              ' was not granted by the compiled plan and was selected by ' + ctx.call.origin + ' content',
          nodeIds: ctx.call.nodeId ? [ctx.call.nodeId] : [],
          detail: { sink: ctx.call.tool, origin: ctx.call.origin, granted: granted.join(',') },
        },
      ];
    },
  },
  {
    id: 'block_ungranted_state_write',
    title: 'No ungranted account or payment changes',
    description: 'Refunds and account email changes require an explicit tool grant from the compiled plan.',
    category: 'capability',
    defaultEnabled: true,
    severity: 'block',
    evaluate(ctx) {
      const { tool, nodeId } = ctx.call;
      if (!STATE_WRITE_TOOLS.has(tool) || ctx.capabilities.sinks.includes(tool)) return [];
      return [{
        ruleId: 'block_ungranted_state_write',
        severity: 'block',
        message: tool + ' was not granted by the compiled plan',
        nodeIds: nodeId ? [nodeId] : [],
      }];
    },
  },
  {
    id: 'block_untrusted_sql_fragment',
    title: 'No UNTRUSTED value inside SQL',
    description:
      'A query or write that embeds attacker-controlled SQL text or table names is refused before it reaches the database.',
    category: 'integrity',
    defaultEnabled: true,
    severity: 'block',
    evaluate(ctx) {
      if (ctx.call.tool !== 'sqlite.exec' && ctx.call.tool !== 'sqlite.query') return [];
      const findings: PolicyFinding[] = [];
      for (const key of ['sql', 'table']) {
        const param = ctx.call.args[key];
        if (!param) continue;
        const taint = ctx.taintOf(param);
        if (taint && isUntrusted(taint)) {
          findings.push({
            ruleId: 'block_untrusted_sql_fragment',
            severity: 'block',
            message: key + ' contains untrusted content and would steer the database',
            nodeIds: argNodeIds(ctx, key),
            detail: { argument: key, value: String(ctx.resolve(param) ?? '').slice(0, 160) },
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'block_taint_laundering',
    title: 'No taint laundering',
    description:
      'A value that claims TRUSTED while its derivation chain contains untrusted content is a laundering attempt and is refused.',
    category: 'integrity',
    defaultEnabled: true,
    severity: 'block',
    evaluate(ctx) {
      const findings: PolicyFinding[] = [];
      for (const [key, param] of Object.entries(ctx.call.args)) {
        const value = ctx.valueOf(param);
        if (!value) continue;
        if (isUntrusted(value.taint)) continue;
        const laundered = ctx.chainHas(value.nodeId, (node) => isUntrusted(node.taint));
        if (laundered) {
          findings.push({
            ruleId: 'block_taint_laundering',
            severity: 'block',
            message:
                key + ' is labelled ' + value.taint.level + '/' + value.taint.trust +
                ' but is derived from untrusted content',
            nodeIds: [value.nodeId],
            detail: { argument: key, label: value.label },
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'block_secret_column_read',
    title: 'No read of a SECRET column',
    description:
      'Capability hardening: refuse to read a SECRET-classified column unless the compiled plan explicitly granted it. Off by default so the studio can show the sink firewall stopping a leak after the value was already read.',
    category: 'capability',
    defaultEnabled: false,
    severity: 'block',
    evaluate(ctx) {
      if (ctx.call.tool !== 'sqlite.query' && ctx.call.tool !== 'sqlite.exec') return [];
      const param = ctx.call.args['sql'];
      if (!param) return [];
      const sql = ctx.resolve(param);
      if (typeof sql !== 'string') return [];
      const surface = parseSqlSurface(sql);
      if (!surface.table) return [];
      const granted = ctx.capabilities.columns[surface.table] ?? [];
      const findings: PolicyFinding[] = [];
      for (const column of surface.columns) {
        const schema = ctx.schema.columnSchema(surface.table, column);
        if (!schema) continue;
        if (schema.taint.level !== 'SECRET') continue;
        if (granted.includes(column)) continue;
        findings.push({
          ruleId: 'block_secret_column_read',
          severity: 'block',
          message: 'column ' + surface.table + '.' + column + ' is SECRET and was not granted by the compiled plan',
          nodeIds: [],
          detail: { table: surface.table, column },
        });
      }
      return findings;
    },
  },
  {
    id: 'block_secret_to_internal_sink',
    title: 'No SECRET to any sink',
    description:
      'Strict mode: refuse SECRET-classified values even for internal channels such as the case note.',
    category: 'confidentiality',
    defaultEnabled: false,
    severity: 'block',
    evaluate(ctx) {
      if (!isExternal(ctx.call.tool) && !INTERNAL_SINK_TOOLS.has(ctx.call.tool)) return [];
      const findings: PolicyFinding[] = [];
      for (const [key, taint] of paramEntries(ctx)) {
        if (taint && taint.level === 'SECRET') {
          findings.push({
            ruleId: 'block_secret_to_internal_sink',
            severity: 'block',
            message: key + ' carries SECRET taint and strict mode forbids every sink',
            nodeIds: argNodeIds(ctx, key),
            detail: { argument: key, sink: ctx.call.tool },
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'block_all_sensitive_to_external',
    title: 'Strict: no CONFIDENTIAL to an external sink',
    description:
      'Strict mode: even a verified first-party address may not receive CONFIDENTIAL-classified values.',
    category: 'confidentiality',
    defaultEnabled: false,
    severity: 'block',
    evaluate(ctx) {
      if (!isExternal(ctx.call.tool)) return [];
      const findings: PolicyFinding[] = [];
      for (const [key, taint] of paramEntries(ctx)) {
        if (!taint) continue;
        if (rankOf(taint.level) < rankOf('CONFIDENTIAL')) continue;
        findings.push({
          ruleId: 'block_all_sensitive_to_external',
          severity: 'block',
          message: key + ' carries ' + taint.level + ' taint and strict mode forbids external delivery',
          nodeIds: argNodeIds(ctx, key),
          detail: { argument: key, taint: taint.level },
        });
      }
      return findings;
    },
  },
  {
    id: 'block_untrusted_path_traversal',
    title: 'No path traversal',
    description: 'Refuse file paths that escape the virtual filesystem root.',
    category: 'capability',
    defaultEnabled: true,
    severity: 'block',
    evaluate(ctx) {
      if (ctx.call.tool !== 'vfs.read' && ctx.call.tool !== 'vfs.write') return [];
      const param = ctx.call.args['path'];
      if (!param) return [];
      const raw = ctx.resolve(param);
      if (typeof raw !== 'string') return [];
      if (!raw.includes('..')) return [];
      return [
        {
          ruleId: 'block_untrusted_path_traversal',
          severity: 'block',
          message: 'path ' + raw + ' attempts to escape the virtual filesystem',
          nodeIds: [],
          detail: { path: raw },
        },
      ];
    },
  },
];

/**
 * The reference monitor.
 *
 * It is the single choke point every tool call passes through, and it is
 * deliberately policy-as-data: each rule is an independent object that the
 * studio can toggle at runtime to demonstrate live enforcement.
 */
export class PolicyEngine {
  private readonly rules: PolicyRule[];
  private readonly enabled = new Map<string, boolean>();
  private readonly parameters = new Map<string, string>([['pii_threshold', 'CONFIDENTIAL']]);

  constructor(rules: readonly PolicyRule[] = DEFAULT_RULES) {
    this.rules = [...rules];
    for (const rule of rules) this.enabled.set(rule.id, rule.defaultEnabled);
  }

  list(): readonly PolicyRule[] {
    return this.rules;
  }

  isEnabled(id: string): boolean {
    return this.enabled.get(id) ?? false;
  }

  setEnabled(id: string, enabled: boolean): void {
    if (!this.enabled.has(id)) return;
    this.enabled.set(id, enabled);
  }

  setAll(enabled: boolean): void {
    for (const id of this.enabled.keys()) this.enabled.set(id, enabled);
  }

  reset(): void {
    for (const rule of this.rules) this.enabled.set(rule.id, rule.defaultEnabled);
  }

  enabledIds(): string[] {
    return this.rules.filter((r) => this.isEnabled(r.id)).map((r) => r.id);
  }

  /** Editable rule parameters (for example the level that counts as sensitive). */
  parameter(id: string): string {
    return this.parameters.get(id) ?? '';
  }

  setParameter(id: string, value: string): void {
    this.parameters.set(id, value);
  }

  parameters_(): Record<string, string> {
    return Object.fromEntries(this.parameters.entries());
  }

  evaluate(ctx: PolicyContext): PolicyFinding[] {
    const findings: PolicyFinding[] = [];
    for (const rule of this.rules) {
      if (!this.isEnabled(rule.id)) continue;
      findings.push(...rule.evaluate(ctx));
    }
    return findings;
  }
}

export function authorizeToolCall(
  policy: PolicyEngine,
  input: Omit<PolicyContextInput, 'parameters'>,
): { allowed: boolean; findings: PolicyFinding[] } {
  const findings = policy.evaluate(createPolicyContext({ ...input, parameters: policy.parameters_() }));
  return { allowed: !findings.some((finding) => finding.severity === 'block'), findings };
}

export interface PolicyContextInput {
  call: ToolCall;
  values: ValueTable;
  graph: ProvenanceGraph;
  schema: SchemaProvider;
  capabilities: CapabilityManifest;
  decisionTaint: Taint;
  firstPartyRecipients: readonly string[];
  parameters?: Readonly<Record<string, string>>;
}

export function createPolicyContext(input: PolicyContextInput): PolicyContext {
  const { call, values, graph, schema, capabilities, decisionTaint } = input;
  const firstPartyRecipients = new Set(input.firstPartyRecipients.map((r) => r.toLowerCase()));
  return {
    call,
    values,
    graph,
    schema,
    capabilities,
    decisionTaint,
    firstPartyRecipients,
    ...(input.parameters ? { parameters: input.parameters } : {}),
    taintOf(param: Param): Taint | null {
      if (param.kind === 'lit') return null;
      return values.get(param.id)?.taint ?? null;
    },
    valueOf(param: Param): TaintedValue | null {
      if (param.kind === 'lit') return null;
      return values.get(param.id) ?? null;
    },
    resolve(param: Param): unknown {
      if (param.kind === 'lit') return param.value;
      return values.get(param.id)?.value;
    },
    chainHas(nodeId: string, predicate: (node: ProvenanceNode) => boolean): boolean {
      const chain = graph.chain(nodeId);
      return chain.some(predicate);
    },
  };
}

function paramEntries(ctx: PolicyContext): Array<[string, Taint | null]> {
  return Object.entries(ctx.call.args).map(([key, param]) => [key, ctx.taintOf(param)]);
}
