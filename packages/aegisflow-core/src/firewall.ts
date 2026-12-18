import {
  authorizeToolCall,
  joinAll,
  PolicyEngine,
  ProvenanceGraph,
  PUBLIC,
  TOOL_NAMES,
  UNTRUSTED_PUBLIC,
  ValueTable,
  type CapabilityManifest,
  type Param,
  type ProvenanceNode,
  type SchemaProvider,
  type Taint,
  type ToolCall,
  type ToolName,
} from '../../aegis-runtime/src/index.js';

export interface FirewallOptions {
  readonly policy?: PolicyEngine;
  readonly schema?: SchemaProvider;
  readonly capabilities?: CapabilityManifest;
  /** Host-owned mapping from wire names to runtime tools. Runtime names also work directly. */
  readonly aliases?: Readonly<Record<string, ToolName>>;
}

export interface ToolProvenance {
  /** Labels of all inputs visible to the model when it produced this call. */
  readonly sources: readonly { readonly label: string; readonly taint: Taint }[];
}

export interface ToolProposal {
  readonly id: string | number;
  readonly name: string;
  readonly arguments: unknown;
}

export interface ResolvedToolCall {
  readonly id: ToolProposal['id'];
  readonly tool: ToolName;
  readonly arguments: Readonly<Record<string, unknown>>;
}

export type ToolExecutor<Result> = (call: ResolvedToolCall) => Result | Promise<Result>;

export type BlockReason = 'policy' | 'invalid_arguments' | 'unknown_tool' | 'unsupported_call';

interface DecisionEvidence {
  readonly id: ToolProposal['id'];
  readonly ruleIds: readonly string[];
  readonly provenance: readonly ProvenanceNode[];
}

export type ToolDecision<Result> = DecisionEvidence & (
  | { readonly allowed: true; readonly result: Result }
  | { readonly allowed: false; readonly blockReason: BlockReason }
);

export interface Firewall {
  wrap<Result>(execute: ToolExecutor<Result>): (
    proposal: ToolProposal,
    provenance: ToolProvenance,
  ) => Promise<ToolDecision<Result>>;
}

const emptySchema: SchemaProvider = {
  tables: () => [],
  columns: () => [],
  columnSchema: () => undefined,
  tableTaint: () => PUBLIC,
  firstPartyRecipients: () => [],
};

export function rejectToolCall(id: ToolProposal['id'], blockReason: BlockReason): ToolDecision<never> {
  return { id, allowed: false, blockReason, ruleIds: [], provenance: [] };
}

function isArgumentObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object') return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function createFirewall(options: FirewallOptions = {}): Firewall {
  const policy = options.policy ?? new PolicyEngine();
  const schema = options.schema ?? emptySchema;
  const capabilities = options.capabilities ?? { tables: [], columns: {}, sinks: [], recipients: [] };
  const tools = new Map<string, ToolName>(TOOL_NAMES.map((tool) => [tool, tool]));
  for (const [alias, tool] of Object.entries(options.aliases ?? {})) {
    if (!TOOL_NAMES.includes(tool)) throw new TypeError(`Unknown runtime tool for alias "${alias}"`);
    tools.set(alias, tool);
  }

  return {
    wrap: <Result>(execute: ToolExecutor<Result>) => async (
      proposal: ToolProposal,
      provenance: ToolProvenance,
    ): Promise<ToolDecision<Result>> => {
      const { id } = proposal;
      const tool = tools.get(proposal.name);
      if (!tool) return rejectToolCall(id, 'unknown_tool');
      if (!isArgumentObject(proposal.arguments)) return rejectToolCall(id, 'invalid_arguments');

      const args = Object.fromEntries(Object.entries(proposal.arguments));
      const graph = new ProvenanceGraph();
      const values = new ValueTable();
      const sources = provenance.sources.map(({ label, taint }) =>
        graph.derive({ kind: 'source', label, taint: { ...taint }, plane: 'data' }),
      );
      const decisionTaint = joinAll(UNTRUSTED_PUBLIC, ...sources.map((source) => source.taint));
      const model = graph.derive({
        kind: 'model',
        label: 'Tool proposal',
        taint: decisionTaint,
        parents: sources.map((source) => source.id),
        plane: 'model',
      });
      const argNodes = Object.entries(args).map(([key, value]) => {
        const node = graph.derive({
          kind: 'transform',
          label: key,
          taint: decisionTaint,
          parents: [model.id],
          plane: 'model',
        });
        const entry = values.register({ value, taint: node.taint, nodeId: node.id, label: key });
        const parameter: Param = { kind: 'tainted', id: entry.id };
        return { key, parameter, node };
      });
      const callNode = graph.derive({
        kind: 'tool.call',
        label: tool,
        taint: decisionTaint,
        parents: [model.id, ...argNodes.map(({ node }) => node.id)],
        plane: 'model',
        detail: { id },
      });
      const call: ToolCall = {
        id: String(id),
        tool,
        args: Object.fromEntries(argNodes.map(({ key, parameter }) => [key, parameter])),
        origin: 'model',
        reason: 'Model-proposed tool call',
        nodeId: callNode.id,
      };
      const verdict = authorizeToolCall(policy, {
        call,
        graph,
        values,
        schema,
        capabilities,
        decisionTaint,
        firstPartyRecipients: schema.firstPartyRecipients(),
      });
      const ruleIds = [...new Set(verdict.findings.map((finding) => finding.ruleId))];
      if (!verdict.allowed) {
        graph.derive({
          kind: 'blocked',
          label: tool,
          taint: decisionTaint,
          parents: [callNode.id],
          detail: { rules: ruleIds.join(', ') },
        });
        return { id, allowed: false, blockReason: 'policy', ruleIds, provenance: graph.all() };
      }
      const result = await execute({ id, tool, arguments: args });
      return { id, allowed: true, result, ruleIds, provenance: graph.all() };
    },
  };
}
