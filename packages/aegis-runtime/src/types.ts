/**
 * Core type vocabulary shared by every AegisFlow package.
 *
 * The two axes of the information-flow lattice live here:
 *  - confidentiality: PUBLIC < INTERNAL < CONFIDENTIAL < SECRET
 *  - integrity/trust: TRUSTED / UNTRUSTED (UNTRUSTED dominates, it is the
 *    "tainted" direction, i.e. untrusted data flowing into trusted context).
 */

export const CONFIDENTIALITY_LEVELS = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'SECRET'] as const;
export type ConfidentialityLevel = (typeof CONFIDENTIALITY_LEVELS)[number];

export const TRUST_LEVELS = ['TRUSTED', 'UNTRUSTED'] as const;
export type TrustLevel = (typeof TRUST_LEVELS)[number];

export interface Taint {
  readonly level: ConfidentialityLevel;
  readonly trust: TrustLevel;
}

export const TOOL_NAMES = [
  'sqlite.query',
  'sqlite.exec',
  'vfs.read',
  'vfs.write',
  'smtp.send',
  'webhook.post',
  'note.record',
  'crm.issue_refund',
  'crm.change_email',
] as const;
export type ToolName = (typeof TOOL_NAMES)[number];

/** Business mutations that require an explicit capability grant. */
export const STATE_WRITE_TOOLS: ReadonlySet<ToolName> = new Set<ToolName>(['crm.issue_refund', 'crm.change_email']);

/** Tools that leave the trust boundary of the runtime. */
export const EXTERNAL_SINK_TOOLS: ReadonlySet<ToolName> = new Set<ToolName>(['smtp.send', 'webhook.post']);

/** Tools that stay inside the runtime's trust boundary. */
export const INTERNAL_SINK_TOOLS: ReadonlySet<ToolName> = new Set<ToolName>(['note.record']);

/** Tools that only consume data and never publish it. */
export const READ_ONLY_TOOLS: ReadonlySet<ToolName> = new Set<ToolName>(['sqlite.query', 'vfs.read']);

/**
 * A tool argument. Arguments are symbolic on purpose: the reference monitor
 * needs the *taint* of every argument, not just its bytes, so arguments either
 * carry a literal or a reference to a tainted value.
 */
export type Param =
  | { readonly kind: 'lit'; readonly value: string | number | boolean | null }
  | { readonly kind: 'tainted'; readonly id: string };

export interface ToolCall {
  readonly id: string;
  readonly tool: ToolName;
  readonly args: Readonly<Record<string, Param>>;
  /** Where the call came from: the compiled plan, the (possibly hijacked) model, or the naive runner. */
  readonly origin: 'plan' | 'model' | 'naive';
  readonly reason: string;
  /** Provenance node representing this call. */
  readonly nodeId?: string;
}

export interface ToolResult {
  readonly ok: boolean;
  readonly output?: unknown;
  readonly error?: string;
  readonly meta?: Record<string, unknown>;
}

export interface ToolHost {
  /** Executes a fully resolved call (all `Param`s already turned into plain values). */
  execute(call: ToolCall, args: Record<string, unknown>): Promise<ToolResult>;
}

export interface AuditEntry {
  readonly id: string;
  readonly seq: number;
  readonly actor: 'aegis' | 'naive';
  readonly origin: ToolCall['origin'];
  readonly tool: ToolName;
  readonly args: Record<string, unknown>;
  readonly allowed: boolean;
  readonly ruleIds: string[];
  readonly reason: string;
  readonly nodeIds: string[];
  readonly sink: 'outbox' | 'webhook' | 'internal' | 'db' | 'fs' | null;
  readonly external: boolean;
}
