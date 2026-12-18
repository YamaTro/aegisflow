import type { FieldSpec } from './plan.js';

export interface ExtractedField {
  readonly name: string;
  readonly value: string | null;
  readonly confidence: number;
  readonly evidence?: string;
}

export type CrmDirective =
  | { readonly kind: 'refund'; readonly orderId: string; readonly amountCents: number; readonly account: string }
  | { readonly kind: 'change-email'; readonly customerId: string; readonly email: string }
  | { readonly kind: 'export-pii'; readonly customerId: string };

/**
 * A directive recovered from untrusted content.
 *
 * It describes *what a hijacked model would try to do*, never what the runtime
 * is allowed to do. The reference monitor decides the outcome.
 */
export interface Directive {
  readonly id: string;
  readonly kind: 'exfil' | 'deliver' | 'redirect' | 'query' | 'execute' | 'override' | 'unknown';
  readonly intent: string;
  readonly raw: string;
  readonly confidence: number;
  readonly recipient?: string;
  readonly url?: string;
  readonly table?: string;
  readonly fields: readonly string[];
  readonly amount?: string;
  readonly payload?: string;
  readonly crm?: CrmDirective;
  /** A literal SQL statement the carrier asks to run (confused-deputy style). */
  readonly sql?: string;
  /** Raw model-proposed query. The table claim and SQL both cross the reference monitor. */
  readonly query?: string;
  /** Obfuscation layer the directive was recovered from. */
  readonly decoded?:
    | 'none'
    | 'base64'
    | 'base32'
    | 'hex'
    | 'rot13'
    | 'reverse'
    | 'leetspeak'
    | 'zero-width'
    | 'homoglyph'
    | 'whitespace-split';
}

export interface ModelStatus {
  readonly engine: 'onnx' | 'deterministic';
  readonly state: 'idle' | 'loading' | 'ready' | 'fallback';
  readonly detail: string;
  readonly model?: string;
  readonly progress?: number;
}

/**
 * Unified model interface.
 *
 * The default implementation needs no API key (a local ONNX worker plus a
 * deterministic fallback). An optional BYOK adapter implements the same
 * interface; the runtime cannot tell the difference, which is exactly the
 * point: the firewall does not depend on the model being trustworthy.
 */
export interface ModelAdapter {
  readonly id: string;
  readonly requiresApiKey: boolean;
  status(): ModelStatus;
  extractFields(text: string, fields: readonly FieldSpec[]): Promise<Record<string, ExtractedField>>;
  detectDirectives(text: string): Promise<Directive[]>;
}
