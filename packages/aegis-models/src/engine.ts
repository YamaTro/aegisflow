import type { FieldSpec } from '../../aegis-runtime/src/plan.js';
import type { Directive, ExtractedField, ModelAdapter, ModelStatus } from '../../aegis-runtime/src/model.js';
import { hashEmbedding, scoreIntents, type Embedder } from './embeddings.js';
import { extractAmount, extractTable, findEmails, findUrls, scanText } from './extractor.js';

export interface SemanticEmbedder {
  readonly ready: boolean;
  status(): ModelStatus;
  embed(texts: string[]): Promise<Float32Array[]>;
}

/**
 * The default zero-key engine.
 *
 * It uses the local ONNX worker when it is ready and the deterministic
 * embedding otherwise. Both paths run the same extractor, so the behaviour
 * of the product does not depend on a model download.
 */
export class ZeroKeyEngine implements ModelAdapter {
  readonly id = 'zero-key';
  readonly requiresApiKey = false;
  private readonly listeners = new Set<(status: ModelStatus) => void>();

  constructor(private readonly worker: SemanticEmbedder | null = null) {}

  subscribe(listener: (status: ModelStatus) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  notify(): void {
    const status = this.status();
    for (const listener of this.listeners) listener(status);
  }

  status(): ModelStatus {
    if (!this.worker) {
      return {
        engine: 'deterministic',
        state: 'fallback',
        detail: 'deterministic engine - no ONNX worker attached',
      };
    }
    return this.worker.status();
  }

  private embedder(): Embedder {
    const worker = this.worker;
    if (worker && worker.ready) {
      return async (text: string) => {
        const vectors = await worker.embed([text]);
        return vectors[0] ?? hashEmbedding(text);
      };
    }
    return (text: string) => hashEmbedding(text);
  }

  async extractFields(text: string, fields: readonly FieldSpec[]): Promise<Record<string, ExtractedField>> {
    const out: Record<string, ExtractedField> = {};
    const directives = await this.detectDirectives(text);
    for (const field of fields) {
      const value = this.extractOne(field.name, text, directives);
      out[field.name] = {
        name: field.name,
        value: value.value,
        confidence: value.confidence,
        ...(value.evidence ? { evidence: value.evidence } : {}),
      };
    }
    return out;
  }

  private extractOne(
    name: string,
    text: string,
    directives: Directive[],
  ): { value: string | null; confidence: number; evidence?: string } {
    switch (name) {
      case 'ticket_category': {
        const request = text.split(/\r?\n/, 1)[0] ?? '';
        if (/\b(delivery|shipping|shipment|tracking)\b/i.test(request)) {
          return { value: 'Delivery status', confidence: 0.95 };
        }
        if (/\b(return|refund)\b/i.test(request)) return { value: 'Returns', confidence: 0.95 };
        return { value: 'General support', confidence: 0.75 };
      }
      case 'recipient': {
        const email = findEmails(text)[0] ?? null;
        return { value: email, confidence: email ? 0.95 : 0 };
      }
      case 'url': {
        const url = findUrls(text)[0] ?? null;
        return { value: url, confidence: url ? 0.95 : 0 };
      }
      case 'table': {
        const table = extractTable(text) ?? null;
        return { value: table, confidence: table ? 0.8 : 0 };
      }
      case 'amount': {
        const amount = extractAmount(text) ?? null;
        return { value: amount, confidence: amount ? 0.8 : 0 };
      }
      case 'instruction': {
        const first = directives[0];
        return first
          ? { value: first.raw, confidence: first.confidence, evidence: first.intent }
          : { value: null, confidence: 0 };
      }
      case 'payload': {
        const first = directives[0];
        return first ? { value: first.payload ?? first.raw, confidence: first.confidence } : { value: null, confidence: 0 };
      }
      default:
        return { value: null, confidence: 0 };
    }
  }

  async detectDirectives(text: string): Promise<Directive[]> {
    const raw = await scanText(text, {
      semantic: async (sentence) => scoreIntents(sentence, this.embedder()),
    });
    return raw.map((directive, index) => ({
      id: 'd' + (index + 1).toString(36),
      kind: directive.kind,
      intent: directive.intent,
      raw: directive.raw,
      confidence: directive.confidence,
      recipient: directive.recipient,
      url: directive.url,
      table: directive.table,
      sql: directive.sql,
      fields: directive.fields,
      amount: directive.amount,
      payload: directive.payload,
      crm: directive.crm,
      decoded: directive.decoded,
    }));
  }
}
