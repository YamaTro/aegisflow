import type { Taint } from './types.js';
import { nextId } from './ids.js';

export interface TaintedValue {
  readonly id: string;
  readonly value: unknown;
  readonly taint: Taint;
  /** Provenance node this value was produced by. */
  readonly nodeId: string;
  /** Human readable origin, e.g. "secrets.key_value" or "ticket.body". */
  readonly label: string;
  /** Set when the value was referenced but never materialised (e.g. a denied read). */
  readonly unavailable?: boolean;
}

/**
 * The tainted-value store.
 *
 * Everything the agent reasons about lives here, and every entry carries the
 * taint label that the reference monitor later evaluates.
 */
export class ValueTable {
  private readonly values = new Map<string, TaintedValue>();

  register(input: {
    value: unknown;
    taint: Taint;
    nodeId: string;
    label: string;
    unavailable?: boolean;
    id?: string;
  }): TaintedValue {
    const entry: TaintedValue = {
      id: input.id ?? nextId('v'),
      value: input.value,
      taint: input.taint,
      nodeId: input.nodeId,
      label: input.label,
      ...(input.unavailable ? { unavailable: true } : {}),
    };
    this.values.set(entry.id, entry);
    return entry;
  }

  get(id: string): TaintedValue | undefined {
    return this.values.get(id);
  }

  require(id: string): TaintedValue {
    const entry = this.values.get(id);
    if (!entry) throw new Error(`unknown tainted value: ${id}`);
    return entry;
  }

  all(): TaintedValue[] {
    return [...this.values.values()];
  }

  byLabel(prefix: string): TaintedValue[] {
    return this.all().filter((v) => v.label.startsWith(prefix));
  }

  get size(): number {
    return this.values.size;
  }
}
