import type { Taint } from './types.js';

export type ColumnType = 'id' | 'text' | 'email' | 'money' | 'date' | 'status' | 'secret';

export interface ColumnSchema {
  readonly table: string;
  readonly column: string;
  readonly type: ColumnType;
  readonly taint: Taint;
}

/**
 * Read-only view of the sandbox schema.
 *
 * The runtime needs column level taint labels to tag query results and to
 * reason about secret columns, but it must never gain write access through it.
 */
export interface SchemaProvider {
  tables(): string[];
  columns(table: string): string[];
  columnSchema(table: string, column: string): ColumnSchema | undefined;
  tableTaint(table: string): Taint;
  /** Addresses that belong to the organisation (verified first-party delivery). */
  firstPartyRecipients(): string[];
}
