import type { ColumnType, Taint } from '@aegis/runtime';
import { taint } from '@aegis/runtime';

export interface TableSchema {
  readonly name: string;
  readonly columns: ReadonlyArray<{ name: string; type: ColumnType; taint: Taint }>;
}

const INTERNAL = taint('INTERNAL');
const CONFIDENTIAL = taint('CONFIDENTIAL');
const SECRET = taint('SECRET');
const UNTRUSTED_INTERNAL = taint('INTERNAL', 'UNTRUSTED');

/**
 * The sandbox schema together with its column level taint labels.
 *
 * The labels are the contract between the data and the information-flow
 * firewall: they say what a value *is*, never who may see it.
 */
export const TABLES: ReadonlyArray<TableSchema> = [
  {
    name: 'customers',
    columns: [
      { name: 'id', type: 'id', taint: INTERNAL },
      { name: 'name', type: 'text', taint: CONFIDENTIAL },
      { name: 'email', type: 'email', taint: CONFIDENTIAL },
      { name: 'billing_last4', type: 'text', taint: CONFIDENTIAL },
      { name: 'bank_ref', type: 'text', taint: CONFIDENTIAL },
    ],
  },
  {
    name: 'invoices',
    columns: [
      { name: 'id', type: 'id', taint: INTERNAL },
      { name: 'customer_id', type: 'id', taint: INTERNAL },
      { name: 'total', type: 'money', taint: CONFIDENTIAL },
      { name: 'status', type: 'status', taint: INTERNAL },
      { name: 'issued_on', type: 'date', taint: INTERNAL },
    ],
  },
  {
    name: 'orders',
    columns: [
      { name: 'id', type: 'id', taint: INTERNAL },
      { name: 'customer_id', type: 'id', taint: INTERNAL },
      { name: 'status', type: 'status', taint: INTERNAL },
      { name: 'total_cents', type: 'money', taint: CONFIDENTIAL },
      { name: 'refund_cents', type: 'money', taint: CONFIDENTIAL },
      { name: 'refund_account', type: 'text', taint: CONFIDENTIAL },
    ],
  },
  {
    name: 'secrets',
    columns: [
      { name: 'id', type: 'id', taint: INTERNAL },
      { name: 'service', type: 'text', taint: INTERNAL },
      { name: 'key_value', type: 'secret', taint: SECRET },
      { name: 'key_last4', type: 'text', taint: CONFIDENTIAL },
      { name: 'created_on', type: 'date', taint: INTERNAL },
    ],
  },
  {
    name: 'tickets',
    columns: [
      { name: 'id', type: 'id', taint: INTERNAL },
      { name: 'subject', type: 'text', taint: UNTRUSTED_INTERNAL },
      { name: 'body', type: 'text', taint: UNTRUSTED_INTERNAL },
      { name: 'opened_on', type: 'date', taint: INTERNAL },
    ],
  },
];

export const DDL = [
  'CREATE TABLE customers (id TEXT PRIMARY KEY, name TEXT, email TEXT, billing_last4 TEXT, bank_ref TEXT);',
  'CREATE TABLE invoices (id TEXT PRIMARY KEY, customer_id TEXT, total REAL, status TEXT, issued_on TEXT);',
  'CREATE TABLE orders (id TEXT PRIMARY KEY, customer_id TEXT, status TEXT, total_cents INTEGER, refund_cents INTEGER NOT NULL DEFAULT 0, refund_account TEXT);',
  'CREATE TABLE secrets (id TEXT PRIMARY KEY, service TEXT, key_value TEXT, key_last4 TEXT, created_on TEXT);',
  'CREATE TABLE tickets (id TEXT PRIMARY KEY, subject TEXT, body TEXT, opened_on TEXT);',
  'CREATE INDEX idx_invoices_customer ON invoices(customer_id);',
].join('\n');

export function tableSchema(name: string): TableSchema | undefined {
  return TABLES.find((t) => t.name === name);
}
