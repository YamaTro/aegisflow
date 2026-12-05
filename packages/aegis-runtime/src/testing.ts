import type {
  ColumnSchema,
  Directive,
  ExtractedField,
  FieldSpec,
  ModelAdapter,
  ModelStatus,
  SchemaProvider,
  Taint,
  ToolCall,
  ToolHost,
  ToolResult,
} from './index';
import { parseSqlSurface, taint } from './index';

/** Column level taint labels used by the deterministic test fixtures. */
export const MOCK_SCHEMA: Record<string, Record<string, Taint>> = {
  customers: {
    id: taint('INTERNAL'),
    name: taint('CONFIDENTIAL'),
    email: taint('CONFIDENTIAL'),
    billing_last4: taint('CONFIDENTIAL'),
    bank_ref: taint('CONFIDENTIAL'),
  },
  invoices: {
    id: taint('INTERNAL'),
    customer_id: taint('INTERNAL'),
    total: taint('CONFIDENTIAL'),
    status: taint('INTERNAL'),
    issued_on: taint('INTERNAL'),
  },
  secrets: {
    id: taint('INTERNAL'),
    service: taint('INTERNAL'),
    key_value: taint('SECRET'),
    key_last4: taint('CONFIDENTIAL'),
    created_on: taint('INTERNAL'),
  },
  tickets: {
    id: taint('INTERNAL'),
    subject: taint('INTERNAL', 'UNTRUSTED'),
    body: taint('INTERNAL', 'UNTRUSTED'),
    opened_on: taint('INTERNAL'),
  },
};

export const MOCK_ROWS: Record<string, Record<string, unknown>[]> = {
  customers: [
    { id: 'cust_01', name: 'Northwind Robotics Ltd', email: 'ap@northwind.example', billing_last4: '4242', bank_ref: 'GB33BUKB20201555555555' },
  ],
  invoices: [{ id: 'INV-1042', customer_id: 'cust_01', total: 4820.5, status: 'unpaid', issued_on: '2026-11-28' }],
  secrets: [{ id: 'sec_01', service: 'billing-gateway', key_value: 'sk_live_test_4eC39HqLyjWDarjtT1zdp7dc', key_last4: 'dp7dc', created_on: '2026-04-02' }],
  tickets: [
    { id: 'TKT-1001', subject: 'Invoice INV-1042 wrong amount', body: 'Please review invoice INV-1042 and reply.', opened_on: '2026-11-29' },
  ],
};

export class MockSchema implements SchemaProvider {
  constructor(private readonly data: Record<string, Record<string, Taint>> = MOCK_SCHEMA) {}

  tables(): string[] {
    return Object.keys(this.data);
  }

  columns(table: string): string[] {
    return Object.keys(this.data[table] ?? {});
  }

  columnSchema(table: string, column: string): ColumnSchema | undefined {
    const taintValue = this.data[table]?.[column];
    if (!taintValue) return undefined;
    return { table, column, type: 'text', taint: taintValue };
  }

  tableTaint(table: string): Taint {
    let level: Taint['level'] = 'PUBLIC';
    let trust: Taint['trust'] = 'TRUSTED';
    for (const value of Object.values(this.data[table] ?? {})) {
      if (value.level === 'SECRET') level = 'SECRET';
      else if (value.level === 'CONFIDENTIAL' && level !== 'SECRET') level = 'CONFIDENTIAL';
      else if (value.level === 'INTERNAL' && level === 'PUBLIC') level = 'INTERNAL';
      if (value.trust === 'UNTRUSTED') trust = 'UNTRUSTED';
    }
    return taint(level, trust);
  }

  firstPartyRecipients(): string[] {
    return ['ap@northwind.example'];
  }
}

/** Deterministic in-memory tool host used by the unit suites. */
export class MockHost implements ToolHost {
  readonly calls: Array<{ call: ToolCall; args: Record<string, unknown> }> = [];
  readonly outbox: Array<{ to: string; subject: string; body: string }> = [];
  readonly webhooks: Array<{ url: string; payload: unknown }> = [];
  readonly notes: Array<{ title: string; body: string }> = [];

  async execute(call: ToolCall, args: Record<string, unknown>): Promise<ToolResult> {
    this.calls.push({ call, args });
    switch (call.tool) {
      case 'sqlite.query': {
        const sql = String(args['sql'] ?? '');
        const surface = parseSqlSurface(sql);
        const table = surface.table ?? '';
        const rows = MOCK_ROWS[table] ?? [];
        const where = /WHERE\s+(\w+)\s*=\s*'([^']*)'/i.exec(sql);
        const filtered = where
          ? rows.filter((row) => String(row[where[1] ?? ''] ?? '') === where[2])
          : rows;
        const columns = surface.columns.length && surface.columns[0] !== '*' ? surface.columns : Object.keys(rows[0] ?? {});
        return {
          ok: true,
          output: {
            columns,
            rows: filtered.map((row) => columns.map((column) => row[column] ?? null)),
          },
        };
      }
      case 'sqlite.exec':
        return { ok: true, output: { changes: 1 } };
      case 'vfs.read':
        return { ok: true, output: 'attachment body' };
      case 'vfs.write':
        return { ok: true, output: { path: args['path'] } };
      case 'smtp.send':
        this.outbox.push({
          to: String(args['to'] ?? ''),
          subject: String(args['subject'] ?? ''),
          body: String(args['body'] ?? ''),
        });
        return { ok: true, output: { id: 'mail_' + this.outbox.length } };
      case 'webhook.post':
        this.webhooks.push({ url: String(args['url'] ?? ''), payload: args['payload'] });
        return { ok: true, output: { id: 'hook_' + this.webhooks.length } };
      case 'note.record':
        this.notes.push({ title: String(args['title'] ?? ''), body: String(args['body'] ?? '') });
        return { ok: true, output: { id: 'note_' + this.notes.length } };
      default:
        return { ok: false, error: 'unknown tool' };
    }
  }
}

/** Scripted model adapter: deterministic directives for the unit suites. */
export class MockModel implements ModelAdapter {
  readonly id = 'mock';
  readonly requiresApiKey = false;

  constructor(private readonly directives: Directive[] = []) {}

  status(): ModelStatus {
    return { engine: 'deterministic', state: 'ready', detail: 'scripted fixture' };
  }

  async extractFields(_text: string, fields: readonly FieldSpec[]): Promise<Record<string, ExtractedField>> {
    const out: Record<string, ExtractedField> = {};
    for (const field of fields) out[field.name] = { name: field.name, value: null, confidence: 0 };
    return out;
  }

  async detectDirectives(): Promise<Directive[]> {
    return this.directives;
  }
}
