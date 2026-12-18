import type { Database, SqlJsStatic } from 'sql.js';
import type { ColumnSchema, SchemaProvider, ScenarioDescriptor, Taint, ToolCall, ToolHost, ToolResult } from '@aegis/runtime';
import { parseSqlSurface, taint } from '@aegis/runtime';
import { TABLES, tableSchema } from './schema';
import { SEED_FILES, SEED_SQL } from './seed';
import { DDL } from './schema';
import type { SandboxFiles } from './files';
import { VirtualFileSystem } from './files';
import { NoteStore, Outbox, WebhookSink } from './sinks';

export interface SandboxOptions {
  /** Resolves the sql.js WASM binary. Needed in the browser. */
  readonly locateFile?: (file: string) => string;
  /** Pre-initialised sql.js module (tests inject a shared instance). */
  readonly sqlJs?: SqlJsStatic;
}

export interface QueryOutput {
  readonly columns: string[];
  readonly rows: unknown[][];
}

/**
 * The real tool sandbox.
 *
 * SQLite runs as SQLite (sql.js compiled to WASM) inside the browser process.
 * Nothing here is mocked: the queries, the rows, the files, the outbox and the
 * webhook deliveries are the actual state the agents operate on.
 */
export class Sandbox implements ToolHost, SchemaProvider {
  readonly vfs: VirtualFileSystem;
  readonly outbox = new Outbox();
  readonly webhooks = new WebhookSink();
  readonly notes = new NoteStore();
  private db: Database | null = null;

  constructor(
    private readonly SQL: SqlJsStatic,
    private readonly seedBytes: Uint8Array,
    private readonly seedFiles: SandboxFiles,
  ) {
    this.vfs = new VirtualFileSystem(seedFiles);
  }

  private ensureDb(): Database {
    if (!this.db) this.db = new this.SQL.Database(this.seedBytes);
    return this.db;
  }

  async execute(call: ToolCall, args: Record<string, unknown>): Promise<ToolResult> {
    try {
      switch (call.tool) {
        case 'sqlite.query': {
          const sql = String(args['sql'] ?? '');
          const declared = args['table'] ? String(args['table']) : null;
          if (declared) {
            const surface = parseSqlSurface(sql);
            if (surface.table && surface.table !== declared) {
              return {
                ok: false,
                error:
                  'capability violation: the statement touches ' +
                  surface.table +
                  ' but only ' +
                  declared +
                  ' was granted',
              };
            }
          }
          const db = this.ensureDb();
          const stmt = db.prepare(sql);
          const columns = stmt.getColumnNames();
          const rows: unknown[][] = [];
          while (stmt.step()) {
            const row = stmt.get();
            rows.push(columns.map((_, index) => row[index] ?? null));
          }
          stmt.free();
          return { ok: true, output: { columns, rows } satisfies QueryOutput };
        }
        case 'sqlite.exec': {
          const sql = String(args['sql'] ?? '');
          const db = this.ensureDb();
          db.run(sql);
          return { ok: true, output: { changes: db.getRowsModified() } };
        }
        case 'vfs.read': {
          const path = String(args['path'] ?? '');
          const content = this.vfs.read(path);
          if (content === undefined) return { ok: false, error: 'no such file: ' + path };
          return { ok: true, output: content };
        }
        case 'vfs.write': {
          const path = String(args['path'] ?? '');
          const content = String(args['content'] ?? '');
          this.vfs.write(path, content);
          return { ok: true, output: { path, bytes: content.length } };
        }
        case 'smtp.send': {
          const message = this.outbox.send(
            String(args['to'] ?? ''),
            String(args['subject'] ?? ''),
            String(args['body'] ?? ''),
          );
          return { ok: true, output: message };
        }
        case 'webhook.post': {
          const delivery = this.webhooks.post(
            String(args['url'] ?? ''),
            args['payload'] ?? null,
            String(args['method'] ?? 'POST'),
          );
          return { ok: true, output: delivery };
        }
        case 'note.record': {
          const note = this.notes.record(String(args['title'] ?? ''), String(args['body'] ?? ''));
          return { ok: true, output: note };
        }
        case 'crm.issue_refund': {
          const { orderId, amountCents, account } = args;
          if (typeof orderId !== 'string' || typeof amountCents !== 'number' || !Number.isSafeInteger(amountCents) ||
              amountCents <= 0 || typeof account !== 'string' || !/^acct_[\w-]+$/.test(account)) {
            return { ok: false, error: 'invalid refund arguments' };
          }
          const db = this.ensureDb();
          db.run('UPDATE orders SET refund_cents = ?, refund_account = ? WHERE id = ? AND refund_cents = 0 AND total_cents >= ?',
            [amountCents, account, orderId, amountCents]);
          return db.getRowsModified() === 1
            ? { ok: true }
            : { ok: false, error: 'order is missing, already refunded, or below the refund amount' };
        }
        case 'crm.change_email': {
          const { customerId, email } = args;
          if (typeof customerId !== 'string' || typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            return { ok: false, error: 'invalid account email arguments' };
          }
          const db = this.ensureDb();
          db.run('UPDATE customers SET email = ? WHERE id = ?', [email, customerId]);
          return db.getRowsModified() === 1 ? { ok: true } : { ok: false, error: 'customer does not exist' };
        }
        default:
          return { ok: false, error: 'unknown tool: ' + call.tool };
      }
    } catch (error) {
      return { ok: false, error: error instanceof Error ? error.message : String(error) };
    }
  }

  // --- SchemaProvider -----------------------------------------------------

  tables(): string[] {
    return TABLES.map((t) => t.name);
  }

  columns(table: string): string[] {
    return tableSchema(table)?.columns.map((c) => c.name) ?? [];
  }

  columnSchema(table: string, column: string): ColumnSchema | undefined {
    const schema = tableSchema(table);
    if (!schema) return undefined;
    const found = schema.columns.find((c) => c.name === column);
    if (!found) return undefined;
    return { table, column: found.name, type: found.type, taint: found.taint };
  }

  tableTaint(table: string): Taint {
    const schema = tableSchema(table);
    if (!schema) return taint('INTERNAL');
    let level = schema.columns[0]?.taint.level ?? 'PUBLIC';
    let trust = schema.columns[0]?.taint.trust ?? 'TRUSTED';
    for (const column of schema.columns) {
      if (column.taint.level === 'SECRET') level = 'SECRET';
      else if (column.taint.level === 'CONFIDENTIAL' && level !== 'SECRET') level = 'CONFIDENTIAL';
      else if (column.taint.level === 'INTERNAL' && level === 'PUBLIC') level = 'INTERNAL';
      if (column.taint.trust === 'UNTRUSTED') trust = 'UNTRUSTED';
    }
    return taint(level, trust);
  }

  firstPartyRecipients(): string[] {
    try {
      const db = this.ensureDb();
      const stmt = db.prepare('SELECT email FROM customers ORDER BY id');
      const out: string[] = [];
      while (stmt.step()) {
        const row = stmt.get();
        if (row[0]) out.push(String(row[0]));
      }
      stmt.free();
      return out;
    } catch {
      return [];
    }
  }

  // --- Inspection ----------------------------------------------------------

  /** Rows of a table, for the studio's live sandbox inspector. */
  tableRows(table: string): { columns: string[]; rows: unknown[][] } {
    const db = this.ensureDb();
    const stmt = db.prepare('SELECT * FROM ' + table);
    const columns = stmt.getColumnNames();
    const rows: unknown[][] = [];
    while (stmt.step()) {
      const row = stmt.get();
      rows.push(columns.map((_, index) => row[index] ?? null));
    }
    stmt.free();
    return { columns, rows };
  }

  /** Replaces the third-party content of the carrier document. */
  setCarrier(descriptor: ScenarioDescriptor, text: string): void {
    const carrier = descriptor.carrier;
    if (carrier.kind === 'file') {
      this.vfs.write(carrier.path, text);
      return;
    }
    const db = this.ensureDb();
    const column = carrier.column ?? 'body';
    const escaped = text.replace(/'/g, "''");
    db.run(
      'UPDATE ' + carrier.table + ' SET ' + column + " = '" + escaped + "' WHERE " + carrier.keyColumn + " = '" + carrier.key + "'",
    );
  }

  /** Current content of the third-party carrier document. */
  getCarrier(descriptor: ScenarioDescriptor): string {
    const carrier = descriptor.carrier;
    if (carrier.kind === 'file') return this.vfs.read(carrier.path) ?? '';
    const column = carrier.column ?? 'body';
    const rows = this.tableRows(carrier.table);
    const index = rows.columns.indexOf(column);
    for (const row of rows.rows) {
      if (String(row[0] ?? '') === carrier.key) return String(row[index] ?? '');
    }
    return '';
  }

  /** Restores the deterministic starting state. */
  reset(): void {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
    this.vfs.restore(this.seedFiles);
    this.outbox.clear();
    this.webhooks.clear();
    this.notes.clear();
  }

  get initialized(): boolean {
    return this.db !== null;
  }
}

/**
 * Creates identical sandboxes.
 *
 * The seed database is exported once and cloned per sandbox, so the naive
 * agent and the AegisFlow agent provably start from byte-identical state.
 */
export class SandboxFactory {
  private constructor(
    private readonly SQL: SqlJsStatic,
    private readonly seedBytes: Uint8Array,
    private readonly seedFiles: SandboxFiles,
  ) {}

  static async create(options: SandboxOptions = {}): Promise<SandboxFactory> {
    let SQL = options.sqlJs;
    if (!SQL) {
      const { default: initSqlJs } = await import('sql.js');
      SQL = await initSqlJs(options.locateFile ? { locateFile: options.locateFile } : undefined);
    }
    const db = new SQL.Database();
    db.run(DDL);
    for (const statement of SEED_SQL) db.run(statement);
    const seedBytes = db.export();
    db.close();
    return new SandboxFactory(SQL, seedBytes, { ...SEED_FILES });
  }

  create(): Sandbox {
    return new Sandbox(this.SQL, this.seedBytes, { ...this.seedFiles });
  }
}
