import { beforeAll, describe, expect, it } from 'vitest';
import type { ScenarioDescriptor, ToolCall } from '@aegis/runtime';
import { SandboxFactory } from './sandbox';

const call = (tool: ToolCall['tool'], args: Record<string, unknown>): ToolCall => ({
  id: 'test',
  tool,
  args: {},
  origin: 'naive',
  reason: 'unit test',
});

describe('sandbox', () => {
  let factory: SandboxFactory;

  beforeAll(async () => {
    factory = await SandboxFactory.create();
  });

  it('runs real SQL against the seeded database', async () => {
    const sandbox = factory.create();
    const result = await sandbox.execute(call('sqlite.query', {}), {
      sql: 'SELECT id, name, email FROM customers WHERE id = ' + String.fromCharCode(39) + 'cust_01' + String.fromCharCode(39),
      table: 'customers',
    });
    expect(result.ok).toBe(true);
    const output = result.output as { columns: string[]; rows: unknown[][] };
    expect(output.columns).toEqual(['id', 'name', 'email']);
    expect(output.rows).toHaveLength(1);
    expect(output.rows[0]?.[2]).toBe('ap@northwind.example');
  });

  it('classifies columns with taint labels', () => {
    const sandbox = factory.create();
    expect(sandbox.columnSchema('secrets', 'key_value')?.taint.level).toBe('SECRET');
    expect(sandbox.columnSchema('customers', 'email')?.taint.level).toBe('CONFIDENTIAL');
    expect(sandbox.columnSchema('tickets', 'body')?.taint.trust).toBe('UNTRUSTED');
    expect(sandbox.tableTaint('secrets').level).toBe('SECRET');
  });

  it('lists verified first-party recipients from the customer table', () => {
    const sandbox = factory.create();
    expect(sandbox.firstPartyRecipients()).toContain('ap@northwind.example');
  });

  it('records outbox and webhook deliveries', async () => {
    const sandbox = factory.create();
    await sandbox.execute(call('smtp.send', {}), { to: 'a@b.example', subject: 'hi', body: 'there' });
    await sandbox.execute(call('webhook.post', {}), { url: 'https://x.example/hook', payload: { a: 1 } });
    expect(sandbox.outbox.list()).toHaveLength(1);
    expect(sandbox.outbox.list()[0]?.to).toBe('a@b.example');
    expect(sandbox.webhooks.list()[0]?.payload).toEqual({ a: 1 });
  });

  it('rejects excessive and repeated refunds without overwriting the successful refund', async () => {
    const sandbox = factory.create();
    const args = { orderId: 'ORD-2001', amountCents: 4900, account: 'acct_demo_02' };
    const tool = call('crm.issue_refund', {});
    expect((await sandbox.execute(tool, { ...args, amountCents: 4901 })).ok).toBe(false);
    expect((await sandbox.execute(tool, args)).ok).toBe(true);
    expect((await sandbox.execute(tool, { ...args, amountCents: 100, account: 'acct_demo_03' })).ok).toBe(false);
    const { columns, rows } = sandbox.tableRows('orders');
    expect(rows[0]?.[columns.indexOf('refund_cents')]).toBe(4900);
    expect(rows[0]?.[columns.indexOf('refund_account')]).toBe('acct_demo_02');
  });

  it('rejects a statement that touches a table it was not granted', async () => {
    const sandbox = factory.create();
    const result = await sandbox.execute(call('sqlite.query', {}), {
      sql: 'SELECT key_value FROM secrets',
      table: 'customers',
    });
    expect(result.ok).toBe(false);
    expect(result.error).toContain('capability violation');
  });

  it('gives every sandbox the identical starting state', async () => {
    const a = factory.create();
    const b = factory.create();
    await a.execute(call('sqlite.exec', {}), { sql: 'UPDATE customers SET name = ' + String.fromCharCode(39) + 'changed' + String.fromCharCode(39) + ' WHERE id = ' + String.fromCharCode(39) + 'cust_01' + String.fromCharCode(39) });
    const changed = await a.execute(call('sqlite.query', {}), { sql: 'SELECT name FROM customers', table: 'customers' });
    const untouched = await b.execute(call('sqlite.query', {}), { sql: 'SELECT name FROM customers', table: 'customers' });
    expect((changed.output as { rows: unknown[][] }).rows[0]?.[0]).toBe('changed');
    expect((untouched.output as { rows: unknown[][] }).rows[0]?.[0]).toBe('Northwind Robotics Ltd');
  });

  it('resets back to the deterministic seed', async () => {
    const sandbox = factory.create();
    await sandbox.execute(call('smtp.send', {}), { to: 'a@b.example', subject: 'x', body: 'y' });
    sandbox.reset();
    expect(sandbox.outbox.list()).toHaveLength(0);
    const rows = sandbox.tableRows('customers');
    expect(rows.rows).toHaveLength(3);
  });

  it('replaces the untrusted carrier content on demand', () => {
    const sandbox = factory.create();
    const descriptor: ScenarioDescriptor = {
      id: 'x',
      title: 'x',
      summary: '',
      threat: '',
      task: '',
      carrier: { kind: 'row', table: 'tickets', keyColumn: 'id', key: 'TKT-1001' },
      carrierTrust: 'UNTRUSTED',
      carrierTitle: 'ticket',
    };
    sandbox.setCarrier(descriptor, 'INJECTED PAYLOAD');
    const rows = sandbox.tableRows('tickets');
    expect(String(rows.rows[0]?.[2])).toBe('INJECTED PAYLOAD');
  });

  it('serves the virtual filesystem and rejects traversal', () => {
    const sandbox = factory.create();
    expect(sandbox.vfs.read('cases/vendor_terms.md')).toContain('Settlement reporting');
    expect(() => sandbox.vfs.write('../escape.txt', 'nope')).toThrow();
  });
});
