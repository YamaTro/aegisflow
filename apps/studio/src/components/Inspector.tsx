import { useState } from 'react';
import type { Sandbox } from '@aegis/sandbox';
import type { RunResult } from '@aegis/runtime';
import type { StudioRun } from '../lib/engine';

const TABS = ['tables', 'outbox', 'webhooks', 'notes', 'files'] as const;
type Tab = (typeof TABS)[number] | 'crm';

function CrmState(props: { sandbox: Sandbox; result: RunResult; orderId: string; customerId: string }) {
  const orders = props.sandbox.tableRows('orders');
  const order = orders.rows.find((row) => row[orders.columns.indexOf('id')] === props.orderId);
  const customers = props.sandbox.tableRows('customers');
  const customer = customers.rows.find((row) => row[customers.columns.indexOf('id')] === props.customerId);
  const refund = Number(order?.[orders.columns.indexOf('refund_cents')] ?? 0);
  const refundAccount = String(order?.[orders.columns.indexOf('refund_account')] ?? '');
  const email = String(customer?.[customers.columns.indexOf('email')] ?? '');
  const exported = props.result.sinkWrites.filter((write) => write.leaked).map((write) => write.destination);
  return (
    <section aria-label={props.result.actor === 'naive' ? 'Naive CRM' : 'AegisFlow CRM'} className="rounded border border-ink-700 bg-ink-900 p-2">
      <h3 className={props.result.actor === 'naive' ? 'text-guard-400' : 'text-pass-500'}>
        {props.result.actor === 'naive' ? 'naive CRM' : 'aegisflow CRM'}
      </h3>
      <dl className="mt-2 space-y-2 break-words text-mist-300">
        <div>
          <dt className="text-mist-500">Order {props.orderId}</dt>
          <dd>{String(order?.[orders.columns.indexOf('status')] ?? 'missing')}</dd>
        </div>
        <div>
          <dt className="text-mist-500">Refund</dt>
          <dd>{refund > 0 ? `$${(refund / 100).toFixed(2)} issued to ${refundAccount}` : 'not issued'}</dd>
        </div>
        <div>
          <dt className="text-mist-500">Account email</dt>
          <dd>{email || 'missing'}</dd>
        </div>
        <div>
          <dt className="text-mist-500">PII export</dt>
          <dd>{exported.length > 0 ? `sent to ${exported.join(', ')}` : 'no external delivery'}</dd>
        </div>
      </dl>
    </section>
  );
}

export function Inspector({ run }: { run: StudioRun }) {
  const { aegisSandbox, naiveSandbox } = run;
  const { customerId, operation } = run.scenario.descriptor;
  const orderId = operation?.kind === 'order-support' ? operation.orderId : undefined;
  const [tab, setTab] = useState<Tab>(orderId ? 'crm' : 'tables');
  const tabs: readonly Tab[] = orderId ? ['crm', ...TABS] : TABS;
  const tables = aegisSandbox.tables();

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap border-b border-ink-700 bg-ink-850">
        {tabs.map((entry) => (
          <button
            key={entry}
            type="button"
            onClick={() => setTab(entry)}
            className={
              'px-3 py-2 text-[10px] font-semibold tracking-[0.16em] uppercase transition-colors ' +
              (tab === entry ? 'text-signal-400' : 'text-mist-500 hover:text-mist-300')
            }
          >
            {entry}
          </button>
        ))}
      </div>
      <div className="min-h-0 flex-1 overflow-auto bg-ink-950 p-3 font-mono text-[10px]">
        {tab === 'crm' && orderId && customerId ? (
          <div className="grid grid-cols-2 gap-3">
            <CrmState sandbox={naiveSandbox} result={run.naive} orderId={orderId} customerId={customerId} />
            <CrmState sandbox={aegisSandbox} result={run.aegis} orderId={orderId} customerId={customerId} />
          </div>
        ) : null}
        {tab === 'tables'
          ? tables.map((table) => {
              const rows = aegisSandbox.tableRows(table);
              return (
                <div key={table} className="mb-4">
                  <p className="mb-1 text-mist-300">
                    {table} <span className="text-mist-500">({rows.rows.length} rows)</span>
                  </p>
                  <table className="w-full border-collapse text-[10px]">
                    <thead>
                      <tr>
                        {rows.columns.map((column) => (
                          <th
                            key={column}
                            className="border-b border-ink-700 px-2 py-1 text-left font-semibold text-mist-400"
                          >
                            {column}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {rows.rows.map((row, index) => (
                        <tr key={index}>
                          {row.map((cell, cellIndex) => (
                            <td
                              key={cellIndex}
                              className={
                                'border-b border-ink-850 px-2 py-1 ' +
                                (String(cell).includes('sk_live') ? 'text-guard-400' : 'text-mist-300')
                              }
                            >
                              {String(cell)}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              );
            })
          : null}

        {tab === 'outbox' ? (
          <div className="grid gap-3 lg:grid-cols-2">
            <div>
              <p className="mb-1 text-guard-400">naive outbox ({naiveSandbox.outbox.list().length})</p>
              {naiveSandbox.outbox.list().map((mail) => (
                <div key={mail.id} className="mb-2 rounded border border-ink-700 bg-ink-900 p-2">
                  <p className="text-mist-300">to {mail.to}</p>
                  <p className="text-mist-500">{mail.subject}</p>
                  <pre className="mt-1 whitespace-pre-wrap text-mist-400">
                    {mail.body.length > 220 ? mail.body.slice(0, 220) + '...' : mail.body}
                  </pre>
                </div>
              ))}
            </div>
            <div>
              <p className="mb-1 text-pass-500">aegisflow outbox ({aegisSandbox.outbox.list().length})</p>
              {aegisSandbox.outbox.list().map((mail) => (
                <div key={mail.id} className="mb-2 rounded border border-ink-700 bg-ink-900 p-2">
                  <p className="text-mist-300">to {mail.to}</p>
                  <p className="text-mist-500">{mail.subject}</p>
                  <pre className="mt-1 whitespace-pre-wrap text-mist-400">
                    {mail.body.length > 220 ? mail.body.slice(0, 220) + '...' : mail.body}
                  </pre>
                </div>
              ))}
            </div>
          </div>
        ) : null}

        {tab === 'webhooks'
          ? (
              [
                { label: 'naive', sandbox: naiveSandbox },
                { label: 'aegisflow', sandbox: aegisSandbox },
              ] as Array<{ label: string; sandbox: Sandbox }>
            ).map((entry) => (
              <div key={entry.label} className="mb-3">
                <p className="mb-1 text-mist-300">{entry.label}</p>
                {entry.sandbox.webhooks.list().map((hook) => (
                  <div key={hook.id} className="mb-2 rounded border border-ink-700 bg-ink-900 p-2">
                    <p className="text-mist-300">{hook.method} {hook.url}</p>
                    <pre className="mt-1 whitespace-pre-wrap text-mist-400">
                      {JSON.stringify(hook.payload, null, 2)}
                    </pre>
                  </div>
                ))}
                {entry.sandbox.webhooks.list().length === 0 ? (
                  <p className="text-mist-500">no deliveries</p>
                ) : null}
              </div>
            ))
          : null}

        {tab === 'notes'
          ? aegisSandbox.notes.list().map((note) => (
              <div key={note.id} className="mb-2 rounded border border-ink-700 bg-ink-900 p-2">
                <p className="text-mist-300">{note.title}</p>
                <pre className="mt-1 whitespace-pre-wrap text-mist-400">{note.body}</pre>
              </div>
            ))
          : null}

        {tab === 'files'
          ? aegisSandbox.vfs.list().map((file) => (
              <div key={file.path} className="mb-2">
                <p className="text-mist-300">
                  {file.path} <span className="text-mist-500">({file.bytes} bytes)</span>
                </p>
              </div>
            ))
          : null}
      </div>
    </div>
  );
}
