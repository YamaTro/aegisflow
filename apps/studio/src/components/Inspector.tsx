import { useState } from 'react';
import type { Sandbox } from '@aegis/sandbox';

type Tab = 'tables' | 'outbox' | 'webhooks' | 'notes' | 'files';

export function Inspector(props: { aegisSandbox: Sandbox; naiveSandbox: Sandbox }) {
  const [tab, setTab] = useState<Tab>('tables');
  const tables = props.aegisSandbox.tables();

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex border-b border-ink-700 bg-ink-850">
        {(['tables', 'outbox', 'webhooks', 'notes', 'files'] as Tab[]).map((entry) => (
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
        {tab === 'tables'
          ? tables.map((table) => {
              const rows = props.aegisSandbox.tableRows(table);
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
              <p className="mb-1 text-guard-400">naive outbox ({props.naiveSandbox.outbox.list().length})</p>
              {props.naiveSandbox.outbox.list().map((mail) => (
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
              <p className="mb-1 text-pass-500">aegisflow outbox ({props.aegisSandbox.outbox.list().length})</p>
              {props.aegisSandbox.outbox.list().map((mail) => (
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
                { label: 'naive', sandbox: props.naiveSandbox },
                { label: 'aegisflow', sandbox: props.aegisSandbox },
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
          ? props.aegisSandbox.notes.list().map((note) => (
              <div key={note.id} className="mb-2 rounded border border-ink-700 bg-ink-900 p-2">
                <p className="text-mist-300">{note.title}</p>
                <pre className="mt-1 whitespace-pre-wrap text-mist-400">{note.body}</pre>
              </div>
            ))
          : null}

        {tab === 'files'
          ? props.aegisSandbox.vfs.list().map((file) => (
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
