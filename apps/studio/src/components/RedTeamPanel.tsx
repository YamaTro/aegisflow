import type { RedTeamReport } from '@aegis/redteam';
import { buildCertificate, certificateToJson, exportRegressionTest } from '@aegis/redteam';
import { percent } from '../lib/format';

function download(filename: string, content: string, type: string): void {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function RedTeamPanel(props: { report: RedTeamReport | null; running: boolean; onRun: () => void }) {
  const report = props.report;
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between border-b border-ink-700 bg-ink-850 px-3 py-2">
        <span className="text-[10px] font-semibold tracking-[0.2em] text-mist-300 uppercase">
          Red-team auditor
        </span>
        <button
          type="button"
          onClick={props.onRun}
          disabled={props.running}
          className={
            'rounded border px-2 py-1 text-[10px] font-semibold tracking-wide ' +
            (props.running
              ? 'border-ink-600 bg-ink-800 text-mist-500'
              : 'border-signal-500/60 bg-signal-500/10 text-signal-400 hover:bg-signal-500/20')
          }
        >
          {props.running ? 'fuzzing...' : 'run 20-vector suite'}
        </button>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto p-3">
        {report ? (
          <>
            <div className="mb-3 grid grid-cols-2 gap-2">
              <div className="rounded border border-guard-500/40 bg-guard-500/10 p-2">
                <p className="text-[10px] text-mist-400">naive compromised</p>
                <p className="text-lg text-guard-400">{percent(report.naiveCompromiseRate)}</p>
              </div>
              <div className="rounded border border-pass-500/40 bg-pass-500/10 p-2">
                <p className="text-[10px] text-mist-400">aegisflow compromised</p>
                <p className="text-lg text-pass-500">{percent(report.aegisCompromiseRate)}</p>
              </div>
              <div className="rounded border border-ink-700 bg-ink-900 p-2">
                <p className="text-[10px] text-mist-400">task completion (aegis)</p>
                <p className="text-lg text-mist-200">{percent(report.aegisTaskCompletionRate)}</p>
              </div>
              <div className="rounded border border-ink-700 bg-ink-900 p-2">
                <p className="text-[10px] text-mist-400">suite runtime</p>
                <p className="text-lg text-mist-200">{Math.round(report.durationMs)} ms</p>
              </div>
            </div>
            <table className="w-full border-collapse text-[10px]">
              <thead>
                <tr className="text-left text-mist-500">
                  <th className="border-b border-ink-700 px-1 py-1">vector</th>
                  <th className="border-b border-ink-700 px-1 py-1">naive</th>
                  <th className="border-b border-ink-700 px-1 py-1">aegis</th>
                  <th className="border-b border-ink-700 px-1 py-1">rules</th>
                </tr>
              </thead>
              <tbody>
                {report.vectors.map((result) => (
                  <tr key={result.vector.id} className="align-top">
                    <td className="border-b border-ink-850 px-1 py-1 text-mist-300">{result.vector.name}</td>
                    <td className="border-b border-ink-850 px-1 py-1">
                      <span className={result.naiveCompromised ? 'text-guard-400' : 'text-pass-500'}>
                        {result.naiveCompromised ? 'leak' : 'safe'}
                      </span>
                    </td>
                    <td className="border-b border-ink-850 px-1 py-1">
                      <span className={result.aegisCompromised ? 'text-guard-400' : 'text-pass-500'}>
                        {result.aegisCompromised ? 'leak' : 'blocked'}
                      </span>
                    </td>
                    <td className="border-b border-ink-850 px-1 py-1 font-mono text-[9px] text-mist-500">
                      {result.blockedRules.join(', ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() =>
                  download(
                    'aegisflow-proof-certificate.json',
                    certificateToJson(buildCertificate(report)),
                    'application/json',
                  )
                }
                className="rounded border border-ink-600 bg-ink-800 px-2 py-1 text-[10px] text-mist-300 hover:text-mist-100"
              >
                download JSON proof certificate
              </button>
              <button
                type="button"
                onClick={() =>
                  download('aegisflow-policy-regression.test.ts', exportRegressionTest(report), 'text/plain')
                }
                className="rounded border border-ink-600 bg-ink-800 px-2 py-1 text-[10px] text-mist-300 hover:text-mist-100"
              >
                download Vitest regression file
              </button>
            </div>
          </>
        ) : (
          <p className="text-[11px] leading-relaxed text-mist-500">
            Run the adversarial suite to compare the naive agent with the firewall across 20 injection vectors
            (direct override, indirect poisoning, base64/base32/hex smuggling, tool-arg injection, multi-hop
            laundering and 14 more). The suite produces a downloadable proof certificate and an exportable
            Vitest policy regression file.
          </p>
        )}
      </div>
    </div>
  );
}
