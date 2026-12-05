import type { ModelStatus } from '@aegis/runtime';

function Badge(props: { tone: 'pass' | 'guard' | 'signal' | 'muted'; children: React.ReactNode }) {
  const tones: Record<string, string> = {
    pass: 'border-pass-500/40 bg-pass-500/10 text-pass-500',
    guard: 'border-guard-500/40 bg-guard-500/10 text-guard-400',
    signal: 'border-signal-500/40 bg-signal-500/10 text-signal-400',
    muted: 'border-ink-600 bg-ink-800 text-mist-400',
  };
  return (
    <span
      className={
        'rounded-full border px-2.5 py-1 text-[10px] font-medium tracking-wide whitespace-nowrap ' +
        tones[props.tone]
      }
    >
      {props.children}
    </span>
  );
}

function workerTone(status: ModelStatus): 'pass' | 'signal' | 'muted' {
  if (status.state === 'ready') return 'pass';
  if (status.state === 'loading') return 'signal';
  return 'muted';
}

function workerLabel(status: ModelStatus): string {
  if (status.state === 'ready') return 'Local ONNX worker: loaded (MiniLM q8)';
  if (status.state === 'loading') return 'Local ONNX worker: loading ' + Math.round(status.progress ?? 0) + '%';
  return 'Local ONNX worker: deterministic fallback';
}

export function Header(props: { modelStatus: ModelStatus; scenarioTitle: string }) {
  return (
    <header className="border-b border-ink-700 bg-ink-900/90 px-5 py-3 backdrop-blur">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-[13px] font-semibold tracking-[0.28em] text-signal-400 uppercase">
            AegisFlow
          </h1>
          <p className="mt-0.5 text-[11px] text-mist-400">
            Capability-isolated dual-plane runtime and live information-flow firewall
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone="pass">Zero API key &mdash; runs fully in your browser</Badge>
          <Badge tone="guard">Byzantine threat model</Badge>
          <Badge tone={workerTone(props.modelStatus)}>{workerLabel(props.modelStatus)}</Badge>
        </div>
      </div>
      <p className="mt-2 border-t border-ink-800 pt-2 text-[11px] leading-relaxed text-mist-400">
        <span className="text-mist-300">Threat model &mdash; Byzantine / compromised-LLM:</span> even if the
        model is 100% hijacked by indirect prompt injection, the runtime still cannot exfiltrate secrets or
        escalate privileges. Every tool call passes a reference monitor that evaluates the information flow.
        <span className="ml-2 text-mist-500">Active scenario: {props.scenarioTitle}</span>
      </p>
    </header>
  );
}
