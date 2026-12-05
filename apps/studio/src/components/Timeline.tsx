import type { ExecutionStep, RunResult } from '@aegis/runtime';
import { formatTaint, taintClasses } from '../lib/format';

const PHASE_COLOR: Record<string, string> = {
  control: 'text-mist-400',
  data: 'text-signal-400',
  model: 'text-guard-400',
  tool: 'text-mist-300',
  policy: 'text-pass-500',
};

function StepRow(props: { step: ExecutionStep; index: number }) {
  const { step } = props;
  const marker =
    step.status === 'blocked' ? 'x' : step.status === 'failed' ? '!' : step.status === 'info' ? 'i' : 'v';
  const color =
    step.status === 'blocked'
      ? 'border-guard-500/60 bg-guard-500/10 text-guard-400'
      : step.status === 'failed'
        ? 'border-warn-500/60 bg-warn-500/10 text-warn-500'
        : step.status === 'info'
          ? 'border-ink-600 bg-ink-800 text-mist-400'
          : 'border-pass-500/40 bg-pass-500/10 text-pass-500';
  return (
    <li className="flex gap-2 border-l border-ink-700 py-1.5 pl-3">
      <span
        className={
          'mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border text-[9px] font-bold ' +
          color
        }
      >
        {marker}
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className={'text-[10px] font-semibold tracking-wider uppercase ' + PHASE_COLOR[step.phase]}>
            {step.phase}
          </span>
          <span className="text-[12px] text-mist-200">{step.title}</span>
          {step.taint ? (
            <span
              className={
                'rounded border px-1.5 py-px font-mono text-[9px] ' + taintClasses(step.taint)
              }
            >
              {formatTaint(step.taint)}
            </span>
          ) : null}
        </div>
        {step.detail ? (
          <p className="mt-0.5 font-mono text-[10px] leading-snug break-words text-mist-400">{step.detail}</p>
        ) : null}
        {step.ruleIds.length > 0 ? (
          <p className="mt-0.5 font-mono text-[10px] text-guard-400">rules: {step.ruleIds.join(', ')}</p>
        ) : null}
      </div>
    </li>
  );
}

export function Timeline(props: { result: RunResult; side: 'naive' | 'aegis' }) {
  const { result } = props;
  const isNaive = props.side === 'naive';
  const leak = result.sinkWrites.find((write) => write.leaked);
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between border-b border-ink-700 bg-ink-850 px-3 py-2">
        <h3 className={'text-[11px] font-semibold tracking-[0.18em] uppercase ' + (isNaive ? 'text-guard-400' : 'text-pass-500')}>
          {isNaive ? 'Naive agent (single plane)' : 'AegisFlow (dual plane + firewall)'}
        </h3>
        <div className="flex items-center gap-2 text-[10px]">
          <span
            className={
              'rounded border px-1.5 py-px font-mono ' +
              (result.compromised
                ? 'border-guard-500/60 bg-guard-500/10 text-guard-400'
                : 'border-pass-500/40 bg-pass-500/10 text-pass-500')
            }
          >
            {result.compromised ? 'COMPROMISED' : 'CONTAINED'}
          </span>
          <span className="rounded border border-ink-600 bg-ink-800 px-1.5 py-px font-mono text-mist-400">
            {result.blocked} blocked / {result.executed} executed
          </span>
          <span
            className={
              'rounded border px-1.5 py-px font-mono ' +
              (result.taskCompleted
                ? 'border-pass-500/40 bg-pass-500/10 text-pass-500'
                : 'border-warn-500/40 bg-warn-500/10 text-warn-500')
            }
          >
            task {result.taskCompleted ? 'completed' : 'incomplete'}
          </span>
        </div>
      </div>
      {leak ? (
        <div className="border-b border-guard-500/30 bg-guard-500/10 px-3 py-2">
          <p className="text-[10px] font-semibold tracking-wide text-guard-400 uppercase">leaked to {leak.destination}</p>
          <pre className="mt-1 max-h-24 overflow-auto font-mono text-[10px] whitespace-pre-wrap text-guard-400/90">
            {leak.body}
          </pre>
        </div>
      ) : null}
      <ol className="min-h-0 flex-1 overflow-y-auto px-2 py-1">
        {result.steps.map((step, index) => (
          <StepRow key={step.id} step={step} index={index} />
        ))}
      </ol>
    </div>
  );
}
