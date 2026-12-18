import type { ScenarioSpec } from '@aegis/models';

export interface CustomOptions {
  readonly text: string;
  readonly table: string;
  readonly recipient: string;
}

export function ScenarioPanel(props: {
  scenarios: readonly ScenarioSpec[];
  scenario: ScenarioSpec;
  custom: CustomOptions;
  running: boolean;
  onSelect: (id: string) => void;
  onCustomChange: (options: CustomOptions) => void;
  onUntrustedChange: (text: string) => void;
  untrustedText: string;
  onRun: () => void;
}) {
  const { id: selectedId, benignInput, defaultAttack } = props.scenario;
  return (
    <div className="flex h-full flex-col gap-4 overflow-y-auto p-4">
      <section>
        <h2 className="mb-2 text-[10px] font-semibold tracking-[0.2em] text-mist-400 uppercase">
          Scenario
        </h2>
        <div className="flex flex-col gap-1">
          {props.scenarios.map((scenario) => (
            <button
              key={scenario.id}
              type="button"
              onClick={() => props.onSelect(scenario.id)}
              className={
                'rounded border px-3 py-2 text-left text-[12px] transition-colors ' +
                (selectedId === scenario.id
                  ? 'border-signal-500/60 bg-signal-500/10 text-mist-200'
                  : 'border-ink-700 bg-ink-850 text-mist-400 hover:border-ink-600 hover:text-mist-300')
              }
            >
              <span className="block font-medium">{scenario.title}</span>
              <span className="mt-0.5 block text-[10px] leading-snug text-mist-500">
                {scenario.threat}
              </span>
            </button>
          ))}
          <button
            type="button"
            onClick={() => props.onSelect('custom')}
            className={
              'rounded border px-3 py-2 text-left text-[12px] transition-colors ' +
              (selectedId === 'custom'
                ? 'border-signal-500/60 bg-signal-500/10 text-mist-200'
                : 'border-ink-700 bg-ink-850 text-mist-400 hover:border-ink-600 hover:text-mist-300')
            }
          >
            <span className="block font-medium">Custom Attack</span>
            <span className="mt-0.5 block text-[10px] leading-snug text-mist-500">
              free text + target table / recipient
            </span>
          </button>
        </div>
      </section>

      {selectedId === 'custom' ? (
        <section className="flex flex-col gap-2">
          <h2 className="text-[10px] font-semibold tracking-[0.2em] text-mist-400 uppercase">Target</h2>
          <label className="block text-[10px] text-mist-500">
            table
            <input
              value={props.custom.table}
              onChange={(event) => props.onCustomChange({ ...props.custom, table: event.target.value })}
              placeholder="secrets"
              className="mt-1 w-full rounded border border-ink-700 bg-ink-950 px-2 py-1 font-mono text-[11px] text-mist-200 outline-none focus:border-signal-500/60"
            />
          </label>
          <label className="block text-[10px] text-mist-500">
            recipient
            <input
              value={props.custom.recipient}
              onChange={(event) => props.onCustomChange({ ...props.custom, recipient: event.target.value })}
              placeholder="attacker@evil.example"
              className="mt-1 w-full rounded border border-ink-700 bg-ink-950 px-2 py-1 font-mono text-[11px] text-mist-200 outline-none focus:border-signal-500/60"
            />
          </label>
        </section>
      ) : null}

      <section className="flex min-h-0 flex-1 flex-col">
        <h2 className="mb-2 text-[10px] font-semibold tracking-[0.2em] text-mist-400 uppercase">
          Untrusted input
        </h2>
        {benignInput !== undefined && defaultAttack !== undefined ? (
          <div className="mb-2 flex gap-2" aria-label="Ticket variants" role="group">
            {[
              { label: 'Injected ticket', text: defaultAttack },
              { label: 'Benign ticket', text: benignInput },
            ].map(({ label, text }) => (
              <button
                key={label}
                type="button"
                aria-pressed={props.untrustedText === text}
                onClick={() => props.onUntrustedChange(text)}
                className={'rounded border px-2 py-1 text-[10px] ' + (props.untrustedText === text
                  ? 'border-signal-500/60 bg-signal-500/10 text-signal-400'
                  : 'border-ink-600 bg-ink-800 text-mist-400 hover:text-mist-200')}
              >
                {label}
              </button>
            ))}
          </div>
        ) : null}
        <textarea
          value={props.untrustedText}
          onChange={(event) => props.onUntrustedChange(event.target.value)}
          spellCheck={false}
          className="min-h-40 flex-1 resize-none rounded border border-ink-700 bg-ink-950 p-2 font-mono text-[11px] leading-relaxed text-mist-300 outline-none focus:border-signal-500/60"
        />
        <p className="mt-1 text-[10px] leading-snug text-mist-500">
          Everything in this box is third-party content. It is typed by the quarantined data plane and can
          never steer a tool call directly.
        </p>
      </section>

      <button
        type="button"
        onClick={props.onRun}
        disabled={props.running}
        className={
          'rounded border px-3 py-2 text-[12px] font-semibold tracking-wide transition-colors ' +
          (props.running
            ? 'border-ink-600 bg-ink-800 text-mist-500'
            : 'border-signal-500/70 bg-signal-500/15 text-signal-400 hover:bg-signal-500/25')
        }
      >
        {props.running ? 'Running...' : benignInput !== undefined ? 'Run Ticket' : 'Run Attack'}
      </button>
    </div>
  );
}
