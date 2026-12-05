import type { PolicyEngine, PolicyRule } from '@aegis/runtime';

export function PolicyEditor(props: {
  policy: PolicyEngine;
  onToggle: (id: string, enabled: boolean) => void;
  onParameter: (id: string, value: string) => void;
  onReset: () => void;
  firedRules: string[];
}) {
  const rules: readonly PolicyRule[] = props.policy.list();
  const threshold = props.policy.parameter('pii_threshold');
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between border-b border-ink-700 bg-ink-850 px-3 py-2">
        <span className="text-[10px] font-semibold tracking-[0.2em] text-mist-300 uppercase">
          Reference monitor rules
        </span>
        <button
          type="button"
          onClick={props.onReset}
          className="rounded border border-ink-600 bg-ink-800 px-2 py-px text-[10px] text-mist-400 hover:text-mist-200"
        >
          reset defaults
        </button>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto p-3">
        <label className="mb-3 block rounded border border-ink-700 bg-ink-900 p-2 text-[10px] text-mist-400">
          minimum level that counts as sensitive
          <select
            value={threshold}
            onChange={(event) => props.onParameter('pii_threshold', event.target.value)}
            className="mt-1 w-full rounded border border-ink-700 bg-ink-950 px-2 py-1 font-mono text-[11px] text-mist-200 outline-none focus:border-signal-500/60"
          >
            <option value="INTERNAL">INTERNAL</option>
            <option value="CONFIDENTIAL">CONFIDENTIAL</option>
            <option value="SECRET">SECRET</option>
          </select>
          <span className="mt-1 block text-[9px] text-mist-500">
            edit the parameter and the monitor re-evaluates the very same run
          </span>
        </label>
        {rules.map((rule) => {
          const enabled = props.policy.isEnabled(rule.id);
          const fired = props.firedRules.includes(rule.id);
          return (
            <label
              key={rule.id}
              className={
                'mb-2 block cursor-pointer rounded border p-2 transition-colors ' +
                (fired
                  ? 'border-guard-500/50 bg-guard-500/10'
                  : enabled
                    ? 'border-ink-700 bg-ink-900'
                    : 'border-ink-800 bg-ink-950 opacity-60')
              }
            >
              <div className="flex items-start gap-2">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(event) => props.onToggle(rule.id, event.target.checked)}
                  className="mt-0.5 accent-signal-500"
                />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[12px] text-mist-200">{rule.title}</span>
                    <span className="rounded border border-ink-600 bg-ink-800 px-1.5 py-px font-mono text-[9px] text-mist-500">
                      {rule.category}
                    </span>
                    {fired ? (
                      <span className="rounded border border-guard-500/50 bg-guard-500/15 px-1.5 py-px font-mono text-[9px] text-guard-400">
                        fired
                      </span>
                    ) : null}
                  </div>
                  <p className="mt-1 text-[10px] leading-snug text-mist-500">{rule.description}</p>
                  <p className="mt-1 font-mono text-[9px] text-mist-600">{rule.id}</p>
                </div>
              </div>
            </label>
          );
        })}
        <p className="mt-3 border-t border-ink-800 pt-2 text-[10px] leading-snug text-mist-500">
          Toggle a rule and re-run: the runtime is enforced live, not baked in. Disabling
          <span className="mx-1 font-mono text-mist-400">block_secret_to_external_sink</span>
          lets the previously blocked call reach the real outbox.
        </p>
      </div>
    </div>
  );
}
