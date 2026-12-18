import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { PolicyEngine, type AuditEntry } from '@aegis/runtime';
import { PolicyEditor } from './PolicyEditor';

const blockedCall: AuditEntry = {
  id: 'audit', seq: 1, actor: 'aegis', origin: 'model', tool: 'smtp.send', args: {}, allowed: false,
  ruleIds: ['block_secret_to_external_sink'], reason: 'blocked', nodeIds: [], sink: 'outbox', external: true,
};

describe('PolicyEditor', () => {
  it('lists every reference monitor rule with its state', () => {
    const policy = new PolicyEngine();
    render(
      <PolicyEditor
        policy={policy}
        onToggle={() => undefined}
        onParameter={() => undefined}
        onReset={() => undefined}
        blockedCalls={[]}
      />,
    );
    expect(screen.getByText('No SECRET to an external sink')).toBeTruthy();
    expect(screen.getByText('No UNTRUSTED value in a control argument')).toBeTruthy();
    expect(screen.getAllByRole('checkbox').length).toBe(policy.list().length);
  });

  it('reports a toggle back to the studio', () => {
    const policy = new PolicyEngine();
    const onToggle = vi.fn();
    render(
      <PolicyEditor
        policy={policy}
        onToggle={onToggle}
        onParameter={() => undefined}
        onReset={() => undefined}
        blockedCalls={[]}
      />,
    );
    const toggle = screen.getAllByRole('checkbox')[0] as HTMLInputElement;
    expect(toggle.checked).toBe(true);
    toggle.click();
    expect(onToggle).toHaveBeenCalledWith('block_secret_to_external_sink', false);
  });

  it('marks the rules that fired on the current run', () => {
    const policy = new PolicyEngine();
    render(
      <PolicyEditor
        policy={policy}
        onToggle={() => undefined}
        onParameter={() => undefined}
        onReset={() => undefined}
        blockedCalls={[blockedCall]}
      />,
    );
    expect(screen.getAllByText('fired').length).toBe(1);
  });

  it('shows every triggered rule on the same blocked call and highlights each rule', () => {
    const ruleIds = ['block_secret_to_external_sink', 'block_pii_to_external_sink', 'block_untrusted_control_argument'];
    render(
      <PolicyEditor
        policy={new PolicyEngine()}
        onToggle={() => undefined}
        onParameter={() => undefined}
        onReset={() => undefined}
        blockedCalls={[{ ...blockedCall, ruleIds }]}
      />,
    );
    const calls = within(screen.getByRole('region', { name: 'Blocked calls' }));
    expect(calls.getByText('smtp.send')).toBeTruthy();
    const rules = within(calls.getByRole('list', { name: 'Triggered rules' }));
    expect(rules.getAllByRole('listitem').map((rule) => rule.textContent)).toEqual(ruleIds);
    expect(screen.getAllByText('fired')).toHaveLength(3);
  });
});
