import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { PolicyEngine } from '@aegis/runtime';
import { PolicyEditor } from './PolicyEditor';

describe('PolicyEditor', () => {
  it('lists every reference monitor rule with its state', () => {
    const policy = new PolicyEngine();
    render(
      <PolicyEditor
        policy={policy}
        onToggle={() => undefined}
        onParameter={() => undefined}
        onReset={() => undefined}
        firedRules={[]}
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
        firedRules={[]}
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
        firedRules={['block_secret_to_external_sink']}
      />,
    );
    expect(screen.getAllByText('fired').length).toBe(1);
  });
});
