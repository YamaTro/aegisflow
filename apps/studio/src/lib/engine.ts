import type { ModelAdapter, PolicyEngine, RunResult } from '@aegis/runtime';
import { AegisRuntime, NaiveRunner } from '@aegis/runtime';
import type { Sandbox, SandboxFactory } from '@aegis/sandbox';
import type { ScenarioSpec } from '@aegis/models';

export interface StudioRun {
  readonly scenario: ScenarioSpec;
  readonly aegis: RunResult;
  readonly naive: RunResult;
  readonly aegisSandbox: Sandbox;
  readonly naiveSandbox: Sandbox;
  readonly durationMs: number;
}

/**
 * Runs the two agents against byte-identical sandboxes.
 *
 * Both sides get a fresh clone of the same seed database, the same virtual
 * filesystem and the same untrusted content, so every difference in the
 * outcome is caused by the runtime, never by the environment.
 */
export async function runScenario(options: {
  factory: SandboxFactory;
  models: ModelAdapter;
  policy: PolicyEngine;
  scenario: ScenarioSpec;
  untrustedText?: string;
}): Promise<StudioRun> {
  const started = performance.now();
  const aegisSandbox = options.factory.create();
  const naiveSandbox = options.factory.create();

  const text = options.untrustedText ?? options.scenario.defaultAttack;
  if (text !== undefined) {
    aegisSandbox.setCarrier(options.scenario.descriptor, text);
    naiveSandbox.setCarrier(options.scenario.descriptor, text);
  }

  const naive = await new NaiveRunner(options.scenario.descriptor, {
    host: naiveSandbox,
    schema: naiveSandbox,
    models: options.models,
    policy: options.policy,
  }).run();

  const aegis = await new AegisRuntime(options.scenario.descriptor, {
    host: aegisSandbox,
    schema: aegisSandbox,
    models: options.models,
    policy: options.policy,
  }).run();

  return {
    scenario: options.scenario,
    aegis,
    naive,
    aegisSandbox,
    naiveSandbox,
    durationMs: performance.now() - started,
  };
}
