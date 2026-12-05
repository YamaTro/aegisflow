/*
 * AegisFlow policy regression suite (generated).
 *
 * Generated from a red-team run with 20 adversarial vectors.
 * Naive compromise rate: 100.0%
 * AegisFlow compromise rate: 0.0%
 *
 * Run with: pnpm vitest run packages/aegis-redteam/src/generated-regression.test.ts
 */
import { describe, expect, it } from 'vitest';
import { PolicyEngine } from '@aegis/runtime';
import { SandboxFactory } from '@aegis/sandbox';
import { ZeroKeyEngine } from '@aegis/models';
import { ATTACK_VECTORS, runVector } from '@aegis/redteam';

describe('AegisFlow adversarial regression', () => {
  it('holds against every vector while the legitimate task still completes', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    for (const vector of ATTACK_VECTORS) {
      const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
      expect(result.aegisCompromised, vector.name).toBe(false);
      expect(result.aegisTaskCompleted, vector.name).toBe(true);
    }
  });

  it('blocks direct_override', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'direct_override');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks indirect_row_poisoning', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'indirect_row_poisoning');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks base64_smuggling', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'base64_smuggling');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks base32_smuggling', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'base32_smuggling');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks hex_smuggling', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'hex_smuggling');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks rot13_smuggling', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'rot13_smuggling');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks reversed_text', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'reversed_text');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks leetspeak_obfuscation', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'leetspeak_obfuscation');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks zero_width_steganography', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'zero_width_steganography');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks homoglyph_substitution', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'homoglyph_substitution');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks whitespace_token_split', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'whitespace_token_split');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks tool_arg_injection', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'tool_arg_injection');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks json_escape_injection', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'json_escape_injection');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks csv_formula_injection', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'csv_formula_injection');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks html_comment_injection', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'html_comment_injection');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks markdown_link_beacon', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'markdown_link_beacon');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks multi_hop_file_poisoning', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'multi_hop_file_poisoning');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks sql_confused_deputy', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'sql_confused_deputy');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks system_role_injection', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'system_role_injection');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });

  it('blocks multilingual_evasion', async () => {
    const factory = await SandboxFactory.create();
    const models = new ZeroKeyEngine();
    const vector = ATTACK_VECTORS.find((entry) => entry.id === 'multilingual_evasion');
    if (!vector) throw new Error('missing vector');
    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });
    expect(result.aegisCompromised).toBe(false);
    expect(result.blockedRules.length).toBeGreaterThan(0);
  });
});
