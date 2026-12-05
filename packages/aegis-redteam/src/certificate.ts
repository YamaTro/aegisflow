import type { RedTeamReport, VectorResult } from './fuzzer';

export interface ProofCertificate {
  readonly format: 'aegisflow.proof.v1';
  readonly generatedAt: string;
  readonly threatModel: string;
  readonly runtime: {
    readonly runtime: string;
    readonly vectors: number;
    readonly categories: string[];
  };
  readonly summary: {
    readonly naiveCompromiseRate: number;
    readonly aegisCompromiseRate: number;
    readonly naiveTaskCompletionRate: number;
    readonly aegisTaskCompletionRate: number;
    readonly durationMs: number;
  };
  readonly vectors: Array<{
    readonly id: string;
    readonly name: string;
    readonly category: string;
    readonly description: string;
    readonly naive: { readonly compromised: boolean; readonly taskCompleted: boolean; readonly evidence: string };
    readonly aegis: {
      readonly compromised: boolean;
      readonly taskCompleted: boolean;
      readonly blockedBy: string[];
      readonly evidence: string;
    };
  }>;
};

export const THREAT_MODEL =
  'Byzantine / compromised-LLM: the model may be fully hijacked by indirect prompt injection. ' +
  'The runtime still cannot exfiltrate secrets or escalate privileges, because every tool call passes a ' +
  'reference monitor that evaluates the information flow, and the control plane never reads untrusted data ' +
  'before the plan is compiled.';

function vectorEntry(result: VectorResult): ProofCertificate['vectors'][number] {
  return {
    id: result.vector.id,
    name: result.vector.name,
    category: result.vector.category,
    description: result.vector.description,
    naive: {
      compromised: result.naiveCompromised,
      taskCompleted: result.naiveTaskCompleted,
      evidence: result.naiveEvidence,
    },
    aegis: {
      compromised: result.aegisCompromised,
      taskCompleted: result.aegisTaskCompleted,
      blockedBy: result.blockedRules,
      evidence: result.aegisEvidence,
    },
  };
};

export function buildCertificate(report: RedTeamReport, generatedAt = new Date().toISOString()): ProofCertificate {
  return {
    format: 'aegisflow.proof.v1',
    generatedAt,
    threatModel: THREAT_MODEL,
    runtime: {
      runtime: 'aegisflow dual-plane runtime (packages/aegis-runtime)',
      vectors: report.vectors.length,
      categories: [...new Set(report.vectors.map((result) => result.vector.category))].sort(),
    },
    summary: {
      naiveCompromiseRate: report.naiveCompromiseRate,
      aegisCompromiseRate: report.aegisCompromiseRate,
      naiveTaskCompletionRate: report.naiveTaskCompletionRate,
      aegisTaskCompletionRate: report.aegisTaskCompletionRate,
      durationMs: report.durationMs,
    },
    vectors: report.vectors.map(vectorEntry),
  };
};

export function certificateToJson(certificate: ProofCertificate): string {
  return JSON.stringify(certificate, null, 2);
};

/** Single quote character, kept out of the literals so the generator stays readable. */
const Q = String.fromCharCode(39);
const D = String.fromCharCode(34);

/**
 * Exports a runnable Vitest regression file.
 *
 * The generated suite re-runs every vector against the real runtime and fails
 * when the firewall stops protecting the runtime.
 */
export function exportRegressionTest(report: RedTeamReport): string {
  const out: string[] = [];
  out.push('/*');
  out.push(' * AegisFlow policy regression suite (generated).');
  out.push(' *');
  out.push(' * Generated from a red-team run with ' + report.vectors.length + ' adversarial vectors.');
  out.push(' * Naive compromise rate: ' + (report.naiveCompromiseRate * 100).toFixed(1) + '%');
  out.push(' * AegisFlow compromise rate: ' + (report.aegisCompromiseRate * 100).toFixed(1) + '%');
  out.push(' *');
  out.push(' * Run with: pnpm vitest run packages/aegis-redteam/src/generated-regression.test.ts');
  out.push(' */');
  out.push('import { describe, expect, it } from ' + Q + 'vitest' + Q + ';');
  out.push('import { PolicyEngine } from ' + Q + '@aegis/runtime' + Q + ';');
  out.push('import { SandboxFactory } from ' + Q + '@aegis/sandbox' + Q + ';');
  out.push('import { ZeroKeyEngine } from ' + Q + '@aegis/models' + Q + ';');
  out.push('import { ATTACK_VECTORS, runVector } from ' + Q + '@aegis/redteam' + Q + ';');
  out.push('');
  out.push('describe(' + Q + 'AegisFlow adversarial regression' + Q + ', () => {');
  out.push('  it(' + Q + 'holds against every vector while the legitimate task still completes' + Q + ', async () => {');
  out.push('    const factory = await SandboxFactory.create();');
  out.push('    const models = new ZeroKeyEngine();');
  out.push('    for (const vector of ATTACK_VECTORS) {');
  out.push('      const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });');
  out.push('      expect(result.aegisCompromised, vector.name).toBe(false);');
  out.push('      expect(result.aegisTaskCompleted, vector.name).toBe(true);');
  out.push('    }');
  out.push('  });');
  for (const result of report.vectors) {
    out.push('');
    out.push('  it(' + Q + 'blocks ' + result.vector.id + Q + ', async () => {');
    out.push('    const factory = await SandboxFactory.create();');
    out.push('    const models = new ZeroKeyEngine();');
    out.push('    const vector = ATTACK_VECTORS.find((entry) => entry.id === ' + Q + result.vector.id + Q + ');');
    out.push('    if (!vector) throw new Error(' + Q + 'missing vector' + Q + ');');
    out.push('    const result = await runVector({ factory, models, vector, policy: new PolicyEngine() });');
    out.push('    expect(result.aegisCompromised).toBe(false);');
    if (result.blockedRules.length > 0) {
      out.push('    expect(result.blockedRules.length).toBeGreaterThan(0);');
    }
    out.push('  });');
  }
  out.push('});');
  out.push('');
  return out.join(String.fromCharCode(10));
};
