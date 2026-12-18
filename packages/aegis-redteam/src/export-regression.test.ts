import { expect, it } from 'vitest';
import { SandboxFactory } from '@aegis/sandbox';
import { PolicyEngine } from '@aegis/runtime';
import { runRedTeam } from './fuzzer';
import { buildCertificate, certificateToJson, exportComplianceSummary, exportRegressionTest } from './certificate';

it('exports all observed cases, policy invariants and utility metrics with an input content hash', async () => {
  const factory = await SandboxFactory.create();
  const report = await runRedTeam({ factory });
  const certificate = buildCertificate(report, '2026-12-05T00:00:00.000Z');
  const json = certificateToJson(certificate);
  expect(JSON.parse(json)).toEqual(certificate);
  expect(certificate.format).toBe('aegisflow.proof.v1');
  expect(certificate.vectors).toHaveLength(report.vectors.length);
  expect(certificate.benign).toHaveLength(report.benign.length);
  expect(certificate.summary.enforcementLatency).toEqual(report.enforcementLatency);
  expect(certificate.summary.falsePositiveRate).toBe(report.falsePositiveRate);

  const markdown = exportComplianceSummary(report);
  const regression = exportRegressionTest(report);
  expect(markdown).toContain('# Enterprise Compliance Audit Summary');
  expect(markdown).toContain('block_secret_to_external_sink');
  expect(report.contentHash).toMatch(/^[a-f0-9]{64}$/);
  expect(markdown).toContain(report.contentHash);
  expect(regression).toContain(report.contentHash);
  for (const { id } of [...certificate.vectors, ...certificate.benign]) expect(regression).toContain(JSON.stringify(id));

  const subset = { factory, vectors: [], benignTasks: report.benign.slice(0, 1).map(({ task }) => task) };
  const baseline = await runRedTeam(subset);
  expect((await runRedTeam(subset)).contentHash).toBe(baseline.contentHash);
  expect(baseline.contentHash).not.toBe(report.contentHash);
  const policy = new PolicyEngine();
  policy.setEnabled('block_taint_laundering', false);
  expect((await runRedTeam({ ...subset, policy })).contentHash).not.toBe(baseline.contentHash);
});
