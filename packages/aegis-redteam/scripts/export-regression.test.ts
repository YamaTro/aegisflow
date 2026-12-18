import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';
import { SandboxFactory } from '@aegis/sandbox';
import { runRedTeam } from '../src/fuzzer';
import { buildCertificate, certificateToJson, exportComplianceSummary, exportRegressionTest } from '../src/certificate';

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), '..');

it('writes the downloadable suite, proof certificate and compliance summary', async () => {
  const report = await runRedTeam({ factory: await SandboxFactory.create() });
  const exportDir = process.env['AEGIS_EXPORT_DIR'];
  const destination = exportDir ?? packageRoot;
  await mkdir(destination, { recursive: true });
  await Promise.all([
    writeFile(
      exportDir ? join(exportDir, 'aegisflow-policy-regression.test.ts') : join(packageRoot, 'src', 'generated-regression.test.ts'),
      exportRegressionTest(report),
    ),
    writeFile(join(destination, 'proof-certificate.json'), certificateToJson(buildCertificate(report)) + '\n'),
    writeFile(join(destination, 'enterprise-compliance-audit.md'), exportComplianceSummary(report)),
  ]);
  expect(report.aegisCompromiseRate).toBe(0);
});
