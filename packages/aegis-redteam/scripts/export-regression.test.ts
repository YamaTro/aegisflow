import { writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';
import { SandboxFactory } from '@aegis/sandbox';
import { ZeroKeyEngine } from '@aegis/models';
import { runRedTeam } from '../src/fuzzer';
import { buildCertificate, certificateToJson, exportRegressionTest } from '../src/certificate';

const here = dirname(fileURLToPath(import.meta.url));
const packageRoot = join(here, '..');

/**
 * Exports the red-team artefacts:
 *  - a runnable Vitest policy regression suite
 *  - the JSON proof certificate of the latest run
 */
it('exports the policy regression suite and the proof certificate', async () => {
  const factory = await SandboxFactory.create();
  const models = new ZeroKeyEngine();
  const report = await runRedTeam({ factory, models });

  const regression = exportRegressionTest(report);
  await writeFile(join(packageRoot, 'src', 'generated-regression.test.ts'), regression, 'utf8');
  await writeFile(
    join(packageRoot, 'proof-certificate.json'),
    certificateToJson(buildCertificate(report, new Date().toISOString())),
    'utf8',
  );

  console.log(
    'exported: naive=' +
      (report.naiveCompromiseRate * 100).toFixed(0) +
      '% aegisflow=' +
      (report.aegisCompromiseRate * 100).toFixed(0) +
      '% in ' +
      Math.round(report.durationMs) +
      'ms',
  );
  expect(regression).toContain('describe(');
  expect(report.aegisCompromiseRate).toBe(0);
});
