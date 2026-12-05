#!/usr/bin/env node
/**
 * Copies the binary assets that must be served next to the bundle.
 *
 * sql.js loads its WASM module at runtime, so the file has to exist as a
 * static asset in the deployed site rather than inside the JS bundle. The
 * script also writes the model manifest the studio reads before it decides
 * whether the ONNX worker can run offline.
 */
import { copyFile, mkdir, readdir, stat, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..');
const targetDir = join(repoRoot, 'apps', 'studio', 'public', 'sql-wasm');
const modelDir = join(repoRoot, 'apps', 'studio', 'public', 'models');
const MODEL_ID = 'Xenova/all-MiniLM-L6-v2';

async function findSqlJsDist() {
  const { glob } = await import('node:fs/promises');
  for await (const entry of glob(join(repoRoot, 'node_modules', '.pnpm', 'sql.js@*', 'node_modules', 'sql.js', 'dist'))) {
    return entry;
  }
  return null;
}

async function main() {
  const dist = await findSqlJsDist();
  if (!dist) {
    console.error('[prepare-assets] sql.js not found - run pnpm install first');
    process.exit(1);
  }
  await mkdir(targetDir, { recursive: true });
  const files = await readdir(dist);
  let copied = 0;
  for (const file of files) {
    if (!file.endsWith('.wasm')) continue;
    await copyFile(join(dist, file), join(targetDir, file));
    copied += 1;
  }
  console.log('[prepare-assets] copied', copied, 'sql.js wasm module(s)');

  // onnxruntime-web loads its loader module at runtime. Publishing it next to
  // the bundle keeps the semantic worker fully offline.
  const ortDir = join(repoRoot, 'apps', 'studio', 'public', 'ort');
  await mkdir(ortDir, { recursive: true });
  const { glob } = await import('node:fs/promises');
  let ortCopied = 0;
  for await (const entry of glob(
    join(repoRoot, 'node_modules', '.pnpm', '@huggingface+transformers@*', 'node_modules', '@huggingface', 'transformers', 'dist', 'ort-wasm-simd-threaded.jsep.*'),
  )) {
    const name = entry.split('/').pop() ?? 'ort.bin';
    await copyFile(entry, join(ortDir, name));
    ortCopied += 1;
  }
  console.log('[prepare-assets] copied', ortCopied, 'onnxruntime file(s)');

  const localModel = join(modelDir, MODEL_ID, 'onnx', 'model_quantized.onnx');
  let hasModel = false;
  try {
    await stat(localModel);
    hasModel = true;
  } catch {
    hasModel = false;
  }
  await mkdir(modelDir, { recursive: true });
  await writeFile(
    join(modelDir, 'manifest.json'),
    JSON.stringify(
      {
        models: hasModel
          ? [{ id: MODEL_ID, local: true, file: 'onnx/model_quantized.onnx' }]
          : [],
        note: hasModel
          ? 'The quantised MiniLM encoder is vendored, the worker runs fully offline.'
          : 'No local model: the studio uses the deterministic engine.',
      },
      null,
      2,
    ) + '\n',
  );
  console.log('[prepare-assets] model manifest written, local model:', hasModel);
}

main().catch((error) => {
  console.error('[prepare-assets]', error);
  process.exit(1);
});
