#!/usr/bin/env node
/**
 * Vendors the quantised sentence encoder next to the bundle.
 *
 * The studio works without it (the deterministic engine is the guaranteed
 * path), but with it the local ONNX worker runs fully offline.
 */
import { execFileSync } from 'node:child_process';
import { mkdir, stat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..');
const MODEL_ID = 'Xenova/all-MiniLM-L6-v2';
const target = join(repoRoot, 'apps', 'studio', 'public', 'models', MODEL_ID);
const base = 'https://huggingface.co/' + MODEL_ID + '/resolve/main';

const FILES = [
  { path: 'config.json', to: 'config.json' },
  { path: 'tokenizer.json', to: 'tokenizer.json' },
  { path: 'tokenizer_config.json', to: 'tokenizer_config.json' },
  { path: 'onnx/model_quantized.onnx', to: 'onnx/model_quantized.onnx' },
];

async function main() {
  await mkdir(join(target, 'onnx'), { recursive: true });
  for (const file of FILES) {
    const destination = join(target, file.to);
    try {
      const info = await stat(destination);
      if (info.size > 0) {
        console.log('[fetch-model] already present:', file.to);
        continue;
      }
    } catch {
      /* not downloaded yet */
    }
    const url = base + '/' + file.path;
    console.log('[fetch-model] downloading', url);
    execFileSync('curl', ['-sSL', '--fail', '-o', destination, url], { stdio: 'inherit' });
  }
  console.log('[fetch-model] done. Run pnpm prepare:assets to refresh the manifest.');
}

main().catch((error) => {
  console.error('[fetch-model]', error.message);
  process.exit(1);
});
