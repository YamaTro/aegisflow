import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));

/** Workspace path aliases shared by every package's vitest config. */
export const alias = {
  '@aegis/runtime': here + 'packages/aegis-runtime/src/index.ts',
  '@aegis/sandbox': here + 'packages/aegis-sandbox/src/index.ts',
  '@aegis/models': here + 'packages/aegis-models/src/index.ts',
  '@aegis/redteam': here + 'packages/aegis-redteam/src/index.ts',
} as const;
