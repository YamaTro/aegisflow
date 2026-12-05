import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const workspaceRoot = fileURLToPath(new URL('../..', import.meta.url));

export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@aegis/runtime': workspaceRoot + 'packages/aegis-runtime/src/index.ts',
      '@aegis/sandbox': workspaceRoot + 'packages/aegis-sandbox/src/index.ts',
      '@aegis/models': workspaceRoot + 'packages/aegis-models/src/index.ts',
      '@aegis/redteam': workspaceRoot + 'packages/aegis-redteam/src/index.ts',
    },
  },
  server: {
    fs: { allow: [workspaceRoot] },
    host: '127.0.0.1',
    port: 5173,
  },
  build: {
    target: 'es2022',
    chunkSizeWarningLimit: 4096,
  },
  optimizeDeps: {
    exclude: ['sql.js'],
  },
});
