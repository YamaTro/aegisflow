import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import { alias } from '../../vitest.shared';

export default defineConfig({
  plugins: [react()],
  resolve: { alias },
  test: { environment: 'jsdom', include: ['src/**/*.test.tsx', 'src/**/*.test.ts'], setupFiles: ['./src/test/setup.ts'] },
});
