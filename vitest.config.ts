import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['infra/test/**/*.test.ts', 'scripts/test/**/*.test.ts'],
    environment: 'node',
    // A full CDK synthesis takes several seconds on shared CI runners.
    testTimeout: 30_000,
  },
});
