import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: false,
    environment: 'node',
    include: ['test/pq/**/*.test.ts', 'test/conformance/**/*.test.ts', 'test/recovery/**/*.test.ts'],
    testTimeout: 30_000,
  },
});
