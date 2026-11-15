import { playwright } from '@vitest/browser-playwright';
import { defineConfig } from 'vitest/config';

const core = 'packages/core';

export default defineConfig({
  test: {
    projects: [
      {
        test: {
          name: 'core',
          root: core,
          include: ['test/**/*.test.ts'],
          exclude: ['test/integration/**'],
          environment: 'node',
        },
      },
      {
        // The same suite in a real browser (the installed Chrome), so the
        // verifier the web app ships behaves exactly as it does in Node.
        test: {
          name: 'core-browser',
          root: core,
          include: ['test/**/*.test.ts'],
          exclude: ['test/integration/**', 'test/**/*.node.test.ts'],
          browser: {
            enabled: true,
            headless: true,
            provider: playwright({ launchOptions: { channel: 'chrome' } }),
            instances: [{ browser: 'chromium' }],
          },
        },
      },
      {
        // Needs the local Supabase stack (npm run db:start).
        test: {
          name: 'core-integration',
          root: core,
          include: ['test/integration/**/*.test.ts'],
          environment: 'node',
          globalSetup: ['test/integration/global-setup.ts'],
          testTimeout: 30_000,
        },
      },
    ],
  },
});
