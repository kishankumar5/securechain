import { playwright } from '@vitest/browser-playwright';
import { defineConfig } from 'vitest/config';

const core = 'packages/core';
// A fresh object per project: Vitest names each project's browser instances in place.
const browser = () => ({
  enabled: true,
  headless: true,
  provider: playwright({ launchOptions: { channel: 'chrome' } }),
  instances: [{ browser: 'chromium' as const }],
});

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
          browser: browser(),
        },
      },
      {
        // The web app's verification logic, device key store (Web Crypto +
        // IndexedDB), and components, in the installed Chrome.
        extends: './apps/web/vite.config.ts',
        test: {
          name: 'web',
          root: 'apps/web',
          include: ['src/**/*.test.{ts,tsx}'],
          browser: browser(),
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
      {
        test: {
          name: 'simulator',
          root: 'tools/simulator',
          include: ['test/*.test.ts'],
          environment: 'node',
        },
      },
      {
        // Needs the local Supabase stack (npm run db:start).
        test: {
          name: 'simulator-integration',
          root: 'tools/simulator',
          include: ['test/integration/**/*.test.ts'],
          environment: 'node',
          testTimeout: 120_000,
          hookTimeout: 60_000,
        },
      },
    ],
  },
});
