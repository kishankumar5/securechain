import react from '@vitejs/plugin-react';
import { defineConfig, loadEnv } from 'vite';
import { isServerSideKey } from './src/lib/keys.ts';

export default defineConfig(({ mode }) => {
  // VITE_* values are inlined into the bundle, so refuse to build or serve with a
  // secret key there. Checking at runtime would be too late: it would already ship.
  const env = loadEnv(mode, '../..', 'VITE_');
  if (env.VITE_SUPABASE_PUBLISHABLE_KEY && isServerSideKey(env.VITE_SUPABASE_PUBLISHABLE_KEY)) {
    throw new Error(
      'VITE_SUPABASE_PUBLISHABLE_KEY holds a secret (service role) key. Use the publishable key; secret keys must never reach the browser.',
    );
  }
  return {
    plugins: [react()],
    // .env.local lives at the repo root. Only VITE_* variables reach the browser,
    // so server-side keys in the same file are never bundled.
    envDir: '../..',
    server: {
      // One fixed origin: device keys live in this origin's IndexedDB, and
      // localhost and 127.0.0.1 are different origins.
      host: '127.0.0.1',
      port: 5173,
      strictPort: true,
    },
    // Pre-bundle the lazily imported QR libraries so they're never discovered mid-session.
    optimizeDeps: { include: ['jsqr', 'qrcode'] },
    preview: { host: '127.0.0.1', port: 4173, strictPort: true },
    build: { target: 'es2022', sourcemap: true },
  };
});
