import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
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
});
