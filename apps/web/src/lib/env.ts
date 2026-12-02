// Browser configuration. Only the project URL and the publishable key may
// reach the browser; RLS and the Edge Functions protect the data.

import { isServerSideKey } from './keys.ts';

export { isServerSideKey };

const url = import.meta.env.VITE_SUPABASE_URL?.trim() ?? '';
const key = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY?.trim() ?? '';

function problem(): string | null {
  if (!url || !key) {
    return 'Set VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in .env.local at the repo root (see .env.example), then restart the dev server.';
  }
  if (isServerSideKey(key)) {
    return 'VITE_SUPABASE_PUBLISHABLE_KEY holds a secret (service role) key. Secret keys must never be exposed to the browser; use the publishable key.';
  }
  return null;
}

export const configProblem = problem();
export const SUPABASE_URL = url.replace(/\/+$/, '');
export const SUPABASE_PUBLISHABLE_KEY = key;
