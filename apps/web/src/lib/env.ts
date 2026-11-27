// Browser configuration. Only the project URL and the publishable key may
// reach the browser; RLS and the Edge Functions protect the data.

const url = import.meta.env.VITE_SUPABASE_URL?.trim() ?? '';
const key = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY?.trim() ?? '';

/** True if a key grants server-side (RLS-bypassing) access and must never ship to a browser. */
export function isServerSideKey(value: string): boolean {
  if (value.startsWith('sb_secret_')) return true;
  const parts = value.split('.');
  if (parts.length !== 3) return false;
  try {
    const claims = JSON.parse(atob(parts[1]!.replace(/-/g, '+').replace(/_/g, '/'))) as {
      role?: unknown;
    };
    return claims.role === 'service_role';
  } catch {
    return false;
  }
}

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
