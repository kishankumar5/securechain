// Shared by the app and vite.config.ts, so it can't use import.meta.env.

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
