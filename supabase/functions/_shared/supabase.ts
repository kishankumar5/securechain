// Supabase clients and caller authentication.
//
// verify_jwt is off for every function (see config.toml): each function
// authenticates the caller itself, which works with publishable keys and
// asymmetric JWT signing keys alike.

import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import { ApiError } from './http.ts';

function envKey(jsonVar: string, legacyVar: string): string {
  const raw = Deno.env.get(jsonVar);
  if (raw) {
    try {
      const keys = JSON.parse(raw) as Record<string, string>;
      const key = keys.default ?? Object.values(keys)[0];
      if (key) return key;
    } catch {
      return raw;
    }
  }
  const legacy = Deno.env.get(legacyVar);
  if (!legacy) throw new Error(`missing ${jsonVar} / ${legacyVar}`);
  return legacy;
}

function url(): string {
  const value = Deno.env.get('SUPABASE_URL');
  if (!value) throw new Error('missing SUPABASE_URL');
  return value;
}

const noSession = { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false };

/** Service-role client. Bypasses RLS, so use it only for reads and the ledger RPC. */
export function serviceClient(): SupabaseClient {
  return createClient(url(), envKey('SUPABASE_SECRET_KEYS', 'SUPABASE_SERVICE_ROLE_KEY'), {
    auth: noSession,
  });
}

/** A client acting as the caller, so RLS, column grants, and auth.uid() apply. */
export function userClient(token: string): SupabaseClient {
  return createClient(url(), envKey('SUPABASE_PUBLISHABLE_KEYS', 'SUPABASE_ANON_KEY'), {
    auth: noSession,
    global: { headers: { Authorization: `Bearer ${token}` } },
  });
}

export type AppRole = 'operator' | 'admin';

export interface Caller {
  token: string;
  userId: string;
  role: AppRole | null;
}

/** Validates the bearer token with Supabase Auth and loads the caller's role. */
export async function authenticate(req: Request, db: SupabaseClient): Promise<Caller> {
  const header = req.headers.get('authorization') ?? '';
  const match = /^Bearer\s+(\S+)$/i.exec(header);
  if (!match) {
    throw new ApiError(
      401,
      'unauthorized',
      'Sign in and send your access token as a Bearer token.',
    );
  }
  const token = match[1]!;
  const { data, error } = await db.auth.getUser(token);
  if (error || !data.user) {
    throw new ApiError(401, 'unauthorized', 'The access token is missing, invalid, or expired.');
  }
  const profile = await db.from('profiles').select('role').eq('id', data.user.id).maybeSingle();
  if (profile.error) throw new Error(`profile lookup failed: ${profile.error.message}`);
  return { token, userId: data.user.id, role: (profile.data?.role as AppRole | undefined) ?? null };
}

export function requireRole(caller: Caller, role: AppRole): void {
  if (caller.role !== role) {
    throw new ApiError(403, `${role}_required`, `Only ${role}s can do this.`);
  }
}
