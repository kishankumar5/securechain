// Shared plumbing for integration tests against the local stack
// (npm run db:start). Not a test file itself.
import assert from 'node:assert/strict';
import type { ScanSubmission } from '../../../packages/core/src/index.ts';

async function localSupabase() {
  const out = await new Deno.Command('npx', {
    args: ['supabase', 'status', '-o', 'env'],
    stderr: 'null',
  }).output();
  if (!out.success)
    throw new Error('Local Supabase is not running. Start it with `npm run db:start`.');
  const env = new Map<string, string>();
  for (const line of new TextDecoder().decode(out.stdout).split('\n')) {
    const match = /^([A-Z_]+)="?(.*?)"?$/.exec(line.trim());
    if (match) env.set(match[1]!, match[2]!);
  }
  return {
    url: env.get('API_URL')!,
    publishable: env.get('PUBLISHABLE_KEY')!,
    secret: env.get('SECRET_KEY')!,
  };
}

export const local = await localSupabase();
export const SEED_ADMIN = {
  id: 'a0000000-0000-4000-8000-000000000001',
  email: 'admin@example.com',
  password: 'local-dev-admin',
};
export const SEED_OPERATOR = {
  id: 'a0000000-0000-4000-8000-000000000002',
  email: 'operator@example.com',
  password: 'local-dev-operator',
};

export async function signIn(email: string, password: string): Promise<string> {
  const res = await fetch(`${local.url}/auth/v1/token?grant_type=password`, {
    method: 'POST',
    headers: { apikey: local.publishable, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const body = await res.json();
  assert.equal(res.status, 200, `sign-in failed for ${email}: ${JSON.stringify(body)}`);
  return body.access_token;
}

// deno-lint-ignore no-explicit-any
export type Json = any;
export interface Call {
  status: number;
  body: Json;
  ms: number;
}

export async function call(
  fn: string,
  options: { method?: string; token?: string; body?: unknown; query?: string } = {},
): Promise<Call> {
  const started = performance.now();
  const res = await fetch(`${local.url}/functions/v1/${fn}${options.query ?? ''}`, {
    method: options.method ?? (options.body === undefined ? 'GET' : 'POST'),
    headers: {
      apikey: local.publishable,
      'Content-Type': 'application/json',
      ...(options.token && { Authorization: `Bearer ${options.token}` }),
    },
    ...(options.body !== undefined && { body: JSON.stringify(options.body) }),
  });
  const body = await res.json();
  return { status: res.status, body, ms: performance.now() - started };
}

/** PostgREST with a user token or the secret key, for setup the functions don't cover. */
export async function rest(
  path: string,
  token: string,
  init: { method?: string; body?: unknown } = {},
) {
  const res = await fetch(`${local.url}/rest/v1${path}`, {
    method: init.method ?? 'GET',
    headers: {
      apikey: token === local.secret ? local.secret : local.publishable,
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      Prefer: 'return=representation',
    },
    ...(init.body !== undefined && { body: JSON.stringify(init.body) }),
  });
  return { status: res.status, body: await res.json() };
}

export function expectError(result: Call, status: number, code: string): void {
  assert.equal(
    result.status,
    status,
    `expected ${status} ${code}, got ${result.status} ${JSON.stringify(result.body)}`,
  );
  assert.equal(result.body.error?.code, code, JSON.stringify(result.body));
  assert.equal(typeof result.body.error?.message, 'string');
}

/** The body a device sends: a signed scan without item_id (the server finds it by tag). */
export function scanBody(scan: ScanSubmission): Record<string, unknown> {
  const { item_id: _ignored, ...body } = scan;
  return body;
}
