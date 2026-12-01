// Thin fetch wrappers for the Edge Functions, PostgREST, and Auth.

import type { SimConfig } from './config.ts';

// JSON bodies, which the scenarios inspect field by field.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Json = any;

export interface HttpResult {
  status: number;
  body: Json;
  /** Round-trip time in milliseconds. */
  ms: number;
}

export class ApiError extends Error {
  override name = 'ApiError';
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function send(url: string, init: RequestInit): Promise<HttpResult> {
  const started = performance.now();
  let res: Response;
  try {
    res = await fetch(url, init);
  } catch (error) {
    throw new ApiError(
      0,
      'network_error',
      `Couldn't reach ${new URL(url).origin}: ${(error as Error).message}`,
    );
  }
  const text = await res.text();
  let body: Json;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  return { status: res.status, body, ms: performance.now() - started };
}

export function callFunction(
  cfg: SimConfig,
  name: string,
  options: { token?: string; body?: unknown; query?: Record<string, string> } = {},
): Promise<HttpResult> {
  const url = new URL(`${cfg.url}/functions/v1/${name}`);
  for (const [key, value] of Object.entries(options.query ?? {})) url.searchParams.set(key, value);
  return send(url.toString(), {
    method: options.body === undefined ? 'GET' : 'POST',
    headers: {
      apikey: cfg.publishableKey,
      'Content-Type': 'application/json',
      ...(options.token && { Authorization: `Bearer ${options.token}` }),
    },
    ...(options.body !== undefined && { body: JSON.stringify(options.body) }),
  });
}

/** PostgREST as the given user (or anonymously); RLS applies. */
export function rest(
  cfg: SimConfig,
  path: string,
  options: { token?: string; method?: string; body?: unknown } = {},
): Promise<HttpResult> {
  return send(`${cfg.url}/rest/v1${path}`, {
    method: options.method ?? 'GET',
    headers: {
      apikey: cfg.publishableKey,
      Authorization: `Bearer ${options.token ?? cfg.publishableKey}`,
      'Content-Type': 'application/json',
      Prefer: 'return=representation',
    },
    ...(options.body !== undefined && { body: JSON.stringify(options.body) }),
  });
}

export interface Session {
  token: string;
  userId: string;
}

export async function signIn(
  cfg: SimConfig,
  credentials: { email: string; password: string },
): Promise<Session> {
  const res = await send(`${cfg.url}/auth/v1/token?grant_type=password`, {
    method: 'POST',
    headers: { apikey: cfg.publishableKey, 'Content-Type': 'application/json' },
    body: JSON.stringify(credentials),
  });
  if (res.status !== 200) {
    throw new ApiError(
      res.status,
      'sign_in_failed',
      `Couldn't sign in as ${credentials.email}: ${res.body?.msg ?? res.body?.error_description ?? res.status}`,
    );
  }
  return { token: res.body.access_token, userId: res.body.user.id };
}

/** Throws a readable ApiError unless the response has one of the expected statuses. */
export function expectStatus(
  res: HttpResult,
  expected: number | number[],
  action: string,
): HttpResult {
  const allowed = Array.isArray(expected) ? expected : [expected];
  if (allowed.includes(res.status)) return res;
  const error = res.body?.error;
  const detail = error?.message ?? res.body?.message ?? JSON.stringify(res.body);
  throw new ApiError(
    res.status,
    error?.code ?? 'http_error',
    `Couldn't ${action} (${res.status}): ${detail}`,
  );
}
