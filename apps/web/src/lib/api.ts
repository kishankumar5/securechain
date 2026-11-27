// Calls to the Edge Functions (docs/API.md). Every error comes back as
// { error: { code, message, details? } }; callers branch on `code`.

import { SUPABASE_PUBLISHABLE_KEY, SUPABASE_URL } from './env.ts';

export class ApiError extends Error {
  override name = 'ApiError';
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, unknown> | undefined;

  constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'AbortError';
}

function errorBody(
  body: unknown,
): { code: string; message: string; details?: Record<string, unknown> } | null {
  if (typeof body !== 'object' || body === null) return null;
  const error = (body as { error?: unknown }).error;
  if (typeof error !== 'object' || error === null) return null;
  const { code, message, details } = error as Record<string, unknown>;
  if (typeof code !== 'string' || typeof message !== 'string') return null;
  return typeof details === 'object' && details !== null && !Array.isArray(details)
    ? { code, message, details: details as Record<string, unknown> }
    : { code, message };
}

export interface CallOptions {
  method?: 'GET' | 'POST';
  query?: Record<string, string>;
  body?: unknown;
  token?: string;
  signal?: AbortSignal;
}

export async function callFunction<T>(
  name: string,
  options: CallOptions = {},
): Promise<{ status: number; data: T }> {
  const url = new URL(`${SUPABASE_URL}/functions/v1/${name}`);
  for (const [key, value] of Object.entries(options.query ?? {})) url.searchParams.set(key, value);

  const headers: Record<string, string> = { apikey: SUPABASE_PUBLISHABLE_KEY };
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  if (options.token) headers.Authorization = `Bearer ${options.token}`;

  let res: Response;
  try {
    res = await fetch(url, {
      method: options.method ?? (options.body === undefined ? 'GET' : 'POST'),
      headers,
      body: options.body === undefined ? null : JSON.stringify(options.body),
      signal: options.signal ?? null,
    });
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new ApiError(
      0,
      'network_error',
      "Couldn't reach SecureChain. Check your connection and try again.",
    );
  }

  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    // Non-JSON body (e.g. a gateway error page); handled below.
  }
  if (!res.ok) {
    const error = errorBody(body);
    throw new ApiError(
      res.status,
      error?.code ?? 'http_error',
      error?.message ?? `The server answered ${res.status}.`,
      error?.details,
    );
  }
  return { status: res.status, data: body as T };
}

/** Wraps a supabase-js (PostgREST) error in an ApiError with a readable message. */
export function fromPostgrest(error: { code?: string; message: string }, action: string): ApiError {
  if (error.code === '42501') {
    return new ApiError(403, 'not_permitted', `You don't have permission to ${action}.`);
  }
  if (error.code === 'SC405') {
    return new ApiError(409, 'forbidden_modification', error.message);
  }
  return new ApiError(500, error.code ?? 'database_error', `Couldn't ${action}: ${error.message}`);
}

const FRIENDLY: Record<string, string> = {
  network_error: "Couldn't reach SecureChain. Check your connection and try again.",
  unauthorized: 'Your session has ended. Sign in again.',
  operator_required: 'Only operator accounts can submit scans.',
  admin_required: 'Only admins can do that.',
  device_revoked: 'This device has been revoked. Scans from it are refused.',
  scan_not_permitted:
    "You aren't assigned to this device. Ask an admin to assign it to you, or pick another device.",
  unknown_device: "This device isn't registered.",
  unknown_tag: 'No item is registered with that tag.',
  item_not_found: 'No item is registered with that tag.',
  invalid_signature:
    "The signature didn't verify, so the scan was refused and logged as an anomaly. The key in this browser may not match the registered device.",
  timestamp_out_of_range:
    "This device's clock is too far from the server's. Check the date and time settings and try again.",
  stale_head: 'Another scan landed at the same moment. Try again.',
  nonce_reused: 'This exact scan was already submitted.',
  device_exists: 'A device with that public key is already registered.',
  tag_exists: 'An item with that tag is already registered.',
  anomaly_already_resolved: 'Someone already resolved this anomaly.',
  payload_too_large: 'That request is too large.',
  internal_error: 'Something went wrong on the server. Try again in a moment.',
};

/** A sentence to show the user for any thrown value. */
export function describeError(error: unknown): string {
  if (error instanceof ApiError) return FRIENDLY[error.code] ?? error.message;
  if (error instanceof Error && error.message) return error.message;
  return 'Something went wrong. Try again.';
}
