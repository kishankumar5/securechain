// Request validation for every function. Pure functions: they throw ApiError
// (400) on bad input and never touch the network, so they are unit-tested.

import {
  TAG_ID_RE,
  UUID_RE,
  isHex,
  isValidPublicKey,
  validateScanPayload,
  type ScanPayload,
} from '../../../packages/core/src/index.ts';
import { ApiError, assertOnlyKeys } from './http.ts';

function invalid(message: string, code = 'invalid_request'): never {
  throw new ApiError(400, code, message);
}

// Control characters and text-direction overrides would let text shown on the
// public record be garbled or visually spoofed. Multi-line text keeps \n and \t.
// deno-lint-ignore no-control-regex -- matching control characters is the point
const CONTROL_OR_BIDI = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;
const CONTROL_OR_BIDI_MULTILINE =
  // deno-lint-ignore no-control-regex -- as above
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;

function text(
  value: unknown,
  field: string,
  max: number,
  options: { multiline?: boolean } = {},
): string {
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > max) {
    invalid(`${field} must be a non-empty string of at most ${max} characters.`);
  }
  if ((options.multiline ? CONTROL_OR_BIDI_MULTILINE : CONTROL_OR_BIDI).test(value)) {
    invalid(`${field} must not contain control or text-direction characters.`);
  }
  return value.trim();
}

/** Postgres integer columns (seq, sequence_order) are 32-bit. */
export const INT4_MAX = 2_147_483_647;

function positiveInt(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > INT4_MAX) {
    invalid(`${field} must be an integer from 1 to ${INT4_MAX}.`);
  }
  return value;
}

// ---------------------------------------------------------------------------
// scan
// ---------------------------------------------------------------------------

export interface ScanRequest {
  device_id: string;
  seq: number;
  prev_hash: string;
  payload: ScanPayload;
  signature: string;
  /** Optional; the item is found from payload.tag_id. If sent, it must match. */
  item_id?: string;
}

export function parseScanRequest(body: Record<string, unknown>): ScanRequest {
  assertOnlyKeys(body, ['device_id', 'seq', 'prev_hash', 'payload', 'signature', 'item_id']);
  const { device_id, seq, prev_hash, payload, signature, item_id } = body;
  if (typeof device_id !== 'string' || !UUID_RE.test(device_id)) {
    invalid('device_id must be a lowercase UUID.');
  }
  const position = positiveInt(seq, 'seq');
  if (!isHex(prev_hash, 32)) invalid('prev_hash must be 64 lowercase hex characters.');
  if (!isHex(signature, 64)) invalid('signature must be 128 lowercase hex characters.');
  if (item_id !== undefined && (typeof item_id !== 'string' || !UUID_RE.test(item_id))) {
    invalid('item_id must be a lowercase UUID.');
  }
  try {
    validateScanPayload(payload);
  } catch (error) {
    invalid((error as Error).message, 'invalid_payload');
  }
  if (payload.device_id !== device_id) {
    invalid('payload.device_id must equal device_id.', 'invalid_payload');
  }
  return {
    device_id,
    seq: position,
    prev_hash,
    payload,
    signature,
    ...(item_id !== undefined && { item_id }),
  };
}

// ---------------------------------------------------------------------------
// register-device
// ---------------------------------------------------------------------------

export interface DeviceRegistration {
  name: string;
  location: string;
  sequence_order: number;
  public_key: string;
  lat_e6?: number;
  lon_e6?: number;
}

const PRIVATE_KEY_FIELD = /private|secret|seed|priv_?key/i;

export function parseDeviceRegistration(body: Record<string, unknown>): DeviceRegistration {
  const leaked = Object.keys(body).filter((k) => PRIVATE_KEY_FIELD.test(k));
  if (leaked.length > 0) {
    throw new ApiError(
      400,
      'private_key_not_allowed',
      'Device private keys must never leave the device. Send only the public key.',
      { fields: leaked },
    );
  }
  assertOnlyKeys(body, ['name', 'location', 'sequence_order', 'public_key', 'lat_e6', 'lon_e6']);

  const { public_key, lat_e6, lon_e6 } = body;
  if (isHex(public_key, 64)) {
    // 64-byte Ed25519 "secret keys" (seed || public key) are a common mix-up.
    throw new ApiError(
      400,
      'private_key_not_allowed',
      'public_key looks like a 64-byte secret key. Send only the 32-byte public key.',
    );
  }
  if (!isHex(public_key, 32)) {
    invalid('public_key must be 32 bytes as 64 lowercase hex characters.', 'invalid_public_key');
  }
  if (!isValidPublicKey(public_key)) {
    invalid(
      'public_key is not a valid Ed25519 public key (malformed or small-order).',
      'invalid_public_key',
    );
  }

  const coords: Pick<DeviceRegistration, 'lat_e6' | 'lon_e6'> = {};
  if (lat_e6 !== undefined || lon_e6 !== undefined) {
    if (
      typeof lat_e6 !== 'number' ||
      !Number.isSafeInteger(lat_e6) ||
      Math.abs(lat_e6) > 90_000_000 ||
      typeof lon_e6 !== 'number' ||
      !Number.isSafeInteger(lon_e6) ||
      Math.abs(lon_e6) > 180_000_000
    ) {
      invalid('lat_e6 and lon_e6 must be sent together as integer micro-degrees.');
    }
    coords.lat_e6 = lat_e6;
    coords.lon_e6 = lon_e6;
  }

  return {
    name: text(body.name, 'name', 100),
    location: text(body.location, 'location', 200),
    sequence_order: positiveInt(body.sequence_order, 'sequence_order'),
    public_key,
    ...coords,
  };
}

// ---------------------------------------------------------------------------
// register-item
// ---------------------------------------------------------------------------

export interface ItemRegistration {
  tag_id: string;
  description: string;
}

export function parseItemRegistration(body: Record<string, unknown>): ItemRegistration {
  assertOnlyKeys(body, ['tag_id', 'description']);
  const { tag_id } = body;
  if (typeof tag_id !== 'string' || !TAG_ID_RE.test(tag_id)) {
    invalid(
      'tag_id must be 1-128 characters: letters, digits, and . _ : - (not starting with a symbol).',
    );
  }
  return { tag_id, description: text(body.description, 'description', 500) };
}

// ---------------------------------------------------------------------------
// anomalies
// ---------------------------------------------------------------------------

export function parseResolveRequest(body: Record<string, unknown>): { note: string | null } {
  assertOnlyKeys(body, ['note']);
  if (body.note === undefined || body.note === null) return { note: null };
  return { note: text(body.note, 'note', 1000, { multiline: true }) };
}

export function parseUuid(value: string | undefined, field: string): string {
  if (value === undefined || !UUID_RE.test(value)) invalid(`${field} must be a lowercase UUID.`);
  return value;
}
