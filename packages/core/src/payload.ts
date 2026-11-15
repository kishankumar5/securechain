// The scan payload a device signs: { tag_id, device_id, timestamp, nonce }.
// Postgres enforces the same rules in append_ledger_entry.

import { UUID_RE, bytesToHex, randomBytes } from './bytes.ts';

export interface ScanPayload {
  /** The physical tag scanned; must equal the item's tag_id. */
  tag_id: string;
  /** The signing device; must equal the entry's device_id. */
  device_id: string;
  /** Device clock, UTC with milliseconds, e.g. 2026-11-16T10:00:00.000Z. */
  timestamp: string;
  /** 16 random bytes as lowercase hex; never reused. */
  nonce: string;
}

export class ScanPayloadError extends Error {
  override name = 'ScanPayloadError';
}

export const TAG_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
export const NONCE_RE = /^[0-9a-f]{32}$/;
const PAYLOAD_KEYS = ['device_id', 'nonce', 'tag_id', 'timestamp'];

export function randomNonce(): string {
  return bytesToHex(randomBytes(16));
}

export function createScanPayload(options: {
  tagId: string;
  deviceId: string;
  timestamp?: Date;
  nonce?: string;
}): ScanPayload {
  const payload: ScanPayload = {
    tag_id: options.tagId,
    device_id: options.deviceId,
    timestamp: (options.timestamp ?? new Date()).toISOString(),
    nonce: options.nonce ?? randomNonce(),
  };
  validateScanPayload(payload);
  return payload;
}

/** Throws ScanPayloadError unless value is exactly a well-formed ScanPayload. */
export function validateScanPayload(value: unknown): asserts value is ScanPayload {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ScanPayloadError('payload must be an object');
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  if (keys.join(',') !== PAYLOAD_KEYS.join(',')) {
    throw new ScanPayloadError(`payload keys must be exactly ${PAYLOAD_KEYS.join(', ')}`);
  }
  const { tag_id, device_id, timestamp, nonce } = record;
  if (typeof tag_id !== 'string' || !TAG_ID_RE.test(tag_id)) {
    throw new ScanPayloadError('payload.tag_id is not a valid tag id');
  }
  if (typeof device_id !== 'string' || !UUID_RE.test(device_id)) {
    throw new ScanPayloadError('payload.device_id must be a lowercase UUID');
  }
  if (typeof timestamp !== 'string' || !TIMESTAMP_RE.test(timestamp)) {
    throw new ScanPayloadError('payload.timestamp must look like 2026-01-31T23:59:59.000Z');
  }
  const ms = Date.parse(timestamp);
  if (!Number.isFinite(ms) || new Date(ms).toISOString() !== timestamp) {
    throw new ScanPayloadError('payload.timestamp is not a real UTC instant');
  }
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) {
    throw new ScanPayloadError('payload.nonce must be 32 lowercase hex characters');
  }
}

/** A scan's device clock may run at most this far ahead of the server. */
export const SCAN_MAX_FUTURE_MS = 5 * 60_000;
/**
 * A scan must reach the server within this long of being signed. Devices sign
 * against the live chain head (offline scanning is out of scope), so anything
 * older is a replay or a badly wrong clock.
 */
export const SCAN_MAX_AGE_MS = 60 * 60_000;

export type ScanTimestampCheck =
  { ok: true; skewMs: number } | { ok: false; reason: 'in_future' | 'too_old'; skewMs: number };

/** Compares payload.timestamp with the server clock. skewMs > 0 means the device is ahead. */
export function checkScanTimestamp(
  timestamp: string,
  nowMs: number,
  limits: { maxFutureMs: number; maxAgeMs: number } = {
    maxFutureMs: SCAN_MAX_FUTURE_MS,
    maxAgeMs: SCAN_MAX_AGE_MS,
  },
): ScanTimestampCheck {
  const skewMs = Date.parse(timestamp) - nowMs;
  if (!Number.isFinite(skewMs)) return { ok: false, reason: 'too_old', skewMs: Number.NaN };
  if (skewMs > limits.maxFutureMs) return { ok: false, reason: 'in_future', skewMs };
  if (-skewMs > limits.maxAgeMs) return { ok: false, reason: 'too_old', skewMs };
  return { ok: true, skewMs };
}
