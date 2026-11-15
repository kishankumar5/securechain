import { describe, expect, it } from 'vitest';
import {
  NONCE_RE,
  SCAN_MAX_AGE_MS,
  SCAN_MAX_FUTURE_MS,
  ScanPayloadError,
  checkScanTimestamp,
  createScanPayload,
  evaluateScan,
  randomNonce,
  validateScanPayload,
  type ScanPayload,
} from '../src/index.ts';
import { makeChain } from './helpers.ts';

describe('checkScanTimestamp', () => {
  const now = Date.parse('2026-11-16T10:00:00.000Z');
  const at = (offsetMs: number) => new Date(now + offsetMs).toISOString();

  it('accepts clocks within the window, at both edges', () => {
    expect(checkScanTimestamp(at(0), now)).toEqual({ ok: true, skewMs: 0 });
    expect(checkScanTimestamp(at(SCAN_MAX_FUTURE_MS), now).ok).toBe(true);
    expect(checkScanTimestamp(at(-SCAN_MAX_AGE_MS), now).ok).toBe(true);
  });

  it('rejects timestamps too far in the future', () => {
    expect(checkScanTimestamp(at(SCAN_MAX_FUTURE_MS + 1), now)).toEqual({
      ok: false,
      reason: 'in_future',
      skewMs: SCAN_MAX_FUTURE_MS + 1,
    });
  });

  it('rejects timestamps too far in the past', () => {
    expect(checkScanTimestamp(at(-SCAN_MAX_AGE_MS - 1), now)).toMatchObject({
      ok: false,
      reason: 'too_old',
    });
  });

  it('honors custom limits', () => {
    expect(checkScanTimestamp(at(2_000), now, { maxFutureMs: 1_000, maxAgeMs: 1_000 }).ok).toBe(
      false,
    );
  });
});

describe('evaluateScan', () => {
  it('has no rules until Phase 4', () => {
    const { item, devices, entries } = makeChain(1);
    expect(evaluateScan({ item, entry: entries[0]!, device: devices[0]! })).toEqual([]);
  });
});

const DEVICE = 'd0000000-0000-4000-8000-000000000001';
const valid: ScanPayload = {
  tag_id: 'TAG-0001',
  device_id: DEVICE,
  timestamp: '2026-11-16T10:00:00.000Z',
  nonce: '00112233445566778899aabbccddeeff',
};

describe('scan payload', () => {
  it('creates { tag_id, device_id, timestamp, nonce }', () => {
    const p = createScanPayload({ tagId: 'TAG-0001', deviceId: DEVICE, timestamp: new Date(0) });
    expect(Object.keys(p).sort()).toEqual(['device_id', 'nonce', 'tag_id', 'timestamp']);
    expect(p.timestamp).toBe('1970-01-01T00:00:00.000Z');
    expect(p.nonce).toMatch(NONCE_RE);
  });

  it('generates distinct random nonces', () => {
    const nonces = new Set(Array.from({ length: 200 }, randomNonce));
    expect(nonces.size).toBe(200);
  });

  it('accepts a valid payload', () => {
    expect(() => validateScanPayload(valid)).not.toThrow();
  });

  it.each<[string, unknown]>([
    ['a non-object', 'TAG-0001'],
    ['an array', [valid]],
    ['a missing field', { ...valid, nonce: undefined }],
    ['an extra field', { ...valid, note: 'x' }],
    ['an invalid tag_id', { ...valid, tag_id: '-starts-with-dash' }],
    ['an uppercase device_id', { ...valid, device_id: DEVICE.toUpperCase() }],
    ['a timestamp without milliseconds', { ...valid, timestamp: '2026-11-16T10:00:00Z' }],
    ['a timestamp with an offset', { ...valid, timestamp: '2026-11-16T10:00:00.000+01:00' }],
    ['an impossible date', { ...valid, timestamp: '2026-02-30T00:00:00.000Z' }],
    ['a numeric timestamp', { ...valid, timestamp: 1794830400000 }],
    ['an uppercase nonce', { ...valid, nonce: valid.nonce.toUpperCase() }],
    ['a short nonce', { ...valid, nonce: 'abcd' }],
  ])('rejects %s', (_label, value) => {
    expect(() => validateScanPayload(value)).toThrow(ScanPayloadError);
  });
});
