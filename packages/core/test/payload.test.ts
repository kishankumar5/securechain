import { describe, expect, it } from 'vitest';
import {
  NONCE_RE,
  ScanPayloadError,
  createScanPayload,
  randomNonce,
  validateScanPayload,
  type ScanPayload,
} from '../src/index.ts';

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
