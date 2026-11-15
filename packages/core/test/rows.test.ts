import { describe, expect, it } from 'vitest';
import {
  EncodingError,
  byteaToHex,
  chainDeviceFromRow,
  chainEntryFromRow,
  chainItemFromRow,
  hexToBytea,
  timestampToMs,
  verifyChain,
} from '../src/index.ts';
import { makeChain } from './helpers.ts';

describe('PostgREST row adapters', () => {
  it('converts bytea strings both ways', () => {
    expect(byteaToHex('\\x00ff')).toBe('00ff');
    expect(hexToBytea('00ff')).toBe('\\x00ff');
    expect(() => byteaToHex('00ff')).toThrow(EncodingError);
    expect(() => byteaToHex('\\x00FF')).toThrow(EncodingError);
  });

  it('parses PostgREST timestamps to Unix ms', () => {
    expect(timestampToMs('2026-11-16T10:00:00.123+00:00')).toBe(
      Date.parse('2026-11-16T10:00:00.123Z'),
    );
    expect(() => timestampToMs('yesterday')).toThrow(EncodingError);
  });

  it('round-trips a chain through row shape and still verifies', () => {
    const { item, devices, entries } = makeChain(3);
    const iso = (ms: number) => new Date(ms).toISOString().replace('Z', '+00:00');
    const result = verifyChain(
      entries.map((e) =>
        chainEntryFromRow({
          ...e,
          signature: hexToBytea(e.signature),
          prev_hash: hexToBytea(e.prev_hash),
          entry_hash: hexToBytea(e.entry_hash),
          created_at: iso(e.created_at_ms),
        }),
      ),
      {
        item: chainItemFromRow({
          ...item,
          genesis_hash: hexToBytea(item.genesis_hash),
          current_head_hash: hexToBytea(item.current_head_hash),
        }),
        devices: devices.map((d) =>
          chainDeviceFromRow({ id: d.id, public_key: hexToBytea(d.public_key), revoked_at: null }),
        ),
      },
    );
    expect(result.ok).toBe(true);
  });
});
