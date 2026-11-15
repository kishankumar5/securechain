import { describe, expect, it } from 'vitest';
import {
  EncodingError,
  computeEntryHash,
  genesisHash,
  hexToBytes,
  int64BE,
  sha256Hex,
  uuidToBytes,
} from '../src/index.ts';

const MESSAGE = '{"v":1}';
const SIG = 'ab'.repeat(64);

describe('sha256Hex', () => {
  it('matches the FIPS 180-2 vectors', () => {
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('hashes strings as UTF-8 and bytes as-is', () => {
    expect(sha256Hex('é')).toBe(sha256Hex(new Uint8Array([0xc3, 0xa9])));
  });
});

describe('genesisHash', () => {
  const item = '11111111-1111-4111-8111-111111111111';

  it('is unique per item and per tag', () => {
    const base = genesisHash(item, 'TAG-1');
    expect(genesisHash('11111111-1111-4111-8111-111111111112', 'TAG-1')).not.toBe(base);
    expect(genesisHash(item, 'TAG-2')).not.toBe(base);
  });

  it('rejects malformed input', () => {
    expect(() => genesisHash('E0000000-0000-4000-8000-00000000000A', 'TAG-1')).toThrow(
      EncodingError,
    );
    expect(() => genesisHash('not-a-uuid', 'TAG-1')).toThrow(EncodingError);
    expect(() => genesisHash(item, '')).toThrow(EncodingError);
  });
});

describe('computeEntryHash', () => {
  const base = computeEntryHash(MESSAGE, SIG, 1_000);

  it('is deterministic', () => {
    expect(computeEntryHash(MESSAGE, SIG, 1_000)).toBe(base);
  });

  it('changes when any input changes', () => {
    expect(computeEntryHash('{"v":2}', SIG, 1_000)).not.toBe(base);
    expect(computeEntryHash(MESSAGE, 'ac' + SIG.slice(2), 1_000)).not.toBe(base);
    expect(computeEntryHash(MESSAGE, SIG, 1_001)).not.toBe(base);
  });

  it('rejects signatures that are not 64 bytes of lowercase hex', () => {
    expect(() => computeEntryHash(MESSAGE, SIG.slice(2), 1_000)).toThrow(EncodingError);
    expect(() => computeEntryHash(MESSAGE, SIG.toUpperCase(), 1_000)).toThrow(EncodingError);
  });

  it('rejects timestamps that are not non-negative safe integers', () => {
    expect(() => computeEntryHash(MESSAGE, SIG, 1.5)).toThrow(EncodingError);
    expect(() => computeEntryHash(MESSAGE, SIG, -1)).toThrow(EncodingError);
  });
});

describe('byte helpers', () => {
  it('encodes int64 big-endian', () => {
    expect([...int64BE(1794744000123)]).toEqual([0, 0, 1, 161, 223, 20, 30, 123]);
  });

  it('encodes UUIDs as their 16 raw bytes', () => {
    expect(uuidToBytes('00010203-0405-0607-0809-0a0b0c0d0e0f')).toEqual(
      new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]),
    );
  });

  it('rejects uppercase, odd-length, and wrong-length hex', () => {
    expect(() => hexToBytes('AB')).toThrow(EncodingError);
    expect(() => hexToBytes('abc')).toThrow(EncodingError);
    expect(() => hexToBytes('abcd', 1)).toThrow(EncodingError);
  });
});
