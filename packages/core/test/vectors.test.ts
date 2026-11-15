// Shared vectors from scripts/generate-vectors.mjs (node:crypto only). The
// same values are checked in Postgres, Deno, and the browser.
import { describe, expect, it } from 'vitest';
import {
  buildSignedMessage,
  canonicalize,
  computeEntryHash,
  genesisHash,
  hexToBytes,
  publicKeyFromSecretKey,
  sha256Hex,
  signScan,
  verifyChain,
  verifyScan,
  type ChainEntry,
} from '../src/index.ts';
import vectors from './vectors.json' with { type: 'json' };

describe('shared test vectors', () => {
  it.each(vectors.canonical)('canonicalize($input)', ({ input, output }) => {
    expect(canonicalize(JSON.parse(input))).toBe(output);
  });

  it.each(vectors.genesis)('genesis hash for $tag_id', ({ item_id, tag_id, hash }) => {
    expect(genesisHash(item_id, tag_id)).toBe(hash);
  });

  it('signed message bytes match', () => {
    const [v] = vectors.signed_message;
    const f = v!.fields;
    const message = buildSignedMessage({
      itemId: f.item_id,
      seq: f.seq,
      prevHash: f.prev_hash,
      deviceId: f.device_id,
      payload: f.payload,
    });
    expect(message).toBe(v!.message);
    expect(new TextEncoder().encode(message).length).toBe(v!.utf8_length);
    expect(sha256Hex(message)).toBe(v!.sha256);
  });

  it('entry hash matches', () => {
    const [v] = vectors.entry_hash;
    expect(Date.parse(v!.created_at)).toBe(v!.created_at_ms);
    expect(computeEntryHash(v!.message, v!.signature, v!.created_at_ms)).toBe(v!.hash);
  });

  it('Ed25519 matches RFC 8032 test 1', () => {
    const v = vectors.ed25519.rfc8032_test1;
    const secretKey = hexToBytes(v.secret_key, 32);
    expect(publicKeyFromSecretKey(secretKey)).toBe(v.public_key);
  });

  it('scan signature matches OpenSSL byte for byte and verifies', () => {
    const v = vectors.ed25519.scan;
    expect(signScan(v.message, hexToBytes(v.secret_key, 32))).toBe(v.signature);
    expect(verifyScan(v.message, v.signature, v.public_key)).toBe(true);
  });

  it('the vector chain verifies', () => {
    const { item, devices, entries } = vectors.chain;
    const result = verifyChain(entries as ChainEntry[], {
      item,
      devices: devices.map((d) => ({ ...d, revoked_at_ms: null })),
    });
    expect(result.issues).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.firstBrokenIndex).toBeNull();
  });
});
