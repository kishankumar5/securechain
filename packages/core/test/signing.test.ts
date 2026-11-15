import { ed25519 } from '@noble/curves/ed25519.js';
import { describe, expect, it } from 'vitest';
import {
  buildSignedMessage,
  bytesToHex,
  createSignedScan,
  generateKeyPair,
  genesisHash,
  hexToBytes,
  isValidPublicKey,
  publicKeyFromSecretKey,
  signScan,
  utf8,
  verifyScan,
  type ScanPayload,
} from '../src/index.ts';
import { flipHexBit } from './helpers.ts';

const ITEM = 'e0000000-0000-4000-8000-000000000001';
const DEVICE = 'd0000000-0000-4000-8000-000000000001';
const payload: ScanPayload = {
  tag_id: 'TAG-0001',
  device_id: DEVICE,
  timestamp: '2026-11-16T10:00:00.000Z',
  nonce: '00112233445566778899aabbccddeeff',
};
const fields = {
  itemId: ITEM,
  seq: 1,
  prevHash: genesisHash(ITEM, 'TAG-0001'),
  deviceId: DEVICE,
  payload,
};

// Canonical encodings of the eight small-order points of edwards25519.
const SMALL_ORDER_KEYS = [
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
];

describe('keys', () => {
  it('generates distinct 32-byte key pairs', () => {
    const a = generateKeyPair();
    const b = generateKeyPair();
    expect(a.secretKey).toHaveLength(32);
    expect(a.publicKey).toMatch(/^[0-9a-f]{64}$/);
    expect(a.publicKey).not.toBe(b.publicKey);
    expect(publicKeyFromSecretKey(a.secretKey)).toBe(a.publicKey);
    expect(isValidPublicKey(a.publicKey)).toBe(true);
  });

  it('rejects malformed public keys', () => {
    expect(isValidPublicKey('')).toBe(false);
    expect(isValidPublicKey('ab'.repeat(31))).toBe(false);
    expect(isValidPublicKey(generateKeyPair().publicKey.toUpperCase())).toBe(false);
  });

  it.each(SMALL_ORDER_KEYS)('rejects small-order public key %s', (key) => {
    // Sanity check that the fixture really is a small-order point...
    expect(ed25519.Point.fromBytes(hexToBytes(key), false).isSmallOrder()).toBe(true);
    // ...and that the library refuses it.
    expect(isValidPublicKey(key)).toBe(false);
  });
});

describe('sign / verify', () => {
  const { secretKey, publicKey } = generateKeyPair();
  const message = buildSignedMessage(fields);
  const signature = signScan(message, secretKey);

  it('round-trips', () => {
    expect(signature).toMatch(/^[0-9a-f]{128}$/);
    expect(verifyScan(message, signature, publicKey)).toBe(true);
  });

  it('is deterministic (RFC 8032)', () => {
    expect(signScan(message, secretKey)).toBe(signature);
  });

  it.each<[string, Partial<ScanPayload>]>([
    ['timestamp', { timestamp: '2026-11-16T10:00:00.001Z' }],
    ['tag_id', { tag_id: 'TAG-0002' }],
    ['nonce', { nonce: 'f'.repeat(32) }],
    ['device_id', { device_id: 'd0000000-0000-4000-8000-000000000002' }],
  ])('fails when the payload %s is tampered with', (_field, change) => {
    const tampered = buildSignedMessage({ ...fields, payload: { ...payload, ...change } });
    expect(verifyScan(tampered, signature, publicKey)).toBe(false);
  });

  it('fails when the chain position is tampered with', () => {
    expect(verifyScan(buildSignedMessage({ ...fields, seq: 2 }), signature, publicKey)).toBe(false);
    expect(
      verifyScan(
        buildSignedMessage({ ...fields, prevHash: flipHexBit(fields.prevHash) }),
        signature,
        publicKey,
      ),
    ).toBe(false);
    expect(
      verifyScan(
        buildSignedMessage({ ...fields, itemId: 'e0000000-0000-4000-8000-000000000002' }),
        signature,
        publicKey,
      ),
    ).toBe(false);
  });

  it.each([0, 1, 31, 32, 33, 63])('fails when signature byte %i is tampered with', (byte) => {
    expect(verifyScan(message, flipHexBit(signature, byte), publicKey)).toBe(false);
  });

  it('fails with a different key', () => {
    expect(verifyScan(message, signature, generateKeyPair().publicKey)).toBe(false);
  });

  it('fails for a signature made without the domain tag', () => {
    const untagged = bytesToHex(ed25519.sign(utf8(message), secretKey));
    expect(verifyScan(message, untagged, publicKey)).toBe(false);
  });

  it('rejects a malleated signature (S + L)', () => {
    const L = 2n ** 252n + 27742317777372353535851937790883648493n;
    const bytes = hexToBytes(signature);
    let s = 0n;
    for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(bytes[i]!);
    let malleated = s + L;
    for (let i = 32; i < 64; i++) {
      bytes[i] = Number(malleated & 0xffn);
      malleated >>= 8n;
    }
    expect(verifyScan(message, bytesToHex(bytes), publicKey)).toBe(false);
  });

  it('rejects the trivial forgery against the identity key', () => {
    const identity = SMALL_ORDER_KEYS[0]!;
    const forged = identity + '00'.repeat(32); // R = identity, S = 0
    expect(verifyScan(message, forged, identity)).toBe(false);
  });

  it('returns false instead of throwing on malformed input', () => {
    expect(verifyScan(message, 'zz', publicKey)).toBe(false);
    expect(verifyScan(message, signature.slice(2), publicKey)).toBe(false);
    expect(verifyScan(message, signature, 'not-a-key')).toBe(false);
  });
});

describe('createSignedScan', () => {
  it('builds the next entry for the current head', () => {
    const { secretKey, publicKey } = generateKeyPair();
    const head = { seq: 4, hash: 'ab'.repeat(32) };
    const scan = createSignedScan({
      secretKey,
      itemId: ITEM,
      tagId: 'TAG-0001',
      deviceId: DEVICE,
      head,
    });
    expect(scan.seq).toBe(5);
    expect(scan.prev_hash).toBe(head.hash);
    expect(scan.payload.tag_id).toBe('TAG-0001');
    expect(scan.payload.device_id).toBe(DEVICE);
    const message = buildSignedMessage({
      itemId: scan.item_id,
      seq: scan.seq,
      prevHash: scan.prev_hash,
      deviceId: scan.device_id,
      payload: scan.payload,
    });
    expect(verifyScan(message, scan.signature, publicKey)).toBe(true);
  });
});
