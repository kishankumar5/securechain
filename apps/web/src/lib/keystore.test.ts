// Runs in the installed Chrome: real Web Crypto Ed25519 and IndexedDB.
import {
  buildSignedMessage,
  bytesToHex,
  computeEntryHash,
  concatBytes,
  createScanPayload,
  genesisHash,
  hexToBytes,
  signScan,
  verifyChain,
  verifyScan,
  type ChainEntry,
} from '@securechain/core';
import { afterEach, describe, expect, it } from 'vitest';
import { seededKey } from '../test/fixtures.ts';
import {
  createDeviceKey,
  deleteDeviceKey,
  getDeviceKey,
  importDeviceKeyFile,
  KeystoreError,
  keystoreSupport,
  listDeviceKeyIds,
  saveDeviceKey,
  signWithDeviceKey,
} from './keystore.ts';

const DEVICE_A = 'b0000000-0000-4000-8000-00000000000a';
const DEVICE_B = 'b0000000-0000-4000-8000-00000000000b';
const ITEM = '30000000-0000-4000-8000-0000000000aa';
const TAG = 'TAG-KEYSTORE';

function pemFor(secretKey: Uint8Array): string {
  const der = concatBytes(hexToBytes('302e020100300506032b657004220420'), secretKey);
  const b64 = btoa(String.fromCharCode(...der));
  return `-----BEGIN PRIVATE KEY-----\n${b64.match(/.{1,64}/g)!.join('\n')}\n-----END PRIVATE KEY-----\n`;
}

function message(deviceId: string, seq = 1, prevHash = genesisHash(ITEM, TAG)) {
  return buildSignedMessage({
    itemId: ITEM,
    seq,
    prevHash,
    deviceId,
    payload: createScanPayload({ tagId: TAG, deviceId }),
  });
}

async function rejection(promise: Promise<unknown>): Promise<KeystoreError> {
  const error = await promise.then(
    () => null,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(KeystoreError);
  return error as KeystoreError;
}

afterEach(async () => {
  await deleteDeviceKey(DEVICE_A);
  await deleteDeviceKey(DEVICE_B);
});

describe('device key store', () => {
  it('is supported in this browser', async () => {
    expect(await keystoreSupport()).toBe('ok');
  });

  it('generates non-extractable keys whose signatures pass the strict verifier', async () => {
    const pending = await createDeviceKey();
    expect(pending.publicKey).toMatch(/^[0-9a-f]{64}$/);
    expect(pending.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey('pkcs8', pending.privateKey)).rejects.toThrow();

    await saveDeviceKey(DEVICE_A, pending);
    const msg = message(DEVICE_A);
    expect(verifyScan(msg, await signWithDeviceKey(DEVICE_A, msg), pending.publicKey)).toBe(true);
  });

  it('keeps keys in IndexedDB as non-extractable CryptoKeys', async () => {
    const pending = await createDeviceKey();
    await saveDeviceKey(DEVICE_A, pending);
    expect(await listDeviceKeyIds()).toContain(DEVICE_A);

    const stored = await getDeviceKey(DEVICE_A);
    expect(stored?.publicKey).toBe(pending.publicKey);
    expect(stored?.source).toBe('generated');
    expect(stored?.privateKey).toBeInstanceOf(CryptoKey);
    expect(stored?.privateKey.extractable).toBe(false);
    expect(stored?.privateKey.usages).toEqual(['sign']);

    await deleteDeviceKey(DEVICE_A);
    expect(await getDeviceKey(DEVICE_A)).toBeUndefined();
    expect((await rejection(signWithDeviceKey(DEVICE_A, message(DEVICE_A)))).code).toBe(
      'missing_key',
    );
  });

  it('imports a PKCS#8 key file and signs byte-for-byte like @securechain/core', async () => {
    const key = seededKey('keystore-import');
    await importDeviceKeyFile(DEVICE_A, pemFor(key.secretKey), key.publicKey);
    expect((await getDeviceKey(DEVICE_A))?.source).toBe('imported');
    expect((await getDeviceKey(DEVICE_A))?.privateKey.extractable).toBe(false);

    const msg = message(DEVICE_A);
    expect(await signWithDeviceKey(DEVICE_A, msg)).toBe(signScan(msg, key.secretKey));
  });

  it('refuses a key file that does not match the registered device', async () => {
    const key = seededKey('keystore-a');
    const other = seededKey('keystore-b');
    const error = await rejection(
      importDeviceKeyFile(DEVICE_A, pemFor(key.secretKey), other.publicKey),
    );
    expect(error.code).toBe('key_mismatch');
    expect(await getDeviceKey(DEVICE_A)).toBeUndefined();
  });

  it('refuses files that are not unencrypted Ed25519 keys', async () => {
    const key = seededKey('keystore-c');
    const notPem = await rejection(importDeviceKeyFile(DEVICE_A, 'hello', key.publicKey));
    expect(notPem.code).toBe('bad_key_file');

    const rsaLike = `-----BEGIN PRIVATE KEY-----\n${btoa('x'.repeat(120))}\n-----END PRIVATE KEY-----`;
    expect((await rejection(importDeviceKeyFile(DEVICE_A, rsaLike, key.publicKey))).code).toBe(
      'bad_key_file',
    );

    const encrypted =
      '-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----';
    expect((await rejection(importDeviceKeyFile(DEVICE_A, encrypted, key.publicKey))).code).toBe(
      'bad_key_file',
    );
  });

  it('builds a custody chain that verifies end to end', async () => {
    const a = await createDeviceKey();
    const b = await createDeviceKey();
    await saveDeviceKey(DEVICE_A, a);
    await saveDeviceKey(DEVICE_B, b);

    const entries: ChainEntry[] = [];
    let head = { seq: 0, hash: genesisHash(ITEM, TAG) };
    for (const [i, deviceId] of [DEVICE_A, DEVICE_B, DEVICE_A].entries()) {
      const payload = createScanPayload({ tagId: TAG, deviceId });
      const seq = head.seq + 1;
      const msg = buildSignedMessage({ itemId: ITEM, seq, prevHash: head.hash, deviceId, payload });
      const signature = await signWithDeviceKey(deviceId, msg);
      const createdAtMs = Date.parse('2026-11-16T10:00:00.000Z') + i * 60_000;
      const entry_hash = computeEntryHash(msg, signature, createdAtMs);
      entries.push({
        item_id: ITEM,
        seq,
        device_id: deviceId,
        payload: { ...payload },
        signature,
        prev_hash: head.hash,
        entry_hash,
        created_at_ms: createdAtMs,
      });
      head = { seq, hash: entry_hash };
    }

    const result = verifyChain(entries, {
      item: {
        id: ITEM,
        tag_id: TAG,
        genesis_hash: genesisHash(ITEM, TAG),
        current_seq: head.seq,
        current_head_hash: head.hash,
      },
      devices: [
        { id: DEVICE_A, public_key: a.publicKey, revoked_at_ms: null },
        { id: DEVICE_B, public_key: b.publicKey, revoked_at_ms: null },
      ],
    });
    expect(result.ok).toBe(true);
    expect(bytesToHex(hexToBytes(head.hash))).toBe(head.hash);
  });
});
