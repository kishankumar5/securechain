import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  bytesToHex,
  generateKeyPair,
  hexToBytes,
  publicKeyFromSecretKey,
  scanSigningBytes,
  signScan,
} from '@securechain/core';
import { afterEach, describe, expect, it } from 'vitest';
import { Keystore, KeystoreError, pemToSecretKey, secretKeyToPem } from '../src/keystore.ts';

// RFC 8032 section 7.1, test 1.
const RFC_SECRET = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const RFC_PUBLIC = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const DEVICE = 'b0000000-0000-4000-8000-0000000000c1';

function derOf(pem: string): string {
  const b64 = pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');
  return Buffer.from(b64, 'base64').toString('hex');
}

describe('PEM encoding', () => {
  it('round-trips the RFC 8032 test key', () => {
    const pem = secretKeyToPem(hexToBytes(RFC_SECRET));
    expect(pem).toMatch(/^-----BEGIN PRIVATE KEY-----\n/);
    expect(bytesToHex(pemToSecretKey(pem))).toBe(RFC_SECRET);
    expect(publicKeyFromSecretKey(pemToSecretKey(pem))).toBe(RFC_PUBLIC);
  });

  it('writes the plain RFC 8410 PKCS#8 form the web app imports', () => {
    expect(derOf(secretKeyToPem(hexToBytes(RFC_SECRET)))).toBe(
      `302e020100300506032b657004220420${RFC_SECRET}`,
    );
  });

  it('produces keys whose core signatures verify with node:crypto', () => {
    const { secretKey, publicKey } = generateKeyPair();
    const pem = secretKeyToPem(secretKey);
    const message = 'securechain simulator interop';
    const signature = hexToBytes(signScan(message, pemToSecretKey(pem)));
    const nodeKey = createPublicKey(pem);
    expect(verify(null, scanSigningBytes(message), nodeKey, signature)).toBe(true);
    expect(Buffer.from(nodeKey.export({ format: 'jwk' }).x!, 'base64url').toString('hex')).toBe(
      publicKey,
    );
  });

  it('rejects other key types and garbage', () => {
    const p256 = generateKeyPairSync('ec', { namedCurve: 'P-256' })
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString();
    expect(() => pemToSecretKey(p256)).toThrow(KeystoreError);
    expect(() => pemToSecretKey('not a key')).toThrow(KeystoreError);
    expect(() => secretKeyToPem(new Uint8Array(31))).toThrow(KeystoreError);
  });
});

describe('Keystore', () => {
  let dir: string | undefined;
  const fresh = () => {
    dir = mkdtempSync(path.join(tmpdir(), 'securechain-keystore-'));
    return new Keystore(path.join(dir, 'keys'));
  };
  afterEach(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
    dir = undefined;
  });

  it('saves keys readable only by the owner and loads them back', () => {
    const keystore = fresh();
    const { secretKey } = generateKeyPair();
    keystore.saveKey(DEVICE, secretKey);
    expect(keystore.hasKey(DEVICE)).toBe(true);
    expect(statSync(path.join(keystore.dir, `${DEVICE}.pem`)).mode & 0o777).toBe(0o600);
    expect(statSync(keystore.dir).mode & 0o777).toBe(0o700);
    expect(bytesToHex(keystore.loadKey(DEVICE))).toBe(bytesToHex(secretKey));
  });

  it('tightens an existing keystore directory to 0700 and lists and deletes keys', () => {
    const keystore = fresh();
    mkdirSync(keystore.dir, { mode: 0o755 });
    keystore.saveKey(DEVICE, generateKeyPair().secretKey);
    expect(statSync(keystore.dir).mode & 0o777).toBe(0o700);
    expect(keystore.listKeyIds()).toEqual([DEVICE]);
    keystore.deleteKey(DEVICE);
    expect(keystore.listKeyIds()).toEqual([]);
  });

  it('never overwrites an existing key', () => {
    const keystore = fresh();
    keystore.saveKey(DEVICE, generateKeyPair().secretKey);
    expect(() => keystore.saveKey(DEVICE, generateKeyPair().secretKey)).toThrow();
  });

  it('refuses ids that are not device UUIDs', () => {
    const keystore = fresh();
    expect(() => keystore.saveKey('../escape', generateKeyPair().secretKey)).toThrow(KeystoreError);
    expect(() => keystore.loadKey(DEVICE)).toThrow(/No key/);
  });

  it('round-trips the index, which holds no secrets', () => {
    const keystore = fresh();
    expect(keystore.readIndex()).toBeNull();
    const index = {
      version: 1 as const,
      server: 'http://127.0.0.1:54321',
      route: { createdAt: '2026-12-01T00:00:00.000Z', legSeconds: 2, devices: [] },
      load: null,
    };
    keystore.writeIndex(index);
    expect(keystore.readIndex()).toEqual(index);
  });
});
