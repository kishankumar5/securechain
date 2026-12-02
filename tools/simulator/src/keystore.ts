// The simulator's local keystore (tools/simulator/.keys/, gitignored).
//
// Each device's Ed25519 private key is a PKCS#8 PEM file named after the
// device id, readable only by the owner (0600). That's the same format the
// seed devices use and the web app's operator page can import. An index file
// (simulator.json) records which devices the simulator created and for which
// server; it holds no secrets. Private keys never leave this directory.

import { createPrivateKey } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { hexToBytes, publicKeyFromSecretKey, UUID_RE } from '@securechain/core';

export interface SimDevice {
  id: string;
  name: string;
  location: string;
  sequence_order: number;
  lat_e6: number | null;
  lon_e6: number | null;
  /** 32-byte public key, lowercase hex. */
  public_key: string;
}

export interface KeystoreIndex {
  version: 1;
  /** The Supabase URL these devices are registered with. */
  server: string;
  route: { createdAt: string; legSeconds: number; devices: SimDevice[] } | null;
  load: { devices: SimDevice[] } | null;
}

export class KeystoreError extends Error {
  override name = 'KeystoreError';
}

/** Encodes a 32-byte Ed25519 seed as an unencrypted PKCS#8 PEM (via node:crypto). */
export function secretKeyToPem(secretKey: Uint8Array): string {
  if (secretKey.length !== 32) throw new KeystoreError('An Ed25519 secret key is 32 bytes.');
  const x = Buffer.from(hexToBytes(publicKeyFromSecretKey(secretKey))).toString('base64url');
  const d = Buffer.from(secretKey).toString('base64url');
  return createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', d, x }, format: 'jwk' })
    .export({ type: 'pkcs8', format: 'pem' })
    .toString();
}

/** Decodes a PKCS#8 PEM Ed25519 private key to its 32-byte seed. */
export function pemToSecretKey(pem: string): Uint8Array {
  let jwk: { kty?: string; crv?: string; d?: string };
  try {
    jwk = createPrivateKey(pem).export({ format: 'jwk' });
  } catch {
    throw new KeystoreError('Not a readable PEM private key.');
  }
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.d) {
    throw new KeystoreError('Not an Ed25519 private key.');
  }
  return new Uint8Array(Buffer.from(jwk.d, 'base64url'));
}

export class Keystore {
  readonly dir: string;

  constructor(dir: string) {
    this.dir = dir;
  }

  private keyPath(deviceId: string): string {
    if (!UUID_RE.test(deviceId)) throw new KeystoreError(`Invalid device id ${deviceId}`);
    return path.join(this.dir, `${deviceId}.pem`);
  }

  private get indexPath(): string {
    return path.join(this.dir, 'simulator.json');
  }

  private ensureDir(): void {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    // mkdirSync ignores mode for a directory that already exists.
    chmodSync(this.dir, 0o700);
  }

  /** Device ids of every key file in the keystore. */
  listKeyIds(): string[] {
    if (!existsSync(this.dir)) return [];
    return readdirSync(this.dir)
      .filter((f) => f.endsWith('.pem'))
      .map((f) => f.slice(0, -4))
      .filter((id) => UUID_RE.test(id));
  }

  deleteKey(deviceId: string): void {
    rmSync(this.keyPath(deviceId), { force: true });
  }

  readIndex(): KeystoreIndex | null {
    if (!existsSync(this.indexPath)) return null;
    const index = JSON.parse(readFileSync(this.indexPath, 'utf8')) as KeystoreIndex;
    if (index.version !== 1)
      throw new KeystoreError(`Unsupported keystore version ${index.version}`);
    return index;
  }

  writeIndex(index: KeystoreIndex): void {
    this.ensureDir();
    writeFileSync(this.indexPath, `${JSON.stringify(index, null, 2)}\n`, { mode: 0o600 });
  }

  hasKey(deviceId: string): boolean {
    return existsSync(this.keyPath(deviceId));
  }

  /** Writes a new key file; refuses to overwrite an existing one. */
  saveKey(deviceId: string, secretKey: Uint8Array): void {
    this.ensureDir();
    const file = this.keyPath(deviceId);
    writeFileSync(file, secretKeyToPem(secretKey), { mode: 0o600, flag: 'wx' });
    chmodSync(file, 0o600);
  }

  loadKey(deviceId: string): Uint8Array {
    const file = this.keyPath(deviceId);
    if (!existsSync(file)) throw new KeystoreError(`No key for device ${deviceId} in ${this.dir}`);
    return pemToSecretKey(readFileSync(file, 'utf8'));
  }
}
