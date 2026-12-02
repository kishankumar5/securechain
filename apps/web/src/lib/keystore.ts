// Device keys held by this browser (one origin, one browser profile).
//
// Keys are Web Crypto Ed25519 keys created or imported as NON-EXTRACTABLE and
// stored in IndexedDB as CryptoKey objects. Page scripts can ask the browser
// to sign with them but can never read the private key bytes, so a key cannot
// be copied out of the browser, by this app or by injected script. Only the
// 32-byte public key is ever sent to the server.
//
// Signatures are byte-identical to @securechain/core's (Ed25519 is
// deterministic), and every new or imported key is self-tested against
// core's strict verifier before it is stored.

import {
  bytesToHex,
  equalBytes,
  hexToBytes,
  isValidPublicKey,
  publicKeyFromSecretKey,
  scanSigningBytes,
  verifyScan,
} from '@securechain/core';

const DB_NAME = 'securechain-device-keys';
const DB_VERSION = 1;
const STORE = 'keys';

export interface StoredDeviceKey {
  deviceId: string;
  /** 32-byte public key, lowercase hex (as registered in devices.public_key). */
  publicKey: string;
  /** Non-extractable Ed25519 private key; usable only for signing. */
  privateKey: CryptoKey;
  source: 'generated' | 'imported';
  storedAt: string;
}

/** A freshly generated key pair, not yet tied to a registered device. */
export interface PendingDeviceKey {
  publicKey: string;
  privateKey: CryptoKey;
}

export type KeystoreErrorCode =
  | 'insecure_context'
  | 'unsupported'
  | 'missing_key'
  | 'key_mismatch'
  | 'bad_key_file'
  | 'self_test_failed'
  | 'storage_failed';

export class KeystoreError extends Error {
  override name = 'KeystoreError';
  readonly code: KeystoreErrorCode;
  constructor(code: KeystoreErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

const ED25519 = { name: 'Ed25519' } as const;

/** A copy backed by a plain ArrayBuffer, as Web Crypto's types require. */
function buffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes);
}

function subtle(): SubtleCrypto {
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    throw new KeystoreError(
      'insecure_context',
      'Device keys need a secure connection. Open the app over HTTPS (or on localhost).',
    );
  }
  return globalThis.crypto.subtle;
}

let support: Promise<'ok' | KeystoreErrorCode> | undefined;

/** Whether this browser can hold device keys here. */
export function keystoreSupport(): Promise<'ok' | KeystoreErrorCode> {
  support ??= (async () => {
    try {
      await subtle().generateKey(ED25519, false, ['sign', 'verify']);
      return 'ok' as const;
    } catch (error) {
      return error instanceof KeystoreError ? error.code : ('unsupported' as const);
    }
  })();
  return support;
}

// --- IndexedDB -------------------------------------------------------------

let dbPromise: Promise<IDBDatabase> | undefined;

function openDb(): Promise<IDBDatabase> {
  dbPromise ??= new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      request.result.createObjectStore(STORE, { keyPath: 'deviceId' });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => {
      dbPromise = undefined;
      reject(new KeystoreError('storage_failed', "This browser's key storage isn't available."));
    };
  });
  return dbPromise;
}

async function withStore<T>(
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const db = await openDb();
  return new Promise<T>((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const request = run(tx.objectStore(STORE));
    // Resolve once the transaction commits, so writes are durable.
    tx.oncomplete = () => resolve(request.result);
    tx.onerror = tx.onabort = () =>
      reject(
        new KeystoreError(
          'storage_failed',
          `Couldn't access this browser's key storage: ${tx.error?.message ?? 'unknown error'}`,
        ),
      );
  });
}

export async function getDeviceKey(deviceId: string): Promise<StoredDeviceKey | undefined> {
  return withStore<StoredDeviceKey | undefined>('readonly', (s) => s.get(deviceId));
}

/** Ids of the devices whose keys this browser holds. */
export async function listDeviceKeyIds(): Promise<Set<string>> {
  const keys = await withStore('readonly', (s) => s.getAllKeys());
  return new Set(keys.filter((k): k is string => typeof k === 'string'));
}

export async function deleteDeviceKey(deviceId: string): Promise<void> {
  await withStore('readwrite', (s) => s.delete(deviceId));
}

async function putDeviceKey(record: StoredDeviceKey): Promise<void> {
  await withStore('readwrite', (s) => s.put(record));
}

// --- Keys ------------------------------------------------------------------

const SELF_TEST_MESSAGE = 'securechain device key self-test';

/** Signs a probe and checks it with core's strict verifier against `publicKey`. */
async function selfTest(privateKey: CryptoKey, publicKey: string): Promise<void> {
  if (!isValidPublicKey(publicKey)) {
    throw new KeystoreError('self_test_failed', 'The public key is not a valid Ed25519 key.');
  }
  const signature = await subtle().sign(
    ED25519,
    privateKey,
    buffer(scanSigningBytes(SELF_TEST_MESSAGE)),
  );
  if (!verifyScan(SELF_TEST_MESSAGE, bytesToHex(new Uint8Array(signature)), publicKey)) {
    throw new KeystoreError(
      'self_test_failed',
      "This browser's Ed25519 signatures didn't pass verification, so the key wasn't stored.",
    );
  }
}

/** Generates a non-extractable key pair for a device about to be registered. */
export async function createDeviceKey(): Promise<PendingDeviceKey> {
  const pair = (await subtle().generateKey(ED25519, false, ['sign', 'verify'])) as CryptoKeyPair;
  const publicKey = bytesToHex(new Uint8Array(await subtle().exportKey('raw', pair.publicKey)));
  await selfTest(pair.privateKey, publicKey);
  return { publicKey, privateKey: pair.privateKey };
}

/** Stores a pending key under the id the server gave the registered device. */
export async function saveDeviceKey(deviceId: string, pending: PendingDeviceKey): Promise<void> {
  await putDeviceKey({
    deviceId,
    publicKey: pending.publicKey,
    privateKey: pending.privateKey,
    source: 'generated',
    storedAt: new Date().toISOString(),
  });
}

/** Signs a scan's signed message with this browser's key for the device. Returns hex. */
export async function signWithDeviceKey(deviceId: string, signedMessage: string): Promise<string> {
  const record = await getDeviceKey(deviceId);
  if (!record) {
    throw new KeystoreError('missing_key', "This browser doesn't hold the key for that device.");
  }
  const signature = await subtle().sign(
    ED25519,
    record.privateKey,
    buffer(scanSigningBytes(signedMessage)),
  );
  return bytesToHex(new Uint8Array(signature));
}

// --- Importing a key file ---------------------------------------------------

// RFC 8410 PKCS#8 for Ed25519 is this fixed 16-byte header plus the 32-byte seed.
const PKCS8_ED25519_HEADER = hexToBytes('302e020100300506032b657004220420');

function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const match =
    /^-----BEGIN PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END PRIVATE KEY-----\s*$/.exec(
      pem.trim() + '\n',
    );
  if (!match) {
    throw new KeystoreError(
      'bad_key_file',
      'Expected an unencrypted PEM private key (-----BEGIN PRIVATE KEY-----).',
    );
  }
  try {
    return Uint8Array.from(atob(match[1]!.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
  } catch {
    throw new KeystoreError('bad_key_file', 'The key file is not valid base64.');
  }
}

/**
 * Imports a device's Ed25519 private key from a PKCS#8 PEM file (as written
 * by the device simulator) as a non-extractable key. The key must match the
 * device's registered public key. The decoded key bytes are zeroed after import;
 * the PEM text itself is a JS string and can't be wiped.
 */
export async function importDeviceKeyFile(
  deviceId: string,
  pem: string,
  registeredPublicKey: string,
): Promise<void> {
  const der = pemToDer(pem);
  const seed = der.slice(PKCS8_ED25519_HEADER.length);
  try {
    if (
      der.length !== PKCS8_ED25519_HEADER.length + 32 ||
      !equalBytes(der.subarray(0, PKCS8_ED25519_HEADER.length), PKCS8_ED25519_HEADER)
    ) {
      throw new KeystoreError('bad_key_file', 'That file is not an Ed25519 private key.');
    }
    if (publicKeyFromSecretKey(seed) !== registeredPublicKey) {
      throw new KeystoreError('key_mismatch', "That key doesn't belong to this device.");
    }
    const privateKey = await subtle().importKey('pkcs8', der, ED25519, false, ['sign']);
    await selfTest(privateKey, registeredPublicKey);
    await putDeviceKey({
      deviceId,
      publicKey: registeredPublicKey,
      privateKey,
      source: 'imported',
      storedAt: new Date().toISOString(),
    });
  } finally {
    der.fill(0);
    seed.fill(0);
  }
}
