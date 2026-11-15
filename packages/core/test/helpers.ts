// Builds honest, fully signed chains the same way the device + database do.
// Keys, nonces, and timestamps are derived from `seed`, so a chain is fully
// deterministic and fast-check can shrink failures reproducibly.

import {
  buildSignedMessage,
  computeEntryHash,
  createSignedScan,
  genesisHash,
  publicKeyFromSecretKey,
  sha256Bytes,
  sha256Hex,
  type ChainDevice,
  type ChainEntry,
  type ChainItem,
  type DeviceKeyPair,
} from '../src/index.ts';

export const ITEM_ID = '30000000-0000-4000-8000-000000000001';
export const OTHER_ITEM_ID = '30000000-0000-4000-8000-000000000002';
export const TAG_ID = 'TAG-TEST-1';
const T0 = Date.parse('2026-11-16T09:00:00.000Z');
const HOUR = 3_600_000;

export interface TestChain {
  item: ChainItem;
  devices: ChainDevice[];
  keys: DeviceKeyPair[];
  entries: ChainEntry[];
}

export function deviceId(n: number): string {
  return `20000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
}

export function seededKey(label: string): DeviceKeyPair {
  const secretKey = sha256Bytes(`test-key:${label}`);
  return { secretKey, publicKey: publicKeyFromSecretKey(secretKey) };
}

/** Signs and "appends" one entry exactly as submit-scan + Postgres would. */
export function appendEntry(options: {
  key: DeviceKeyPair;
  deviceId: string;
  itemId?: string;
  tagId?: string;
  head: { seq: number; hash: string };
  createdAtMs: number;
  nonceLabel: string;
}): ChainEntry {
  const scan = createSignedScan({
    secretKey: options.key.secretKey,
    itemId: options.itemId ?? ITEM_ID,
    tagId: options.tagId ?? TAG_ID,
    deviceId: options.deviceId,
    head: options.head,
    timestamp: new Date(options.createdAtMs - 1_234),
    nonce: sha256Hex(`nonce:${options.nonceLabel}`).slice(0, 32),
  });
  const message = buildSignedMessage({
    itemId: scan.item_id,
    seq: scan.seq,
    prevHash: scan.prev_hash,
    deviceId: scan.device_id,
    payload: scan.payload,
  });
  return {
    item_id: scan.item_id,
    seq: scan.seq,
    device_id: scan.device_id,
    payload: { ...scan.payload },
    signature: scan.signature,
    prev_hash: scan.prev_hash,
    entry_hash: computeEntryHash(message, scan.signature, options.createdAtMs),
    created_at_ms: options.createdAtMs,
  };
}

/** An honest chain of `length` entries; devices sign round robin. */
export function makeChain(length: number, deviceCount = 3, seed = 0): TestChain {
  const keys = Array.from({ length: deviceCount }, (_, i) => seededKey(`${seed}:${i}`));
  const devices: ChainDevice[] = keys.map((k, i) => ({
    id: deviceId(i + 1),
    public_key: k.publicKey,
    revoked_at_ms: null,
  }));
  const genesis = genesisHash(ITEM_ID, TAG_ID);
  const entries: ChainEntry[] = [];
  let head = { seq: 0, hash: genesis };
  for (let i = 0; i < length; i++) {
    const d = i % deviceCount;
    const entry = appendEntry({
      key: keys[d]!,
      deviceId: devices[d]!.id,
      head,
      createdAtMs: T0 + i * HOUR + 1_234,
      nonceLabel: `${seed}:${i}`,
    });
    entries.push(entry);
    head = { seq: entry.seq, hash: entry.entry_hash };
  }
  const item: ChainItem = {
    id: ITEM_ID,
    tag_id: TAG_ID,
    genesis_hash: genesis,
    current_seq: head.seq,
    current_head_hash: head.hash,
  };
  return { item, devices, keys, entries };
}

export function clone<T>(value: T): T {
  return structuredClone(value);
}

/** Flips the lowest bit of the byte at `byteIndex` in a lowercase hex string. */
export function flipHexBit(hex: string, byteIndex = 0): string {
  const i = (byteIndex % (hex.length / 2)) * 2;
  const byte = Number.parseInt(hex.slice(i, i + 2), 16) ^ 1;
  return hex.slice(0, i) + byte.toString(16).padStart(2, '0') + hex.slice(i + 2);
}
