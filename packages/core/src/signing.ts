// Ed25519 device keys and scan signatures (@noble/curves, RFC 8032 strict mode).

import { ed25519 } from '@noble/curves/ed25519.js';
import {
  EncodingError,
  UUID_RE,
  bytesToHex,
  concatBytes,
  hexToBytes,
  isHex,
  utf8,
} from './bytes.ts';
import { canonicalize, type JsonObject } from './canonical.ts';
import { DOMAIN_TAGS, domainPrefix } from './hash.ts';
import { createScanPayload, type ScanPayload } from './payload.ts';

export interface DeviceKeyPair {
  /** 32-byte Ed25519 seed. Never leaves the device. */
  secretKey: Uint8Array;
  /** 32-byte public key as lowercase hex, the value registered in devices.public_key. */
  publicKey: string;
}

export function generateKeyPair(): DeviceKeyPair {
  const { secretKey, publicKey } = ed25519.keygen();
  return { secretKey, publicKey: bytesToHex(publicKey) };
}

export function publicKeyFromSecretKey(secretKey: Uint8Array): string {
  return bytesToHex(ed25519.getPublicKey(secretKey));
}

/**
 * True for a canonical encoding of a curve point that is not of small order.
 * Small-order keys would let anyone forge signatures, so they are never valid.
 */
export function isValidPublicKey(publicKeyHex: string): boolean {
  if (!isHex(publicKeyHex, 32)) return false;
  try {
    return !ed25519.Point.fromBytes(hexToBytes(publicKeyHex), false).isSmallOrder();
  } catch {
    return false;
  }
}

export interface SignedMessageFields {
  itemId: string;
  seq: number;
  prevHash: string;
  deviceId: string;
  payload: JsonObject | ScanPayload;
}

/** The exact text a device signs: JCS({ v, item_id, seq, prev_hash, device_id, payload }). */
export function buildSignedMessage(fields: SignedMessageFields): string {
  if (!UUID_RE.test(fields.itemId)) throw new EncodingError('item_id must be a lowercase UUID');
  if (!UUID_RE.test(fields.deviceId)) throw new EncodingError('device_id must be a lowercase UUID');
  if (!Number.isSafeInteger(fields.seq) || fields.seq < 1)
    throw new EncodingError('seq must be >= 1');
  if (!isHex(fields.prevHash, 32))
    throw new EncodingError('prev_hash must be 64 lowercase hex chars');
  return canonicalize({
    v: 1,
    item_id: fields.itemId,
    seq: fields.seq,
    prev_hash: fields.prevHash,
    device_id: fields.deviceId,
    payload: fields.payload,
  });
}

/** "securechain/v1/scan" || 0x00 || UTF-8(signed message). */
export function scanSigningBytes(signedMessage: string): Uint8Array {
  return concatBytes(domainPrefix(DOMAIN_TAGS.scan), utf8(signedMessage));
}

/** Signs a signed message with a device secret key; returns the 64-byte signature as hex. */
export function signScan(signedMessage: string, secretKey: Uint8Array): string {
  return bytesToHex(ed25519.sign(scanSigningBytes(signedMessage), secretKey));
}

/**
 * Verifies a scan signature. Returns false (never throws) for malformed input,
 * invalid or small-order public keys, and non-canonical signatures.
 */
export function verifyScan(
  signedMessage: string,
  signatureHex: string,
  publicKeyHex: string,
): boolean {
  if (!isHex(signatureHex, 64) || !isValidPublicKey(publicKeyHex)) return false;
  try {
    return ed25519.verify(
      hexToBytes(signatureHex),
      scanSigningBytes(signedMessage),
      hexToBytes(publicKeyHex),
      { zip215: false },
    );
  } catch {
    return false;
  }
}

/** What a device sends to the scan Edge Function (item_id is optional there; the tag identifies the item). */
export interface ScanSubmission {
  item_id: string;
  device_id: string;
  seq: number;
  prev_hash: string;
  payload: ScanPayload;
  signature: string;
}

/**
 * Builds and signs the next entry for an item, given its current head
 * (items.current_seq and items.current_head_hash).
 */
export function createSignedScan(options: {
  secretKey: Uint8Array;
  itemId: string;
  tagId: string;
  deviceId: string;
  head: { seq: number; hash: string };
  timestamp?: Date;
  nonce?: string;
}): ScanSubmission {
  const payload = createScanPayload({
    tagId: options.tagId,
    deviceId: options.deviceId,
    ...(options.timestamp !== undefined && { timestamp: options.timestamp }),
    ...(options.nonce !== undefined && { nonce: options.nonce }),
  });
  const seq = options.head.seq + 1;
  const message = buildSignedMessage({
    itemId: options.itemId,
    seq,
    prevHash: options.head.hash,
    deviceId: options.deviceId,
    payload,
  });
  return {
    item_id: options.itemId,
    device_id: options.deviceId,
    seq,
    prev_hash: options.head.hash,
    payload,
    signature: signScan(message, options.secretKey),
  };
}
