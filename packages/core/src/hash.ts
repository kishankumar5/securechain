// SHA-256 hashing with versioned domain separation. See docs/FORMATS.md.

import { sha256 } from '@noble/hashes/sha2.js';
import {
  EncodingError,
  bytesToHex,
  concatBytes,
  hexToBytes,
  int64BE,
  utf8,
  uuidToBytes,
} from './bytes.ts';

export const DOMAIN_TAGS = {
  genesis: 'securechain/v1/genesis',
  scan: 'securechain/v1/scan',
  entry: 'securechain/v1/entry',
} as const;

/** The domain tag followed by a 0x00 separator byte. */
export function domainPrefix(tag: string): Uint8Array {
  return concatBytes(utf8(tag), new Uint8Array([0]));
}

export function sha256Bytes(data: Uint8Array | string): Uint8Array {
  return sha256(typeof data === 'string' ? utf8(data) : data);
}

/** Lowercase hex SHA-256 of bytes or of a string's UTF-8 encoding. */
export function sha256Hex(data: Uint8Array | string): string {
  return bytesToHex(sha256Bytes(data));
}

/**
 * Per-item genesis hash, the prev_hash of an item's first entry:
 * SHA-256("securechain/v1/genesis" || 0x00 || item_id[16] || SHA-256(tag_id)).
 */
export function genesisHash(itemId: string, tagId: string): string {
  if (typeof tagId !== 'string' || tagId.length === 0)
    throw new EncodingError('tag_id is required');
  return sha256Hex(
    concatBytes(domainPrefix(DOMAIN_TAGS.genesis), uuidToBytes(itemId), sha256Bytes(tagId)),
  );
}

/**
 * Entry hash, computed identically by Postgres when the entry is appended:
 * SHA-256("securechain/v1/entry" || 0x00 || SHA-256(signed_message) || signature[64]
 *         || int64_be(created_at_ms)).
 */
export function computeEntryHash(
  signedMessage: string,
  signatureHex: string,
  createdAtMs: number,
): string {
  return sha256Hex(
    concatBytes(
      domainPrefix(DOMAIN_TAGS.entry),
      sha256Bytes(signedMessage),
      hexToBytes(signatureHex, 64),
      int64BE(createdAtMs),
    ),
  );
}
