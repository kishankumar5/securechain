// Custody-chain verification. Recomputes every hash and checks every
// signature from raw data, without trusting any server-provided verdict.

import { isHex } from './bytes.ts';
import type { JsonObject } from './canonical.ts';
import { computeEntryHash, genesisHash } from './hash.ts';
import { validateScanPayload } from './payload.ts';
import { buildSignedMessage, isValidPublicKey, verifyScan } from './signing.ts';

export interface ChainItem {
  id: string;
  tag_id: string;
  genesis_hash: string;
  current_seq: number;
  current_head_hash: string;
}

export interface ChainDevice {
  id: string;
  public_key: string;
  /** Unix ms of revocation, or null if the device is active. */
  revoked_at_ms: number | null;
}

export interface ChainEntry {
  item_id: string;
  seq: number;
  device_id: string;
  payload: JsonObject;
  signature: string;
  prev_hash: string;
  entry_hash: string;
  /** Server receive time in Unix ms (part of entry_hash). */
  created_at_ms: number;
}

export type ChainIssueCode =
  | 'genesis_mismatch' // items.genesis_hash is not derived from (id, tag_id)
  | 'item_mismatch' // entry belongs to a different item
  | 'seq_mismatch' // gap, duplicate, or reordered position
  | 'prev_hash_mismatch' // link to the previous entry (or genesis) is broken
  | 'unknown_device' // signing device is not registered
  | 'invalid_device_key' // registered key is malformed or small-order
  | 'malformed_entry' // entry cannot be encoded (bad hex, payload outside the canonical subset)
  | 'payload_mismatch' // payload shape wrong, or payload tag/device disagree with the entry
  | 'bad_signature' // Ed25519 signature does not verify
  | 'entry_hash_mismatch' // stored entry_hash differs from the recomputed one
  | 'device_revoked' // entry was accepted at or after the device's revocation
  | 'head_mismatch'; // item head disagrees with the last entry (e.g. a truncated tail)

export interface ChainIssue {
  code: ChainIssueCode;
  /** Position in seq order (0 = first entry). Equals the entry count for head_mismatch. */
  index: number;
  message: string;
}

export interface ChainVerification {
  ok: boolean;
  /** Index of the first broken entry in seq order, or null if the whole chain verifies. */
  firstBrokenIndex: number | null;
  issues: ChainIssue[];
  /** Entries in seq order, as verified. */
  entries: ChainEntry[];
}

/**
 * Verifies an item's whole custody chain:
 *   - genesis_hash is derived from the item's id and tag_id
 *   - entries are seq 1..n with no gaps, each linked to the previous entry_hash
 *   - each signature verifies against the device's registered public key
 *   - each entry_hash recomputes from the entry's fields
 *   - no entry was accepted after its device was revoked
 *   - the item's head points at the last entry
 * Entries may be passed in any order; they are checked in seq order.
 */
export function verifyChain(
  entries: readonly ChainEntry[],
  context: { item: ChainItem; devices: readonly ChainDevice[] },
): ChainVerification {
  const { item } = context;
  const devices = new Map(context.devices.map((d) => [d.id, d]));
  const ordered = [...entries].sort((a, b) => a.seq - b.seq);
  const issues: ChainIssue[] = [];
  const flag = (code: ChainIssueCode, index: number, message: string) =>
    issues.push({ code, index, message });

  let expectedGenesis: string | null = null;
  try {
    expectedGenesis = genesisHash(item.id, item.tag_id);
  } catch {
    // Reported below as a genesis mismatch.
  }
  if (expectedGenesis === null || expectedGenesis !== item.genesis_hash) {
    flag('genesis_mismatch', 0, 'item genesis_hash is not derived from its id and tag_id');
  }

  let prev = expectedGenesis ?? item.genesis_hash;
  ordered.forEach((entry, index) => {
    const label = `entry ${index} (seq ${entry.seq})`;
    if (entry.item_id !== item.id) flag('item_mismatch', index, `${label} belongs to another item`);
    if (entry.seq !== index + 1) flag('seq_mismatch', index, `${label} should be seq ${index + 1}`);
    if (entry.prev_hash !== prev)
      flag('prev_hash_mismatch', index, `${label} does not link to its predecessor`);

    try {
      validateScanPayload(entry.payload);
      if (entry.payload.tag_id !== item.tag_id || entry.payload.device_id !== entry.device_id) {
        flag('payload_mismatch', index, `${label} payload names a different tag or device`);
      }
    } catch (error) {
      flag('payload_mismatch', index, `${label} payload: ${(error as Error).message}`);
    }

    let message: string | null = null;
    try {
      message = buildSignedMessage({
        itemId: entry.item_id,
        seq: entry.seq,
        prevHash: entry.prev_hash,
        deviceId: entry.device_id,
        payload: entry.payload,
      });
    } catch (error) {
      flag('malformed_entry', index, `${label} cannot be encoded: ${(error as Error).message}`);
    }

    const device = devices.get(entry.device_id);
    if (!device) {
      flag('unknown_device', index, `${label} was signed by an unregistered device`);
    } else if (!isValidPublicKey(device.public_key)) {
      flag('invalid_device_key', index, `${label} device has an invalid public key`);
    } else if (message !== null && !verifyScan(message, entry.signature, device.public_key)) {
      flag('bad_signature', index, `${label} signature does not verify`);
    }
    // Written as "not before" so an unparseable revocation time fails closed.
    if (device && device.revoked_at_ms !== null && !(entry.created_at_ms < device.revoked_at_ms)) {
      flag('device_revoked', index, `${label} was accepted after its device was revoked`);
    }

    if (message !== null) {
      if (
        !isHex(entry.signature, 64) ||
        !Number.isSafeInteger(entry.created_at_ms) ||
        entry.created_at_ms < 0
      ) {
        flag('malformed_entry', index, `${label} has a malformed signature or timestamp`);
      } else if (
        computeEntryHash(message, entry.signature, entry.created_at_ms) !== entry.entry_hash
      ) {
        flag('entry_hash_mismatch', index, `${label} entry_hash does not match its contents`);
      }
    }

    // Link to the stored hash so a single bad entry is reported once, not cascaded.
    prev = entry.entry_hash;
  });

  if (item.current_seq !== ordered.length || item.current_head_hash !== prev) {
    flag(
      'head_mismatch',
      ordered.length,
      `item head (seq ${item.current_seq}) does not match the last of ${ordered.length} entries`,
    );
  }

  const firstBrokenIndex = issues.length === 0 ? null : Math.min(...issues.map((i) => i.index));
  return { ok: issues.length === 0, firstBrokenIndex, issues, entries: ordered };
}
