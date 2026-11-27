// Verifies a custody record in the browser. The server's own `integrity`
// result is ignored: every hash and signature is recomputed here with
// @securechain/core. Server data can only make the verdict worse (a flagged
// status, open anomalies), never better.

import {
  type ChainDevice,
  type ChainEntry,
  type ChainIssue,
  type ChainIssueCode,
  type ChainVerification,
  verifyChain,
} from '@securechain/core';
import type { Anomaly, CustodyRecord, Device, Item, LedgerEntry } from './types.ts';

export type Verdict = 'verified' | 'flagged' | 'broken';

/**
 * verified: this entry checks out and everything before it does too.
 * failed: this entry has its own problem.
 * after-break: this entry checks out on its own, but follows a failed one.
 */
export type EntryState = 'verified' | 'failed' | 'after-break';

export interface CheckedEntry {
  entry: LedgerEntry;
  /** Position in seq order (0 = first entry). */
  index: number;
  device: Device | undefined;
  state: EntryState;
  issues: ChainIssue[];
  /** Does prev_hash link to the entry before it (or to the genesis anchor)? */
  linked: boolean;
  /** The entry this one links to: its seq, or 0 for the genesis anchor. */
  prevSeq: number;
  anomalies: Anomaly[];
}

export type CheckId = 'anchor' | 'links' | 'signatures' | 'hashes' | 'head';

export interface CustodyCheck {
  id: CheckId;
  ok: boolean;
  label: string;
}

export interface CustodyReport {
  verdict: Verdict;
  item: Item;
  /** Entries in seq order. */
  entries: CheckedEntry[];
  /** Problems with the item record itself rather than any one entry. */
  itemProblems: string[];
  checks: CustodyCheck[];
  openAnomalies: Anomaly[];
  /** Open anomalies not tied to a returned entry (e.g. rejected scans). */
  itemAnomalies: Anomaly[];
  /** Index of the first failed entry, or null. */
  firstFailedIndex: number | null;
  verification: ChainVerification;
}

const ITEM_CODES: ChainIssueCode[] = ['genesis_mismatch', 'head_mismatch'];
const CHECK_CODES: Record<Exclude<CheckId, 'anchor' | 'head'>, ChainIssueCode[]> = {
  links: ['prev_hash_mismatch', 'seq_mismatch', 'item_mismatch'],
  signatures: [
    'bad_signature',
    'unknown_device',
    'invalid_device_key',
    'device_revoked',
    'payload_mismatch',
  ],
  hashes: ['entry_hash_mismatch', 'malformed_entry'],
};

function toChainEntry(entry: LedgerEntry): ChainEntry {
  return {
    item_id: entry.item_id,
    seq: entry.seq,
    device_id: entry.device_id,
    payload: entry.payload,
    signature: entry.signature,
    prev_hash: entry.prev_hash,
    entry_hash: entry.entry_hash,
    // NaN for an unparseable time; verifyChain reports it as malformed.
    created_at_ms: Date.parse(entry.created_at),
  };
}

function toChainDevice(device: Device): ChainDevice {
  return {
    id: device.id,
    public_key: device.public_key,
    revoked_at_ms: device.revoked_at === null ? null : Date.parse(device.revoked_at),
  };
}

function count(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Checks a record fetched for `requestedTag`. */
export function checkCustody(record: CustodyRecord, requestedTag: string): CustodyReport {
  const { item } = record;
  // Stable sort, so index i matches verifyChain's own seq ordering.
  const entries = [...record.entries].sort((a, b) => a.seq - b.seq);
  const verification = verifyChain(entries.map(toChainEntry), {
    item: {
      id: item.id,
      tag_id: item.tag_id,
      genesis_hash: item.genesis_hash,
      current_seq: item.current_seq,
      current_head_hash: item.current_head_hash,
    },
    devices: record.devices.map(toChainDevice),
  });

  const itemProblems: string[] = [];
  if (item.tag_id !== requestedTag) {
    itemProblems.push(
      `The server returned the record for ${JSON.stringify(item.tag_id)}, not the tag you asked for.`,
    );
  }
  const itemIssues = verification.issues.filter((i) => ITEM_CODES.includes(i.code));
  for (const issue of itemIssues) {
    itemProblems.push(
      issue.code === 'genesis_mismatch'
        ? "The item's genesis anchor isn't derived from its id and tag."
        : "The item's recorded head doesn't match its latest entry. Entries may be missing from the end.",
    );
  }

  const entryIssues = verification.issues.filter((i) => !ITEM_CODES.includes(i.code));
  const firstFailedIndex =
    entryIssues.length === 0 ? null : Math.min(...entryIssues.map((i) => i.index));

  const devices = new Map(record.devices.map((d) => [d.id, d]));
  const entryIds = new Set(entries.map((e) => e.id));
  const anomaliesByEntry = new Map<string, Anomaly[]>();
  const itemAnomalies: Anomaly[] = [];
  for (const anomaly of record.open_anomalies) {
    const id = anomaly.ledger_entry_id;
    if (id !== null && entryIds.has(id)) {
      anomaliesByEntry.set(id, [...(anomaliesByEntry.get(id) ?? []), anomaly]);
    } else {
      itemAnomalies.push(anomaly);
    }
  }

  const checked: CheckedEntry[] = entries.map((entry, index) => {
    const issues = entryIssues.filter((i) => i.index === index);
    const state: EntryState =
      issues.length > 0
        ? 'failed'
        : firstFailedIndex !== null && index > firstFailedIndex
          ? 'after-break'
          : 'verified';
    return {
      entry,
      index,
      device: devices.get(entry.device_id),
      state,
      issues,
      linked: !issues.some((i) => CHECK_CODES.links.includes(i.code)),
      prevSeq: index === 0 ? 0 : entries[index - 1]!.seq,
      anomalies: anomaliesByEntry.get(entry.id) ?? [],
    };
  });

  const has = (codes: ChainIssueCode[]) => verification.issues.some((i) => codes.includes(i.code));
  /** How many entries have an issue in this group. */
  const failing = (codes: ChainIssueCode[]) =>
    new Set(entryIssues.filter((i) => codes.includes(i.code)).map((i) => i.index)).size;
  const n = entries.length;
  const anchorOk = !has(['genesis_mismatch']) && item.tag_id === requestedTag;
  const badSignatures = failing(CHECK_CODES.signatures);
  const badHashes = failing(CHECK_CODES.hashes);
  const badLinks = failing(CHECK_CODES.links);
  const headOk = !has(['head_mismatch']);
  const checks: CustodyCheck[] = [
    {
      id: 'anchor',
      ok: anchorOk,
      label: anchorOk
        ? 'Genesis anchor derived from the item’s id and tag'
        : 'Genesis anchor doesn’t match the item’s id and tag',
    },
    {
      id: 'signatures',
      ok: badSignatures === 0,
      label:
        badSignatures === 0
          ? `${count(n, 'Ed25519 signature', 'Ed25519 signatures')} from registered, unrevoked devices`
          : `${badSignatures} of ${count(n, 'signature', 'signatures')} failed`,
    },
    {
      id: 'hashes',
      ok: badHashes === 0,
      label:
        badHashes === 0
          ? `${count(n, 'entry hash', 'entry hashes')} recomputed with SHA-256`
          : `${badHashes} of ${count(n, 'entry hash', 'entry hashes')} don’t match their contents`,
    },
    {
      id: 'links',
      ok: badLinks === 0,
      label:
        badLinks === 0
          ? `${count(n, 'link', 'links')}, each to the entry before it`
          : `${badLinks} of ${count(n, 'link', 'links')} broken`,
    },
    {
      id: 'head',
      ok: headOk,
      label: headOk
        ? 'Latest entry matches the item’s recorded head'
        : 'The item’s recorded head doesn’t match its latest entry',
    },
  ];

  const broken = !verification.ok || item.tag_id !== requestedTag;
  const flagged = item.status === 'flagged' || record.open_anomalies.length > 0;
  return {
    verdict: broken ? 'broken' : flagged ? 'flagged' : 'verified',
    item,
    entries: checked,
    itemProblems,
    checks,
    openAnomalies: record.open_anomalies,
    itemAnomalies,
    firstFailedIndex,
    verification,
  };
}

const ISSUE_TEXT: Record<ChainIssueCode, string> = {
  genesis_mismatch: 'Genesis anchor mismatch',
  item_mismatch: 'Belongs to a different item',
  seq_mismatch: 'Out of sequence (gap, duplicate, or reorder)',
  prev_hash_mismatch: 'Doesn’t link to the entry before it',
  unknown_device: 'Signed by an unregistered device',
  invalid_device_key: 'Device key is invalid',
  malformed_entry: 'Malformed entry',
  payload_mismatch: 'Payload names a different tag or device',
  bad_signature: 'Signature doesn’t verify',
  entry_hash_mismatch: 'Entry hash doesn’t match its contents',
  device_revoked: 'Recorded after its device was revoked',
  head_mismatch: 'Head mismatch',
};

export function describeIssue(code: ChainIssueCode): string {
  return ISSUE_TEXT[code] ?? code;
}
