import { describe, expect, it } from 'vitest';
import { anomaly, clone, honestRecord, makeChain, recordFrom, TAG_ID } from '../test/fixtures.ts';
import { checkCustody } from './custody.ts';
import type { CustodyRecord } from './types.ts';

const checkIds = (record: CustodyRecord, tag = TAG_ID) =>
  Object.fromEntries(checkCustody(record, tag).checks.map((c) => [c.id, c.ok]));

describe('checkCustody', () => {
  it('verifies an honest chain and links each entry to the one before', () => {
    const report = checkCustody(honestRecord(3), TAG_ID);
    expect(report.verdict).toBe('verified');
    expect(report.entries.map((e) => [e.entry.seq, e.state, e.linked, e.prevSeq])).toEqual([
      [1, 'verified', true, 0],
      [2, 'verified', true, 1],
      [3, 'verified', true, 2],
    ]);
    expect(report.checks.every((c) => c.ok)).toBe(true);
    expect(report.entries[0]!.device?.name).toBe('Scanner 1');
  });

  it('verifies a registered item with no scans yet', () => {
    const report = checkCustody(honestRecord(0), TAG_ID);
    expect(report.verdict).toBe('verified');
    expect(report.entries).toEqual([]);
  });

  it('checks entries in seq order whatever order the server sends', () => {
    const record = honestRecord(4);
    record.entries.reverse();
    expect(checkCustody(record, TAG_ID).verdict).toBe('verified');
  });

  it('ignores a server-provided "valid" flag', () => {
    const record = honestRecord(3) as CustodyRecord & { integrity: unknown };
    record.integrity = { ok: true, first_broken_index: null, issues: [] };
    record.entries[1]!.payload.timestamp = '2026-01-01T00:00:00.000Z';
    expect(checkCustody(record, TAG_ID).verdict).toBe('broken');
  });

  it('marks a tampered entry failed and everything after it as after-break', () => {
    const record = honestRecord(4);
    record.entries[1]!.payload.timestamp = '2026-01-01T00:00:00.000Z';
    const report = checkCustody(record, TAG_ID);
    expect(report.verdict).toBe('broken');
    expect(report.firstFailedIndex).toBe(1);
    expect(report.entries.map((e) => e.state)).toEqual([
      'verified',
      'failed',
      'after-break',
      'after-break',
    ]);
    expect(report.entries[1]!.issues.map((i) => i.code)).toContain('bad_signature');
    expect(checkIds(record).signatures).toBe(false);
    expect(report.checks.find((c) => c.id === 'signatures')?.label).toBe(
      '1 of 4 signatures failed',
    );
  });

  it('reports a broken link on the entry that no longer points at its predecessor', () => {
    const record = honestRecord(3);
    record.entries[2]!.prev_hash = '00'.repeat(32);
    const report = checkCustody(record, TAG_ID);
    expect(report.verdict).toBe('broken');
    expect(report.entries[2]!.linked).toBe(false);
    expect(checkIds(record).links).toBe(false);
  });

  it('detects a rewritten entry hash', () => {
    const record = honestRecord(2);
    record.entries[0]!.entry_hash = 'ab'.repeat(32);
    expect(checkIds(record).hashes).toBe(false);
    expect(checkCustody(record, TAG_ID).verdict).toBe('broken');
  });

  it('detects a dropped tail when the head still points at it', () => {
    const record = honestRecord(3);
    record.entries.pop();
    const report = checkCustody(record, TAG_ID);
    expect(report.verdict).toBe('broken');
    expect(report.firstFailedIndex).toBeNull();
    expect(report.itemProblems.join(' ')).toMatch(/missing from the end/);
    expect(checkIds(record).head).toBe(false);
  });

  it('rejects a record for a different tag than the one asked for', () => {
    const report = checkCustody(honestRecord(2), 'TAG-SOMETHING-ELSE');
    expect(report.verdict).toBe('broken');
    expect(report.checks.find((c) => c.id === 'anchor')?.ok).toBe(false);
  });

  it('rejects a device key the server swapped', () => {
    const record = honestRecord(3);
    const other = recordFrom(makeChain(1, 1, 99)).devices[0]!;
    record.devices[1]!.public_key = other.public_key;
    const report = checkCustody(record, TAG_ID);
    expect(report.verdict).toBe('broken');
    expect(report.entries[1]!.state).toBe('failed');
  });

  it('rejects entries recorded after their device was revoked', () => {
    const record = honestRecord(3);
    record.devices[2]!.status = 'revoked';
    record.devices[2]!.revoked_at = '2026-11-16T09:30:00.000Z'; // before entry 3
    const report = checkCustody(record, TAG_ID);
    expect(report.entries[2]!.issues.map((i) => i.code)).toContain('device_revoked');
  });

  it('flags an intact chain with open anomalies and places them on their entries', () => {
    const record = honestRecord(3);
    const onEntry = anomaly({ ledger_entry_id: record.entries[1]!.id });
    const rejected = anomaly({
      id: 'a1000000-0000-4000-8000-000000000002',
      rule: 'signature_mismatch',
      severity: 'high',
      details: {
        device_id: record.devices[0]!.id,
        claimed_seq: 4,
        claimed_timestamp: '2026-11-16T12:00:00.000Z',
      },
    });
    record.open_anomalies = [onEntry, rejected];
    const report = checkCustody(record, TAG_ID);
    expect(report.verdict).toBe('flagged');
    expect(report.entries[1]!.anomalies).toEqual([onEntry]);
    expect(report.itemAnomalies).toEqual([rejected]);
  });

  it('flags an item the server marks flagged, but never upgrades a broken chain', () => {
    const flagged = honestRecord(2);
    flagged.item.status = 'flagged';
    expect(checkCustody(flagged, TAG_ID).verdict).toBe('flagged');

    const both = clone(flagged);
    both.entries[0]!.signature = 'cd'.repeat(64);
    both.open_anomalies = [anomaly()];
    expect(checkCustody(both, TAG_ID).verdict).toBe('broken');
  });
});
