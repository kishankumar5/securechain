import { describe, expect, it } from 'vitest';
import {
  buildSignedMessage,
  computeEntryHash,
  genesisHash,
  signScan,
  verifyChain,
  type ChainIssueCode,
} from '../src/index.ts';
import {
  OTHER_ITEM_ID,
  appendEntry,
  clone,
  deviceId,
  flipHexBit,
  makeChain,
  seededKey,
} from './helpers.ts';

const codesAt = (result: ReturnType<typeof verifyChain>, index: number): ChainIssueCode[] =>
  result.issues.filter((i) => i.index === index).map((i) => i.code);

describe('verifyChain on honest chains', () => {
  it('accepts a five-entry chain', () => {
    const { item, devices, entries } = makeChain(5);
    const result = verifyChain(entries, { item, devices });
    expect(result.issues).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.firstBrokenIndex).toBeNull();
  });

  it('accepts an empty chain whose head is the genesis hash', () => {
    const { item, devices } = makeChain(0);
    expect(item.current_head_hash).toBe(genesisHash(item.id, item.tag_id));
    expect(verifyChain([], { item, devices }).ok).toBe(true);
  });

  it('accepts entries delivered out of order', () => {
    const { item, devices, entries } = makeChain(4);
    expect(verifyChain([...entries].reverse(), { item, devices }).ok).toBe(true);
  });

  it('accepts entries made before a device was revoked', () => {
    const { item, devices, entries } = makeChain(3);
    devices[0]!.revoked_at_ms = entries.at(-1)!.created_at_ms + 1;
    expect(verifyChain(entries, { item, devices }).ok).toBe(true);
  });
});

describe('verifyChain catches tampering', () => {
  it('a modified middle entry', () => {
    const { item, devices, entries } = makeChain(5);
    const tampered = clone(entries);
    tampered[2]!.payload.timestamp = '2026-01-01T00:00:00.000Z';
    const result = verifyChain(tampered, { item, devices });
    expect(result.ok).toBe(false);
    expect(result.firstBrokenIndex).toBe(2);
    expect(codesAt(result, 2)).toEqual(
      expect.arrayContaining(['bad_signature', 'entry_hash_mismatch']),
    );
  });

  it('a modified middle entry whose entry_hash was recomputed to hide it', () => {
    const { item, devices, entries } = makeChain(5);
    const tampered = clone(entries);
    const e = tampered[2]!;
    e.payload.timestamp = '2026-01-01T00:00:00.000Z';
    const message = buildSignedMessage({
      itemId: e.item_id,
      seq: e.seq,
      prevHash: e.prev_hash,
      deviceId: e.device_id,
      payload: e.payload,
    });
    e.entry_hash = computeEntryHash(message, e.signature, e.created_at_ms);
    const result = verifyChain(tampered, { item, devices });
    expect(result.firstBrokenIndex).toBe(2);
    expect(codesAt(result, 2)).toEqual(['bad_signature']);
    expect(codesAt(result, 3)).toEqual(['prev_hash_mismatch']);
  });

  it('a middle entry re-signed by a key that is not registered', () => {
    const { item, devices, entries } = makeChain(4);
    const tampered = clone(entries);
    const e = tampered[1]!;
    e.payload.timestamp = '2026-01-01T00:00:00.000Z';
    const message = buildSignedMessage({
      itemId: e.item_id,
      seq: e.seq,
      prevHash: e.prev_hash,
      deviceId: e.device_id,
      payload: e.payload,
    });
    e.signature = signScan(message, seededKey('attacker').secretKey);
    e.entry_hash = computeEntryHash(message, e.signature, e.created_at_ms);
    const result = verifyChain(tampered, { item, devices });
    expect(result.firstBrokenIndex).toBe(1);
    expect(codesAt(result, 1)).toEqual(['bad_signature']);
  });

  it('a tampered signature', () => {
    const { item, devices, entries } = makeChain(3);
    const tampered = clone(entries);
    tampered[1]!.signature = flipHexBit(tampered[1]!.signature, 40);
    const result = verifyChain(tampered, { item, devices });
    expect(result.firstBrokenIndex).toBe(1);
    expect(codesAt(result, 1)).toEqual(
      expect.arrayContaining(['bad_signature', 'entry_hash_mismatch']),
    );
  });

  it('a changed server timestamp', () => {
    const { item, devices, entries } = makeChain(3);
    const tampered = clone(entries);
    tampered[1]!.created_at_ms += 1;
    const result = verifyChain(tampered, { item, devices });
    expect(result.firstBrokenIndex).toBe(1);
    expect(codesAt(result, 1)).toEqual(['entry_hash_mismatch']);
  });

  it('a deleted middle entry', () => {
    const { item, devices, entries } = makeChain(5);
    const result = verifyChain(entries.toSpliced(2, 1), { item, devices });
    expect(result.firstBrokenIndex).toBe(2);
    expect(codesAt(result, 2)).toEqual(
      expect.arrayContaining(['seq_mismatch', 'prev_hash_mismatch']),
    );
  });

  it('a truncated tail (last entry deleted, head left alone)', () => {
    const { item, devices, entries } = makeChain(5);
    const result = verifyChain(entries.slice(0, 4), { item, devices });
    expect(result.firstBrokenIndex).toBe(4);
    expect(codesAt(result, 4)).toEqual(['head_mismatch']);
  });

  it('two entries swapping positions', () => {
    const { item, devices, entries } = makeChain(4);
    const tampered = clone(entries);
    [tampered[1]!.seq, tampered[2]!.seq] = [tampered[2]!.seq, tampered[1]!.seq];
    const result = verifyChain(tampered, { item, devices });
    expect(result.ok).toBe(false);
    expect(result.firstBrokenIndex).toBe(1);
  });

  it('a forged entry inserted in the middle by a registered device', () => {
    const { item, devices, keys, entries } = makeChain(4);
    const forged = appendEntry({
      key: keys[0]!,
      deviceId: devices[0]!.id,
      head: { seq: 2, hash: entries[1]!.entry_hash },
      createdAtMs: entries[1]!.created_at_ms + 10,
      nonceLabel: 'forged',
    });
    const later = clone(entries.slice(2)).map((e) => ({ ...e, seq: e.seq + 1 }));
    const result = verifyChain([...entries.slice(0, 2), forged, ...later], { item, devices });
    expect(result.ok).toBe(false);
    expect(result.firstBrokenIndex).toBe(3);
  });

  it('an entry from another item', () => {
    const { item, devices, keys, entries } = makeChain(2);
    const foreign = appendEntry({
      key: keys[2]!,
      deviceId: devices[2]!.id,
      itemId: OTHER_ITEM_ID,
      head: { seq: 2, hash: entries[1]!.entry_hash },
      createdAtMs: entries[1]!.created_at_ms + 10,
      nonceLabel: 'foreign',
    });
    const result = verifyChain([...entries, foreign], {
      item: { ...item, current_seq: 3, current_head_hash: foreign.entry_hash },
      devices,
    });
    expect(codesAt(result, 2)).toContain('item_mismatch');
  });

  it('a payload naming a different tag, even when properly signed', () => {
    const { item, devices, keys, entries } = makeChain(1);
    const odd = appendEntry({
      key: keys[1]!,
      deviceId: devices[1]!.id,
      tagId: 'TAG-OTHER',
      head: { seq: 1, hash: entries[0]!.entry_hash },
      createdAtMs: entries[0]!.created_at_ms + 10,
      nonceLabel: 'odd',
    });
    const result = verifyChain([...entries, odd], {
      item: { ...item, current_seq: 2, current_head_hash: odd.entry_hash },
      devices,
    });
    expect(result.issues.map((i) => i.code)).toEqual(['payload_mismatch']);
    expect(result.firstBrokenIndex).toBe(1);
  });

  it('a genesis hash that does not belong to the item', () => {
    const { item, devices, entries } = makeChain(2);
    const result = verifyChain(entries, { item: { ...item, tag_id: 'TAG-SWAPPED' }, devices });
    expect(result.firstBrokenIndex).toBe(0);
    expect(codesAt(result, 0)).toEqual(
      expect.arrayContaining(['genesis_mismatch', 'prev_hash_mismatch']),
    );
  });

  it('a moved item head', () => {
    const { item, devices, entries } = makeChain(3);
    const result = verifyChain(entries, {
      item: { ...item, current_head_hash: entries[1]!.entry_hash },
      devices,
    });
    expect(result.issues.map((i) => i.code)).toEqual(['head_mismatch']);
  });

  it('an unregistered device', () => {
    const { item, devices, entries } = makeChain(3);
    const result = verifyChain(entries, {
      item,
      devices: devices.filter((d) => d.id !== deviceId(2)),
    });
    expect(result.firstBrokenIndex).toBe(1);
    expect(codesAt(result, 1)).toEqual(['unknown_device']);
  });

  it('a swapped device public key', () => {
    const { item, devices, entries } = makeChain(3);
    const swapped = devices.map((d) =>
      d.id === deviceId(1) ? { ...d, public_key: devices[1]!.public_key } : d,
    );
    const result = verifyChain(entries, { item, devices: swapped });
    expect(result.firstBrokenIndex).toBe(0);
    expect(codesAt(result, 0)).toEqual(['bad_signature']);
  });

  it('a small-order device key', () => {
    const { item, devices, entries } = makeChain(1);
    const weak = [{ ...devices[0]!, public_key: '01' + '00'.repeat(31) }];
    expect(codesAt(verifyChain(entries, { item, devices: weak }), 0)).toEqual([
      'invalid_device_key',
    ]);
  });

  it('an entry accepted after its device was revoked', () => {
    const { item, devices, entries } = makeChain(3);
    devices[2]!.revoked_at_ms = entries[2]!.created_at_ms;
    const result = verifyChain(entries, { item, devices });
    expect(result.issues.map((i) => i.code)).toEqual(['device_revoked']);
    expect(result.firstBrokenIndex).toBe(2);
  });

  it('malformed fields without throwing', () => {
    const { item, devices, entries } = makeChain(2);
    const tampered = clone(entries);
    tampered[0]!.signature = 'not hex';
    (tampered[1]!.payload as Record<string, unknown>).extra = 1.5;
    const result = verifyChain(tampered, { item, devices });
    expect(result.ok).toBe(false);
    expect(codesAt(result, 0)).toContain('malformed_entry');
    expect(codesAt(result, 1)).toEqual(
      expect.arrayContaining(['payload_mismatch', 'malformed_entry']),
    );
  });
});

describe('verifyChain fails closed on unreadable times', () => {
  it('reports a negative receive time as malformed instead of throwing', () => {
    const chain = makeChain(2);
    const entries = clone(chain.entries);
    entries[1]!.created_at_ms = -5;
    const result = verifyChain(entries, { item: chain.item, devices: chain.devices });
    expect(result.ok).toBe(false);
    expect(codesAt(result, 1)).toContain('malformed_entry');
  });

  it('treats an unparseable revocation time as revoked', () => {
    const chain = makeChain(3);
    const devices = clone(chain.devices);
    devices[0]!.revoked_at_ms = Number.NaN; // e.g. Date.parse of a garbled revoked_at
    const result = verifyChain(chain.entries, { item: chain.item, devices });
    expect(codesAt(result, 0)).toContain('device_revoked');
    expect(codesAt(result, 1)).not.toContain('device_revoked');
  });

  it('still accepts entries recorded just before revocation', () => {
    const chain = makeChain(1);
    const devices = clone(chain.devices);
    devices[0]!.revoked_at_ms = chain.entries[0]!.created_at_ms + 1;
    expect(verifyChain(chain.entries, { item: chain.item, devices }).ok).toBe(true);
    devices[0]!.revoked_at_ms = chain.entries[0]!.created_at_ms;
    expect(codesAt(verifyChain(chain.entries, { item: chain.item, devices }), 0)).toContain(
      'device_revoked',
    );
  });
});
