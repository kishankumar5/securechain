// Property tests: honest chains always verify, and every single-field change,
// reorder, deletion, or insertion is detected at or before the tampered index.
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { verifyChain, type ChainEntry } from '../src/index.ts';
import { appendEntry, clone, deviceId, flipHexBit, makeChain } from './helpers.ts';

const RUNS = { numRuns: 60 };
const chainArb = fc.record({
  length: fc.integer({ min: 1, max: 6 }),
  devices: fc.integer({ min: 1, max: 3 }),
  seed: fc.nat(1_000),
});

type Mutation = (e: ChainEntry, n: number) => void;
const MUTATIONS: Record<string, Mutation> = {
  seq: (e, n) => (e.seq += n % 2 === 0 ? 1 : -1),
  item_id: (e) => (e.item_id = '30000000-0000-4000-8000-0000000000ff'),
  device_id: (e) => (e.device_id = deviceId(99)),
  'payload.tag_id': (e) => (e.payload.tag_id = 'TAG-EVIL'),
  'payload.device_id': (e) => (e.payload.device_id = deviceId(98)),
  'payload.timestamp': (e) => (e.payload.timestamp = '2030-01-01T00:00:00.000Z'),
  'payload.nonce': (e, n) => (e.payload.nonce = flipHexBit(e.payload.nonce as string, n)),
  'payload (extra field)': (e) => (e.payload.note = 'injected'),
  signature: (e, n) => (e.signature = flipHexBit(e.signature, n)),
  prev_hash: (e, n) => (e.prev_hash = flipHexBit(e.prev_hash, n)),
  entry_hash: (e, n) => (e.entry_hash = flipHexBit(e.entry_hash, n)),
  created_at_ms: (e, n) => (e.created_at_ms += n + 1),
};

describe('verifyChain properties', () => {
  it('accepts every honest chain', () => {
    fc.assert(
      fc.property(chainArb, ({ length, devices, seed }) => {
        const chain = makeChain(length, devices, seed);
        expect(verifyChain(chain.entries, chain).ok).toBe(true);
      }),
      RUNS,
    );
  });

  it('detects any single-field change', () => {
    fc.assert(
      fc.property(
        chainArb,
        fc.nat(),
        fc.constantFrom(...Object.keys(MUTATIONS)),
        fc.nat(63),
        ({ length, devices, seed }, at, field, n) => {
          const chain = makeChain(length, devices, seed);
          const index = at % length;
          const tampered = clone(chain.entries);
          MUTATIONS[field]!(tampered[index]!, n);
          const result = verifyChain(tampered, chain);
          expect(result.ok).toBe(false);
          expect(result.firstBrokenIndex).not.toBeNull();
          expect(result.firstBrokenIndex!).toBeLessThanOrEqual(index);
        },
      ),
      RUNS,
    );
  });

  it('detects two entries swapping positions or contents', () => {
    fc.assert(
      fc.property(
        chainArb,
        fc.nat(),
        fc.nat(),
        fc.boolean(),
        ({ devices, seed }, a, b, swapSeqOnly) => {
          const chain = makeChain(4, devices, seed);
          const i = a % 4;
          const j = (i + 1 + (b % 3)) % 4;
          const tampered = clone(chain.entries);
          if (swapSeqOnly) {
            [tampered[i]!.seq, tampered[j]!.seq] = [tampered[j]!.seq, tampered[i]!.seq];
          } else {
            const [si, sj] = [tampered[i]!.seq, tampered[j]!.seq];
            [tampered[i], tampered[j]] = [
              { ...tampered[j]!, seq: si },
              { ...tampered[i]!, seq: sj },
            ];
          }
          const result = verifyChain(tampered, chain);
          expect(result.ok).toBe(false);
          expect(result.firstBrokenIndex!).toBeLessThanOrEqual(Math.min(i, j));
        },
      ),
      RUNS,
    );
  });

  it('detects any deleted entry, including the last one', () => {
    fc.assert(
      fc.property(chainArb, fc.nat(), ({ length, devices, seed }, at) => {
        const chain = makeChain(length, devices, seed);
        const index = at % length;
        const result = verifyChain(chain.entries.toSpliced(index, 1), chain);
        expect(result.ok).toBe(false);
        expect(result.firstBrokenIndex).toBe(index);
      }),
      RUNS,
    );
  });

  it('detects an entry inserted anywhere, even one signed by a registered device', () => {
    fc.assert(
      fc.property(chainArb, fc.nat(), fc.nat(), ({ length, devices, seed }, at, who) => {
        const chain = makeChain(length, devices, seed);
        const index = at % (length + 1); // insert before entries[index]; == length appends
        const d = who % devices;
        const prev = index === 0 ? chain.item.genesis_hash : chain.entries[index - 1]!.entry_hash;
        const forged = appendEntry({
          key: chain.keys[d]!,
          deviceId: chain.devices[d]!.id,
          head: { seq: index, hash: prev },
          createdAtMs: Date.parse('2027-01-01T00:00:00.000Z'),
          nonceLabel: `forged:${seed}:${index}`,
        });
        const shifted = clone(chain.entries.slice(index)).map((e) => ({ ...e, seq: e.seq + 1 }));
        const result = verifyChain([...chain.entries.slice(0, index), forged, ...shifted], chain);
        expect(result.ok).toBe(false);
        expect(result.firstBrokenIndex!).toBeLessThanOrEqual(index + 1);
      }),
      RUNS,
    );
  });
});
