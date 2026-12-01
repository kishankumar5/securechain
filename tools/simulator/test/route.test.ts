import { describe, expect, it } from 'vitest';
import { makeChain } from '../../../packages/core/test/helpers.ts';
import { inspectChain } from '../src/commands/load.ts';
import { backoffMs } from '../src/ledger.ts';
import { percentile, summarize } from '../src/output.ts';
import { planRoute, STOPS, transitTimes } from '../src/route.ts';

describe('planRoute', () => {
  it('spreads checkpoints from the factory to the store, in order', () => {
    const route = planRoute(4, 'ab12');
    expect(route.map((c) => c.location)).toEqual([
      'Shenzhen, CN',
      'Port of Long Beach, US',
      'Denver, CO, US',
      'Boston, MA, US',
    ]);
    expect(route.map((c) => c.sequence_order)).toEqual([1, 2, 3, 4]);
    expect(route[0]!.name).toBe('Factory outbound scanner (sim ab12)');
    expect(route[0]!.lat_e6).toBe(22_543_096);
  });

  it('adds generic checkpoints without coordinates past the named stops', () => {
    const route = planRoute(STOPS.length + 2, 'x');
    expect(route).toHaveLength(9);
    expect(route.at(-1)).toMatchObject({
      location: 'Simulated site 9',
      lat_e6: null,
      lon_e6: null,
    });
    expect(() => planRoute(0, 'x')).toThrow(RangeError);
  });
});

describe('transitTimes', () => {
  it('configures every forward pair at legSeconds per step', () => {
    const rows = transitTimes(['a', 'b', 'c', 'd'], 2);
    expect(
      rows.map((r) => `${r.from_device_id}${r.to_device_id}:${r.min_transit_seconds}`),
    ).toEqual(['ab:2', 'ac:4', 'ad:6', 'bc:2', 'bd:4', 'cd:2']);
  });
});

describe('inspectChain (fork check)', () => {
  const record = (length: number) => {
    const chain = makeChain(length);
    return { item: chain.item, entries: chain.entries.map((e) => ({ ...e })) };
  };

  it('passes an honest chain', () => {
    expect(inspectChain(record(5))).toEqual({ forks: 0, contiguous: true });
    expect(inspectChain(record(0))).toEqual({ forks: 0, contiguous: true });
  });

  it('counts two entries built on the same predecessor as a fork', () => {
    const r = record(4);
    r.entries[3]!.prev_hash = r.entries[2]!.prev_hash;
    expect(inspectChain(r)).toEqual({ forks: 1, contiguous: false });
  });

  it('flags gaps, reordering, and a head that does not match', () => {
    const gap = record(4);
    gap.entries.splice(1, 1);
    expect(inspectChain(gap).contiguous).toBe(false);
    const head = record(3);
    head.item.current_seq = 4;
    expect(inspectChain(head).contiguous).toBe(false);
  });
});

describe('statistics', () => {
  it('uses nearest-rank percentiles', () => {
    const values = Array.from({ length: 100 }, (_, i) => i + 1);
    expect(percentile(values, 50)).toBe(50);
    expect(percentile(values, 95)).toBe(95);
    expect(percentile([7], 99)).toBe(7);
    expect(percentile([], 50)).toBeNaN();
    expect(summarize([30, 10, 20])).toMatchObject({ count: 3, p50: 20, max: 30, mean: 20 });
  });

  it('keeps stale-head backoff within its cap', () => {
    for (let retry = 0; retry < 20; retry++) {
      const delay = backoffMs(retry);
      expect(delay).toBeGreaterThanOrEqual(0);
      expect(delay).toBeLessThanOrEqual(Math.min(250, 10 * 2 ** retry));
    }
  });
});
