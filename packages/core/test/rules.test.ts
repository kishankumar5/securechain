import { describe, expect, it } from 'vitest';
import {
  DEFAULT_RULE_CONFIG,
  brokenChain,
  defaultMinTransitSeconds,
  distanceMeters,
  evaluateScan,
  impossibleTravel,
  outOfOrder,
  signatureMismatchFinding,
  skippedCheckpoint,
  type RouteDevice,
  type ScanEvaluationContext,
} from '../src/index.ts';
import { clone, deviceId, makeChain, type TestChain } from './helpers.ts';

const SHENZHEN = { lat_e6: 22_543_096, lon_e6: 114_057_865 };
const LONG_BEACH = { lat_e6: 33_754_185, lon_e6: -118_216_458 };
const RENO = { lat_e6: 39_529_633, lon_e6: -119_813_803 };
const HOUR = 3_600_000;

/** Route positions (and optional coordinates) for the three makeChain devices. */
function route(
  orders: [number, number, number],
  coords: ({ lat_e6: number; lon_e6: number } | null)[] = [null, null, null],
): Record<string, RouteDevice> {
  return Object.fromEntries(
    orders.map((order, i) => [
      deviceId(i + 1),
      {
        id: deviceId(i + 1),
        sequence_order: order,
        lat_e6: coords[i]?.lat_e6 ?? null,
        lon_e6: coords[i]?.lon_e6 ?? null,
      },
    ]),
  );
}

/** Context for the entry at `index` of an honest chain (devices sign round robin). */
function context(
  chain: TestChain,
  devices: Record<string, RouteDevice>,
  options: { index?: number; configured?: number | null; elapsedMs?: number } = {},
): ScanEvaluationContext {
  const index = options.index ?? chain.entries.length - 1;
  const entries = clone(chain.entries.slice(0, index + 1));
  const entry = entries[index]!;
  const prev = entries[index - 1];
  if (prev && options.elapsedMs !== undefined)
    entry.created_at_ms = prev.created_at_ms + options.elapsedMs;
  return {
    item: { ...chain.item, current_seq: entry.seq, current_head_hash: entry.entry_hash },
    entry,
    device: devices[entry.device_id]!,
    previous: prev ? { entry: prev, device: devices[prev.device_id]! } : null,
    chain: { entries, devices: chain.devices },
    configuredMinTransitSeconds: options.configured ?? null,
  };
}

describe('distance and default transit time', () => {
  it('measures great-circle distance', () => {
    expect(distanceMeters(SHENZHEN, SHENZHEN)).toBe(0);
    const km = distanceMeters(SHENZHEN, LONG_BEACH) / 1000;
    expect(km).toBeGreaterThan(11_600); // Shenzhen to Long Beach is about 11,660 km
    expect(km).toBeLessThan(11_700);
    expect(distanceMeters(LONG_BEACH, SHENZHEN)).toBeCloseTo(
      distanceMeters(SHENZHEN, LONG_BEACH),
      6,
    );
  });

  it('derives the minimum transit from distance at the max speed', () => {
    const [a, b] = Object.values(route([1, 2, 3], [SHENZHEN, LONG_BEACH, null]));
    expect(defaultMinTransitSeconds(a!, b!, DEFAULT_RULE_CONFIG)).toBe(46_650); // about 13 h at 900 km/h
    expect(defaultMinTransitSeconds(a!, b!, { ...DEFAULT_RULE_CONFIG, maxSpeedKmh: 1_800 })).toBe(
      23_325,
    );
  });

  it('is 0 within the same site and null without coordinates', () => {
    const nearby = { lat_e6: SHENZHEN.lat_e6 + 1_000, lon_e6: SHENZHEN.lon_e6 }; // about 110 m north
    const [a, b, c] = Object.values(route([1, 2, 3], [SHENZHEN, nearby, null]));
    expect(defaultMinTransitSeconds(a!, b!, DEFAULT_RULE_CONFIG)).toBe(0);
    expect(defaultMinTransitSeconds(a!, c!, DEFAULT_RULE_CONFIG)).toBeNull();
  });
});

describe('rule 1: impossible travel', () => {
  const chain = makeChain(2);

  it('fires when a configured pair is reached too soon', () => {
    const finding = impossibleTravel(
      context(chain, route([1, 2, 3]), { configured: 3_600, elapsedMs: 30 * 60_000 }),
      DEFAULT_RULE_CONFIG,
    );
    expect(finding).toMatchObject({
      rule: 'impossible_travel',
      severity: 'high',
      details: {
        elapsed_seconds: 1_800,
        min_transit_seconds: 3_600,
        source: 'configured',
        from_seq: 1,
        to_seq: 2,
      },
    });
  });

  it('does not fire once the configured transit time has passed', () => {
    const ctx = context(chain, route([1, 2, 3]), { configured: 3_600, elapsedMs: 3_600_000 });
    expect(impossibleTravel(ctx, DEFAULT_RULE_CONFIG)).toBeNull();
  });

  it('falls back to the distance between checkpoints', () => {
    const devices = route([1, 2, 3], [SHENZHEN, LONG_BEACH, null]);
    const tooFast = impossibleTravel(
      context(chain, devices, { elapsedMs: HOUR }),
      DEFAULT_RULE_CONFIG,
    );
    expect(tooFast?.details).toMatchObject({ source: 'distance', min_transit_seconds: 46_650 });
    expect(
      impossibleTravel(context(chain, devices, { elapsedMs: 14 * HOUR }), DEFAULT_RULE_CONFIG),
    ).toBeNull();
  });

  it('lets a configured time override the distance default, including 0', () => {
    const devices = route([1, 2, 3], [SHENZHEN, LONG_BEACH, null]);
    expect(
      impossibleTravel(
        context(chain, devices, { configured: 0, elapsedMs: 1_000 }),
        DEFAULT_RULE_CONFIG,
      ),
    ).toBeNull();
  });

  it('does not fire for a first scan, the same device, the same site, or unknown locations', () => {
    expect(
      impossibleTravel(context(makeChain(1), route([1, 2, 3])), DEFAULT_RULE_CONFIG),
    ).toBeNull();
    const sameDevice = makeChain(2, 1);
    expect(
      impossibleTravel(
        context(sameDevice, route([1, 2, 3]), { configured: 3_600, elapsedMs: 1_000 }),
        DEFAULT_RULE_CONFIG,
      ),
    ).toBeNull();
    const nearby = { lat_e6: SHENZHEN.lat_e6 + 1_000, lon_e6: SHENZHEN.lon_e6 };
    expect(
      impossibleTravel(
        context(chain, route([1, 2, 3], [SHENZHEN, nearby, null]), { elapsedMs: 1_000 }),
        DEFAULT_RULE_CONFIG,
      ),
    ).toBeNull();
    expect(
      impossibleTravel(context(chain, route([1, 2, 3]), { elapsedMs: 1_000 }), DEFAULT_RULE_CONFIG),
    ).toBeNull();
  });
});

describe('rule 2: skipped checkpoint', () => {
  const chain = makeChain(2);

  it('fires when sequence_order jumps forward by more than one', () => {
    expect(skippedCheckpoint(context(chain, route([1, 3, 4])), DEFAULT_RULE_CONFIG)).toMatchObject({
      rule: 'skipped_checkpoint',
      severity: 'medium',
      details: { from_sequence_order: 1, to_sequence_order: 3, skipped_sequence_orders: [2] },
    });
    expect(
      skippedCheckpoint(context(chain, route([1, 4, 5])), DEFAULT_RULE_CONFIG)?.details
        .skipped_sequence_orders,
    ).toEqual([2, 3]);
  });

  it('treats a first scan past checkpoint 1 as skipping the start', () => {
    expect(
      skippedCheckpoint(context(makeChain(1), route([3, 4, 5])), DEFAULT_RULE_CONFIG)?.details,
    ).toMatchObject({
      from_device_id: null,
      from_sequence_order: 0,
      skipped_sequence_orders: [1, 2],
    });
  });

  it('does not fire for the next checkpoint, the same position, a first scan at 1, or moving back', () => {
    for (const orders of [
      [1, 2, 3],
      [2, 2, 3],
      [3, 2, 1],
    ] as [number, number, number][]) {
      expect(skippedCheckpoint(context(chain, route(orders)), DEFAULT_RULE_CONFIG)).toBeNull();
    }
    expect(
      skippedCheckpoint(context(makeChain(1), route([1, 2, 3])), DEFAULT_RULE_CONFIG),
    ).toBeNull();
  });
});

describe('rule 3: out of order', () => {
  const chain = makeChain(2);

  it('fires when the item moves backwards along the route', () => {
    expect(outOfOrder(context(chain, route([3, 1, 2])), DEFAULT_RULE_CONFIG)).toMatchObject({
      rule: 'out_of_order',
      severity: 'high',
      details: { from_sequence_order: 3, to_sequence_order: 1, seq: 2 },
    });
  });

  it('does not fire moving forward, staying put, or on a first scan', () => {
    expect(outOfOrder(context(chain, route([1, 2, 3])), DEFAULT_RULE_CONFIG)).toBeNull();
    expect(outOfOrder(context(chain, route([2, 2, 3])), DEFAULT_RULE_CONFIG)).toBeNull();
    expect(outOfOrder(context(makeChain(1), route([3, 2, 1])), DEFAULT_RULE_CONFIG)).toBeNull();
  });
});

describe('rule 4: broken chain', () => {
  it('fires when the existing chain fails verifyChain', () => {
    const chain = makeChain(4);
    const ctx = context(chain, route([1, 2, 3]));
    const tampered = clone(ctx.chain.entries);
    tampered[1]!.payload.timestamp = '2026-01-01T00:00:00.000Z';
    const finding = brokenChain(
      { ...ctx, chain: { ...ctx.chain, entries: tampered } },
      DEFAULT_RULE_CONFIG,
    );
    expect(finding).toMatchObject({
      rule: 'broken_chain',
      severity: 'critical',
      dedupeKey: 'chain',
      details: { first_broken_index: 1 },
    });
    expect((finding?.details.issues as { code: string }[]).map((i) => i.code)).toContain(
      'bad_signature',
    );
  });

  it('does not fire for an intact chain', () => {
    expect(brokenChain(context(makeChain(4), route([1, 2, 3])), DEFAULT_RULE_CONFIG)).toBeNull();
  });
});

describe('rule 5: signature mismatch', () => {
  it('describes the rejected attempt and dedupes per device', () => {
    const finding = signatureMismatchFinding({
      deviceId: deviceId(7),
      seq: 3,
      timestamp: '2026-11-16T10:00:00.000Z',
    });
    expect(finding).toEqual({
      rule: 'signature_mismatch',
      severity: 'high',
      details: {
        device_id: deviceId(7),
        claimed_seq: 3,
        claimed_timestamp: '2026-11-16T10:00:00.000Z',
      },
      dedupeKey: `device:${deviceId(7)}`,
    });
  });
});

describe('evaluateScan', () => {
  it('finds nothing on an honest, in-order journey', () => {
    const chain = makeChain(3);
    const devices = route([1, 2, 3], [SHENZHEN, LONG_BEACH, RENO]);
    expect(evaluateScan(context(chain, devices, { index: 0 }))).toEqual([]);
    // makeChain spaces scans an hour apart; give the ocean leg enough time.
    expect(evaluateScan(context(chain, devices, { index: 1, configured: 3_600 }))).toEqual([]);
  });

  it('reports every rule that fires, in rule order', () => {
    const chain = makeChain(2);
    const findings = evaluateScan(
      context(chain, route([3, 1, 2]), { configured: 7_200, elapsedMs: 60_000 }),
    );
    expect(findings.map((f) => f.rule)).toEqual([
      'impossible_travel',
      'out_of_order',
      'broken_chain',
    ]);
  });

  it('never puts operator identity in details', () => {
    const chain = makeChain(2);
    const findings = evaluateScan(
      context(chain, route([3, 1, 2]), { configured: 7_200, elapsedMs: 60_000 }),
    );
    for (const f of findings) expect(JSON.stringify(f.details)).not.toMatch(/operator/i);
  });
});
