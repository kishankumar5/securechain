// Anomaly rules. Each rule is a small pure function from a scan's context to
// a finding (or null). To add a rule: write it here, add it to SCAN_RULES,
// and give it positive and negative tests in test/rules.test.ts.
//
// Details carry ids, sequence orders, and timings only, never operator identity.

import type { AnomalyFinding, AnomalyRuleConfig, RouteDevice, ScanRule } from './anomalies.ts';
import { verifyChain } from './chain.ts';

const EARTH_RADIUS_M = 6_371_008.8;

/** Great-circle distance in meters between two checkpoints with coordinates. */
export function distanceMeters(
  a: { lat_e6: number; lon_e6: number },
  b: { lat_e6: number; lon_e6: number },
): number {
  const rad = (e6: number) => (e6 / 1e6) * (Math.PI / 180);
  const dLat = rad(b.lat_e6 - a.lat_e6);
  const dLon = rad(b.lon_e6 - a.lon_e6);
  const h =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(rad(a.lat_e6)) * Math.cos(rad(b.lat_e6)) * Math.sin(dLon / 2) ** 2;
  return 2 * EARTH_RADIUS_M * Math.asin(Math.min(1, Math.sqrt(h)));
}

/**
 * Default minimum transit time between two checkpoints: their distance at
 * maxSpeedKmh. 0 for the same site; null when either has no coordinates.
 */
export function defaultMinTransitSeconds(
  from: RouteDevice,
  to: RouteDevice,
  config: AnomalyRuleConfig,
): number | null {
  if (from.lat_e6 === null || from.lon_e6 === null || to.lat_e6 === null || to.lon_e6 === null) {
    return null;
  }
  const meters = distanceMeters(
    { lat_e6: from.lat_e6, lon_e6: from.lon_e6 },
    { lat_e6: to.lat_e6, lon_e6: to.lon_e6 },
  );
  if (meters < config.sameSiteMeters) return 0;
  return Math.ceil(meters / ((config.maxSpeedKmh * 1000) / 3600));
}

/**
 * 1. Impossible travel: the item reached this checkpoint sooner after the
 * previous scan than the minimum transit time between the two checkpoints
 * (configured per pair, else derived from their distance). Uses server
 * receive times, which devices cannot fake.
 */
export const impossibleTravel: ScanRule = (ctx, config) => {
  const { previous, device, entry } = ctx;
  if (!previous || previous.device.id === device.id) return null;
  const configured = ctx.configuredMinTransitSeconds;
  const minTransit = configured ?? defaultMinTransitSeconds(previous.device, device, config);
  if (minTransit === null || minTransit <= 0) return null;
  const elapsedMs = entry.created_at_ms - previous.entry.created_at_ms;
  if (elapsedMs >= minTransit * 1000) return null;
  return {
    rule: 'impossible_travel',
    severity: 'high',
    details: {
      from_device_id: previous.device.id,
      to_device_id: device.id,
      from_seq: previous.entry.seq,
      to_seq: entry.seq,
      elapsed_seconds: Math.max(0, Math.floor(elapsedMs / 1000)),
      min_transit_seconds: minTransit,
      source: configured !== null ? 'configured' : 'distance',
    },
  };
};

/**
 * 2. Skipped checkpoint: sequence_order jumped forward by more than one. An
 * item's first scan counts as coming from position 0, so the route must
 * start at checkpoint 1.
 */
export const skippedCheckpoint: ScanRule = (ctx) => {
  const fromOrder = ctx.previous?.device.sequence_order ?? 0;
  const toOrder = ctx.device.sequence_order;
  if (toOrder <= fromOrder + 1) return null;
  const skipped = Array.from({ length: toOrder - fromOrder - 1 }, (_, i) => fromOrder + 1 + i);
  return {
    rule: 'skipped_checkpoint',
    severity: 'medium',
    details: {
      from_device_id: ctx.previous?.device.id ?? null,
      to_device_id: ctx.device.id,
      from_sequence_order: fromOrder,
      to_sequence_order: toOrder,
      skipped_sequence_orders: skipped,
      seq: ctx.entry.seq,
    },
  };
};

/**
 * 3. Out of order: the item moved backwards along the route. Staying at the
 * same position (another scanner at the same checkpoint) is fine.
 */
export const outOfOrder: ScanRule = (ctx) => {
  if (!ctx.previous) return null;
  const fromOrder = ctx.previous.device.sequence_order;
  const toOrder = ctx.device.sequence_order;
  if (toOrder >= fromOrder) return null;
  return {
    rule: 'out_of_order',
    severity: 'high',
    details: {
      from_device_id: ctx.previous.device.id,
      to_device_id: ctx.device.id,
      from_sequence_order: fromOrder,
      to_sequence_order: toOrder,
      seq: ctx.entry.seq,
    },
  };
};

/**
 * 4. Broken chain: the item's chain, including the new entry, fails
 * verifyChain. One open anomaly per item; later scans bump its count.
 */
export const brokenChain: ScanRule = (ctx) => {
  const result = verifyChain(ctx.chain.entries, { item: ctx.item, devices: ctx.chain.devices });
  if (result.ok) return null;
  return {
    rule: 'broken_chain',
    severity: 'critical',
    details: {
      first_broken_index: result.firstBrokenIndex,
      issues: result.issues.slice(0, 10).map((i) => ({ code: i.code, index: i.index })),
      issue_count: result.issues.length,
    },
    dedupeKey: 'chain',
  };
};

export const SCAN_RULES: readonly ScanRule[] = [
  impossibleTravel,
  skippedCheckpoint,
  outOfOrder,
  brokenChain,
];

/**
 * 5. Signature mismatch: a scan was rejected because its signature did not
 * verify. Not part of evaluateScan (nothing is appended); the scan function
 * records it directly. One open anomaly per item and device; repeats bump its count.
 */
export function signatureMismatchFinding(attempt: {
  deviceId: string;
  seq: number;
  timestamp: string;
}): AnomalyFinding {
  return {
    rule: 'signature_mismatch',
    severity: 'high',
    details: {
      device_id: attempt.deviceId,
      claimed_seq: attempt.seq,
      claimed_timestamp: attempt.timestamp,
    },
    dedupeKey: `device:${attempt.deviceId}`,
  };
}
