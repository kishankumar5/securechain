// Anomaly evaluation for a newly appended scan. The scan Edge Function builds
// the context, calls evaluateScan, and records the findings. The rules
// themselves live in rules.ts as small pure functions.
//
// Findings must never include operator identity: open anomalies are shown by
// the public verify endpoint.

import type { JsonObject } from './canonical.ts';
import type { ChainDevice, ChainEntry, ChainItem } from './chain.ts';
import { SCAN_RULES } from './rules.ts';

export type AnomalySeverity = 'low' | 'medium' | 'high' | 'critical';

export interface AnomalyFinding {
  /** lower_snake_case rule name, stored in anomalies.rule. */
  rule: string;
  severity: AnomalySeverity;
  details: JsonObject;
  /**
   * Findings with the same item, rule, and dedupe key collapse into one open
   * anomaly whose occurrence count goes up, instead of piling up new rows.
   */
  dedupeKey?: string;
}

/** A checkpoint device's place on the route. */
export interface RouteDevice {
  id: string;
  sequence_order: number;
  /** Integer micro-degrees, or null when the checkpoint has no coordinates. */
  lat_e6: number | null;
  lon_e6: number | null;
}

export interface ScanEvaluationContext {
  /** The item after the append (head = the new entry). */
  item: ChainItem;
  /** The entry just appended. */
  entry: ChainEntry;
  device: RouteDevice;
  /** The entry before it and its device, or null for an item's first scan. */
  previous: { entry: ChainEntry; device: RouteDevice } | null;
  /** The item's whole chain including the new entry, for chain verification. */
  chain: { entries: readonly ChainEntry[]; devices: readonly ChainDevice[] };
  /**
   * Admin-configured minimum transit time from previous.device to device
   * (checkpoint_transit_times), or null to use the default.
   */
  configuredMinTransitSeconds: number | null;
}

export interface AnomalyRuleConfig {
  /** Fastest plausible movement between checkpoints, for the default transit time. */
  maxSpeedKmh: number;
  /** Checkpoints closer than this count as the same site (no minimum transit). */
  sameSiteMeters: number;
}

export const DEFAULT_RULE_CONFIG: AnomalyRuleConfig = {
  maxSpeedKmh: 900, // about the cruising speed of an air-freight jet
  sameSiteMeters: 1_000,
};

export type ScanRule = (
  context: ScanEvaluationContext,
  config: AnomalyRuleConfig,
) => AnomalyFinding | null;

/** Runs every scan rule against one new entry. */
export function evaluateScan(
  context: ScanEvaluationContext,
  config: AnomalyRuleConfig = DEFAULT_RULE_CONFIG,
): AnomalyFinding[] {
  return SCAN_RULES.map((rule) => rule(context, config)).filter(
    (finding): finding is AnomalyFinding => finding !== null,
  );
}
