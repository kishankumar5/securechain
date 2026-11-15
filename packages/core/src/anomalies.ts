// Anomaly evaluation for a newly appended scan. Phase 3 wires the hook into
// the scan Edge Function; Phase 4 adds the rules (impossible travel, clock
// skew, out-of-route order, dwell time). Findings must never include operator
// identity: open anomalies are shown by the public verify endpoint.

import type { JsonObject } from './canonical.ts';
import type { ChainDevice, ChainEntry, ChainItem } from './chain.ts';

export type AnomalySeverity = 'low' | 'medium' | 'high' | 'critical';

export interface AnomalyFinding {
  /** lower_snake_case rule name, stored in anomalies.rule. */
  rule: string;
  severity: AnomalySeverity;
  details: JsonObject;
}

export interface ScanEvaluationContext {
  item: ChainItem;
  entry: ChainEntry;
  device: ChainDevice;
}

/** Returns the anomalies raised by one new entry. No rules yet (Phase 4). */
export function evaluateScan(context: ScanEvaluationContext): AnomalyFinding[] {
  void context;
  return [];
}
