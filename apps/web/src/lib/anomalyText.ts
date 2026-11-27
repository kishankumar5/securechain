// Plain-language descriptions of anomaly findings (rules in packages/core/src/rules.ts).
// Details carry device ids, route positions, and timings only.

import type { JsonObject } from '@securechain/core';
import { formatDuration, shortId } from './format.ts';
import type { Anomaly, DeviceNames, Severity } from './types.ts';

export interface AnomalyText {
  title: string;
  summary: string;
}

function num(details: JsonObject, key: string): number | null {
  const value = details[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function str(details: JsonObject, key: string): string | null {
  const value = details[key];
  return typeof value === 'string' ? value : null;
}

function list(values: (number | string)[]): string {
  if (values.length <= 1) return values.join('');
  return `${values.slice(0, -1).join(', ')} and ${values.at(-1)}`;
}

function deviceLabel(id: string | null, names: DeviceNames): string {
  if (!id) return 'an unknown device';
  const device = names.get(id);
  return device ? `${device.name} (${device.location})` : `device ${shortId(id)}`;
}

function checkpointLabel(order: number | null, id: string | null, names: DeviceNames): string {
  const device = id ? names.get(id) : undefined;
  const at = device ? ` (${device.location})` : '';
  return order === null ? `an unknown checkpoint${at}` : `checkpoint ${order}${at}`;
}

export function describeAnomaly(
  anomaly: Pick<Anomaly, 'rule' | 'details'>,
  names: DeviceNames,
): AnomalyText {
  const d = anomaly.details;
  switch (anomaly.rule) {
    case 'impossible_travel': {
      const elapsed = num(d, 'elapsed_seconds');
      const min = num(d, 'min_transit_seconds');
      const source = str(d, 'source') === 'configured' ? 'set by an admin' : 'based on distance';
      return {
        title: 'Impossible travel',
        summary:
          `Reached ${deviceLabel(str(d, 'to_device_id'), names)} ` +
          `${elapsed === null ? 'too soon' : formatDuration(elapsed)} after ` +
          `${deviceLabel(str(d, 'from_device_id'), names)}. ` +
          (min === null ? '' : `The minimum transit time is ${formatDuration(min)} (${source}).`),
      };
    }
    case 'skipped_checkpoint': {
      const from = num(d, 'from_sequence_order');
      const to = num(d, 'to_sequence_order');
      const skipped = Array.isArray(d.skipped_sequence_orders)
        ? d.skipped_sequence_orders.filter((v): v is number => typeof v === 'number')
        : [];
      const which = `checkpoint${skipped.length === 1 ? '' : 's'} ${list(skipped)}`;
      return {
        title: 'Skipped checkpoint',
        summary:
          from === 0
            ? `The first scan was at ${checkpointLabel(to, str(d, 'to_device_id'), names)}, so ${which} never scanned it.`
            : `Went from checkpoint ${from ?? '?'} to ${checkpointLabel(to, str(d, 'to_device_id'), names)}, skipping ${which}.`,
      };
    }
    case 'out_of_order':
      return {
        title: 'Moved backwards',
        summary:
          `Went back from ${checkpointLabel(num(d, 'from_sequence_order'), str(d, 'from_device_id'), names)} ` +
          `to ${checkpointLabel(num(d, 'to_sequence_order'), str(d, 'to_device_id'), names)}.`,
      };
    case 'broken_chain': {
      const index = num(d, 'first_broken_index');
      return {
        title: 'Broken chain',
        summary:
          index === null
            ? 'The custody chain failed verification.'
            : `The custody chain failed verification at entry #${index + 1}.`,
      };
    }
    case 'signature_mismatch':
      return {
        title: 'Rejected forged scan',
        summary: `A scan claiming to come from ${deviceLabel(str(d, 'device_id'), names)} had an invalid signature, so it was refused and never entered the chain.`,
      };
    default:
      return {
        title: anomaly.rule.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase()),
        summary: 'An anomaly rule flagged this item.',
      };
  }
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
};

/** Device ids an anomaly mentions, so pages can look up their names. */
export function anomalyDeviceIds(anomaly: Pick<Anomaly, 'details'>): string[] {
  const ids = ['device_id', 'from_device_id', 'to_device_id']
    .map((key) => anomaly.details[key])
    .filter((v): v is string => typeof v === 'string');
  return [...new Set(ids)];
}
