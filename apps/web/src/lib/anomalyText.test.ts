import { describe, expect, it } from 'vitest';
import { anomaly } from '../test/fixtures.ts';
import { anomalyDeviceIds, describeAnomaly } from './anomalyText.ts';
import type { DeviceNames } from './types.ts';

const A = 'd0000000-0000-4000-8000-000000000001';
const B = 'd0000000-0000-4000-8000-000000000002';
const names: DeviceNames = new Map([
  [A, { name: 'Factory outbound scanner', location: 'Shenzhen, CN', sequence_order: 1 }],
  [B, { name: 'Port intake scanner', location: 'Port of Long Beach, CA, US', sequence_order: 2 }],
]);

describe('describeAnomaly', () => {
  it('explains impossible travel with durations and the source of the minimum', () => {
    const text = describeAnomaly(
      anomaly({
        rule: 'impossible_travel',
        details: {
          from_device_id: A,
          to_device_id: B,
          from_seq: 1,
          to_seq: 2,
          elapsed_seconds: 95,
          min_transit_seconds: 46_650,
          source: 'distance',
        },
      }),
      names,
    );
    expect(text.title).toBe('Impossible travel');
    expect(text.summary).toBe(
      'Reached Port intake scanner (Port of Long Beach, CA, US) 1 min 35 s after Factory outbound scanner (Shenzhen, CN). The minimum transit time is 12 h 57 min (based on distance).',
    );
  });

  it('explains skipped checkpoints, including a first scan past the start', () => {
    expect(describeAnomaly(anomaly(), names).summary).toBe(
      'Went from checkpoint 1 to checkpoint 3, skipping checkpoint 2.',
    );
    const first = describeAnomaly(
      anomaly({
        details: {
          from_device_id: null,
          to_device_id: B,
          from_sequence_order: 0,
          to_sequence_order: 4,
          skipped_sequence_orders: [1, 2, 3],
          seq: 1,
        },
      }),
      names,
    );
    expect(first.summary).toBe(
      'The first scan was at checkpoint 4 (Port of Long Beach, CA, US), so checkpoints 1, 2 and 3 never scanned it.',
    );
  });

  it('explains backwards movement, broken chains, and rejected forgeries', () => {
    expect(
      describeAnomaly(
        anomaly({
          rule: 'out_of_order',
          details: {
            from_device_id: B,
            to_device_id: A,
            from_sequence_order: 2,
            to_sequence_order: 1,
            seq: 3,
          },
        }),
        names,
      ).summary,
    ).toBe(
      'Went back from checkpoint 2 (Port of Long Beach, CA, US) to checkpoint 1 (Shenzhen, CN).',
    );
    expect(
      describeAnomaly(
        anomaly({
          rule: 'broken_chain',
          details: { first_broken_index: 0, issues: [], issue_count: 1 },
        }),
        names,
      ).summary,
    ).toBe('The custody chain failed verification at entry #1.');
    const forged = describeAnomaly(
      anomaly({
        rule: 'signature_mismatch',
        details: { device_id: A, claimed_seq: 2, claimed_timestamp: '2026-11-16T10:00:00.000Z' },
      }),
      names,
    );
    expect(forged.title).toBe('Rejected forged scan');
    expect(forged.summary).toContain('Factory outbound scanner');
  });

  it('falls back to a short device id and a readable rule name', () => {
    const unknown = describeAnomaly(
      anomaly({
        rule: 'signature_mismatch',
        details: { device_id: 'ffffffff-0000-4000-8000-00000000abcd' },
      }),
      new Map(),
    );
    expect(unknown.summary).toContain('device ffffffff…abcd');
    expect(describeAnomaly(anomaly({ rule: 'clock_skew', details: {} }), names).title).toBe(
      'Clock skew',
    );
  });

  it('never mentions an operator', () => {
    for (const rule of [
      'impossible_travel',
      'skipped_checkpoint',
      'out_of_order',
      'broken_chain',
      'signature_mismatch',
    ]) {
      const text = describeAnomaly(anomaly({ rule }), names);
      expect(`${text.title} ${text.summary}`).not.toMatch(/operator/i);
    }
  });

  it('lists the devices an anomaly mentions', () => {
    expect(
      anomalyDeviceIds(anomaly({ details: { from_device_id: A, to_device_id: A, device_id: B } })),
    ).toEqual([B, A]);
  });
});
