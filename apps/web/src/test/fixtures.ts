// Custody records shaped like GET /verify responses, built from honest
// chains signed with @securechain/core.

import { makeChain, type TestChain } from '../../../../packages/core/test/helpers.ts';
import type { Anomaly, CustodyRecord } from '../lib/types.ts';

export {
  clone,
  deviceId,
  makeChain,
  seededKey,
  TAG_ID,
} from '../../../../packages/core/test/helpers.ts';

const REGISTERED = '2026-11-16T08:00:00.000Z';

export function recordFrom(chain: TestChain): CustodyRecord {
  return {
    item: {
      ...chain.item,
      description: 'Wireless earbuds, batch A',
      status: 'ok',
      created_at: REGISTERED,
    },
    entries: chain.entries.map(({ created_at_ms, ...entry }, i) => ({
      ...entry,
      id: `00000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}`,
      created_at: new Date(created_at_ms).toISOString(),
    })),
    devices: chain.devices.map((d, i) => ({
      id: d.id,
      name: `Scanner ${i + 1}`,
      location: `Checkpoint site ${i + 1}`,
      lat_e6: null,
      lon_e6: null,
      sequence_order: i + 1,
      public_key: d.public_key,
      status: 'active',
      revoked_at: null,
      created_at: REGISTERED,
    })),
    open_anomalies: [],
  };
}

export function honestRecord(length = 3): CustodyRecord {
  return recordFrom(makeChain(length));
}

export function anomaly(overrides: Partial<Anomaly> = {}): Anomaly {
  return {
    id: 'a1000000-0000-4000-8000-000000000001',
    item_id: '30000000-0000-4000-8000-000000000001',
    ledger_entry_id: null,
    rule: 'skipped_checkpoint',
    severity: 'medium',
    details: {
      from_device_id: null,
      to_device_id: null,
      from_sequence_order: 1,
      to_sequence_order: 3,
      skipped_sequence_orders: [2],
      seq: 2,
    },
    status: 'open',
    occurrences: 1,
    created_at: '2026-11-16T10:00:00.000Z',
    last_seen_at: '2026-11-16T10:00:00.000Z',
    ...overrides,
  };
}
