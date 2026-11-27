// Records as the web app uses them. Bytes are lowercase hex; times are ISO strings.

import type { JsonObject } from '@securechain/core';

export type Role = 'operator' | 'admin';
export type ItemStatus = 'ok' | 'flagged';
export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface Item {
  id: string;
  tag_id: string;
  description: string;
  genesis_hash: string;
  current_head_hash: string;
  current_seq: number;
  status: ItemStatus;
  created_at: string;
}

export interface Device {
  id: string;
  name: string;
  location: string;
  lat_e6: number | null;
  lon_e6: number | null;
  sequence_order: number;
  public_key: string;
  status: 'active' | 'revoked';
  revoked_at: string | null;
  created_at: string;
}

export interface LedgerEntry {
  id: string;
  item_id: string;
  seq: number;
  device_id: string;
  payload: JsonObject;
  signature: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface Anomaly {
  id: string;
  item_id: string;
  ledger_entry_id: string | null;
  rule: string;
  severity: Severity;
  details: JsonObject;
  status: 'open' | 'resolved';
  occurrences: number;
  created_at: string;
  last_seen_at: string;
  resolved_at?: string | null;
  resolution_note?: string | null;
  /** Embedded by the admin anomalies endpoint. */
  item?: { tag_id: string } | null;
  entry?: { seq: number } | null;
}

/** GET /verify?tag_id=… (docs/API.md). Operator identity is never included. */
export interface CustodyRecord {
  item: Item;
  entries: LedgerEntry[];
  devices: Device[];
  open_anomalies: Anomaly[];
}

/** What a page needs to name a device mentioned in an anomaly. */
export type DeviceNames = ReadonlyMap<string, Pick<Device, 'name' | 'location' | 'sequence_order'>>;
