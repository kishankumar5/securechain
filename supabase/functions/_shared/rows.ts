// Row shapes returned by PostgREST and their JSON API forms. Bytes are
// returned as lowercase hex (not Postgres "\x…" strings).

import { byteaToHex, type JsonObject } from '../../../packages/core/src/index.ts';

export const ITEM_COLUMNS =
  'id, tag_id, description, genesis_hash, current_head_hash, current_seq, status, created_at';
export const DEVICE_COLUMNS =
  'id, name, location, lat_e6, lon_e6, sequence_order, public_key, status, revoked_at, created_at';
export const ENTRY_COLUMNS =
  'id, item_id, seq, device_id, payload, signature, prev_hash, entry_hash, created_at';
export const ANOMALY_COLUMNS =
  'id, item_id, ledger_entry_id, rule, severity, details, status, occurrences, created_at, last_seen_at, resolved_by, resolved_at, resolution_note';

export interface ItemRow {
  id: string;
  tag_id: string;
  description: string;
  genesis_hash: string;
  current_head_hash: string;
  current_seq: number;
  status: 'ok' | 'flagged';
  created_at: string;
}

export interface DeviceRow {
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

export interface EntryRow {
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

export interface AnomalyRow {
  id: string;
  item_id: string;
  ledger_entry_id: string | null;
  rule: string;
  severity: string;
  details: JsonObject;
  status: 'open' | 'resolved';
  occurrences: number;
  created_at: string;
  last_seen_at: string;
  resolved_by: string | null;
  resolved_at: string | null;
  resolution_note: string | null;
}

export function itemJson(row: ItemRow) {
  return {
    ...row,
    genesis_hash: byteaToHex(row.genesis_hash),
    current_head_hash: byteaToHex(row.current_head_hash),
  };
}

export function deviceJson(row: DeviceRow) {
  return { ...row, public_key: byteaToHex(row.public_key) };
}

export function entryJson(row: EntryRow) {
  return {
    ...row,
    signature: byteaToHex(row.signature),
    prev_hash: byteaToHex(row.prev_hash),
    entry_hash: byteaToHex(row.entry_hash),
  };
}

/** Public form of an anomaly: who resolved it is admin-only information. */
export function publicAnomalyJson(row: AnomalyRow) {
  return {
    id: row.id,
    item_id: row.item_id,
    ledger_entry_id: row.ledger_entry_id,
    rule: row.rule,
    severity: row.severity,
    details: row.details,
    status: row.status,
    occurrences: row.occurrences,
    created_at: row.created_at,
    last_seen_at: row.last_seen_at,
  };
}

/** Unwraps a supabase-js result, turning unexpected database errors into a 500. */
export function must<T>(
  result: { data: T | null; error: { message: string } | null },
  what: string,
): T {
  if (result.error) throw new Error(`${what}: ${result.error.message}`);
  return result.data as T;
}
