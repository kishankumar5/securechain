// Adapters from Supabase/PostgREST rows (bytea as "\x…" strings, ISO
// timestamps) to the plain hex/ms records used by verifyChain.

import { EncodingError } from './bytes.ts';
import type { JsonObject } from './canonical.ts';
import type { RouteDevice } from './anomalies.ts';
import type { ChainDevice, ChainEntry, ChainItem } from './chain.ts';

/** PostgREST returns bytea as "\x" followed by lowercase hex. */
export function byteaToHex(value: string): string {
  if (typeof value !== 'string' || !/^\\x(?:[0-9a-f]{2})*$/.test(value)) {
    throw new EncodingError('expected a PostgREST bytea string like \\x00ff');
  }
  return value.slice(2);
}

/** Inverse of byteaToHex, for writing bytea columns through PostgREST. */
export function hexToBytea(hex: string): string {
  return `\\x${hex}`;
}

export function timestampToMs(value: string): number {
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) throw new EncodingError(`invalid timestamp ${JSON.stringify(value)}`);
  return ms;
}

export interface ItemRow {
  id: string;
  tag_id: string;
  genesis_hash: string;
  current_seq: number;
  current_head_hash: string;
}

export interface DeviceRow {
  id: string;
  public_key: string;
  revoked_at: string | null;
}

export interface LedgerEntryRow {
  item_id: string;
  seq: number;
  device_id: string;
  payload: JsonObject;
  signature: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export function chainItemFromRow(row: ItemRow): ChainItem {
  return {
    id: row.id,
    tag_id: row.tag_id,
    genesis_hash: byteaToHex(row.genesis_hash),
    current_seq: row.current_seq,
    current_head_hash: byteaToHex(row.current_head_hash),
  };
}

export function chainDeviceFromRow(row: DeviceRow): ChainDevice {
  return {
    id: row.id,
    public_key: byteaToHex(row.public_key),
    revoked_at_ms: row.revoked_at === null ? null : timestampToMs(row.revoked_at),
  };
}

export function chainEntryFromRow(row: LedgerEntryRow): ChainEntry {
  return {
    item_id: row.item_id,
    seq: row.seq,
    device_id: row.device_id,
    payload: row.payload,
    signature: byteaToHex(row.signature),
    prev_hash: byteaToHex(row.prev_hash),
    entry_hash: byteaToHex(row.entry_hash),
    created_at_ms: timestampToMs(row.created_at),
  };
}

export interface RouteDeviceRow {
  id: string;
  sequence_order: number;
  lat_e6: number | null;
  lon_e6: number | null;
}

export function routeDeviceFromRow(row: RouteDeviceRow): RouteDevice {
  return { id: row.id, sequence_order: row.sequence_order, lat_e6: row.lat_e6, lon_e6: row.lon_e6 };
}
