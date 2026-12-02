// Reads and writes through Supabase (RLS applies) and the admin Edge Functions.

import { byteaToHex } from '@securechain/core';
import { callFunction, fromPostgrest } from './api.ts';
import { accessToken, supabase } from './supabase.ts';
import type { Anomaly, CustodyRecord, Device, Item, Role } from './types.ts';

const DEVICE_COLUMNS =
  'id, name, location, lat_e6, lon_e6, sequence_order, public_key, status, revoked_at, created_at';
const ITEM_COLUMNS =
  'id, tag_id, description, genesis_hash, current_head_hash, current_seq, status, created_at';

/** A devices row as PostgREST returns it: public_key is a "\x…" bytea string, not hex. */
type DeviceRow = Device;
/** An items row as PostgREST returns it: the hashes are "\x…" bytea strings, not hex. */
type ItemRow = Item;

function deviceFromRow(row: DeviceRow): Device {
  return { ...row, public_key: byteaToHex(row.public_key) };
}

function itemFromRow(row: ItemRow): Item {
  return {
    ...row,
    genesis_hash: byteaToHex(row.genesis_hash),
    current_head_hash: byteaToHex(row.current_head_hash),
  };
}

// --- Public ----------------------------------------------------------------

export async function fetchCustodyRecord(
  tagId: string,
  signal?: AbortSignal,
): Promise<CustodyRecord> {
  const { data } = await callFunction<CustodyRecord>('verify', {
    query: { tag_id: tagId },
    ...(signal && { signal }),
  });
  return data;
}

/** Public device directory lookups (names for devices mentioned in anomalies). */
export async function fetchDevicesById(ids: string[]): Promise<Device[]> {
  if (ids.length === 0) return [];
  const { data, error } = await supabase.from('devices').select(DEVICE_COLUMNS).in('id', ids);
  if (error) throw fromPostgrest(error, 'look up devices');
  return (data as DeviceRow[]).map(deviceFromRow);
}

// --- Profile ---------------------------------------------------------------

export interface Profile {
  id: string;
  role: Role;
  display_name: string | null;
}

export async function fetchProfile(userId: string): Promise<Profile> {
  const { data, error } = await supabase
    .from('profiles')
    .select('id, role, display_name')
    .eq('id', userId)
    .single();
  if (error) throw fromPostgrest(error, 'load your profile');
  return data as Profile;
}

// --- Operator --------------------------------------------------------------

export async function fetchAssignedDevices(operatorId: string): Promise<Device[]> {
  const { data, error } = await supabase
    .from('device_assignments')
    .select(`device:devices(${DEVICE_COLUMNS})`)
    .eq('operator_id', operatorId);
  if (error) throw fromPostgrest(error, 'load your devices');
  return (data as unknown as { device: DeviceRow | null }[])
    .flatMap((row) => (row.device ? [deviceFromRow(row.device)] : []))
    .sort((a, b) => a.sequence_order - b.sequence_order || a.name.localeCompare(b.name));
}

// --- Admin: devices ----------------------------------------------------------

export interface AdminDevice extends Device {
  operatorIds: string[];
}

export async function fetchDevices(): Promise<AdminDevice[]> {
  const { data, error } = await supabase
    .from('devices')
    .select(`${DEVICE_COLUMNS}, device_assignments(operator_id)`)
    .order('sequence_order')
    .order('created_at');
  if (error) throw fromPostgrest(error, 'load devices');
  return (data as unknown as (DeviceRow & { device_assignments: { operator_id: string }[] })[]).map(
    ({ device_assignments, ...row }) => ({
      ...deviceFromRow(row),
      operatorIds: device_assignments.map((a) => a.operator_id),
    }),
  );
}

export async function fetchOperators(): Promise<Profile[]> {
  const { data, error } = await supabase
    .from('profiles')
    .select('id, role, display_name')
    .eq('role', 'operator')
    .order('display_name');
  if (error) throw fromPostgrest(error, 'load operators');
  return data as Profile[];
}

export interface DeviceRegistration {
  name: string;
  location: string;
  sequence_order: number;
  public_key: string;
  lat_e6?: number;
  lon_e6?: number;
}

export async function registerDevice(body: DeviceRegistration): Promise<Device> {
  const { data } = await callFunction<{ device: Device }>('register-device', {
    token: await accessToken(),
    body,
  });
  return data.device;
}

export async function assignDevice(deviceId: string, operatorIds: string[]): Promise<void> {
  if (operatorIds.length === 0) return;
  const { error } = await supabase
    .from('device_assignments')
    .insert(operatorIds.map((operator_id) => ({ device_id: deviceId, operator_id })));
  if (error) throw fromPostgrest(error, 'assign the device');
}

/** Adds and removes operator assignments for one device. */
export async function updateAssignments(
  deviceId: string,
  add: string[],
  remove: string[],
): Promise<void> {
  await assignDevice(deviceId, add);
  if (remove.length === 0) return;
  const { error } = await supabase
    .from('device_assignments')
    .delete()
    .eq('device_id', deviceId)
    .in('operator_id', remove);
  if (error) throw fromPostgrest(error, 'unassign the device');
}

export async function revokeDevice(deviceId: string): Promise<Device> {
  const { data, error } = await supabase
    .from('devices')
    .update({ status: 'revoked' })
    .eq('id', deviceId)
    .select(DEVICE_COLUMNS)
    .single();
  if (error) throw fromPostgrest(error, 'revoke the device');
  return deviceFromRow(data as DeviceRow);
}

// --- Admin: items ------------------------------------------------------------

export async function fetchItems(): Promise<Item[]> {
  const { data, error } = await supabase
    .from('items')
    .select(ITEM_COLUMNS)
    .order('created_at', { ascending: false })
    .limit(500);
  if (error) throw fromPostgrest(error, 'load items');
  return (data as ItemRow[]).map(itemFromRow);
}

export async function registerItem(tagId: string, description: string): Promise<Item> {
  const { data } = await callFunction<{ item: Item }>('register-item', {
    token: await accessToken(),
    body: { tag_id: tagId, description },
  });
  return data.item;
}

// --- Admin: anomalies --------------------------------------------------------

export async function fetchOpenAnomalies(): Promise<Anomaly[]> {
  const { data } = await callFunction<{ anomalies: Anomaly[] }>('anomalies', {
    token: await accessToken(),
  });
  return data.anomalies;
}

export async function fetchResolvedAnomalies(): Promise<Anomaly[]> {
  const { data, error } = await supabase
    .from('anomalies')
    .select(
      'id, item_id, ledger_entry_id, rule, severity, details, status, occurrences, created_at, last_seen_at, resolved_at, resolution_note, item:items(tag_id), entry:ledger_entries(seq)',
    )
    .eq('status', 'resolved')
    .order('resolved_at', { ascending: false })
    .limit(50);
  if (error) throw fromPostgrest(error, 'load resolved anomalies');
  return data as unknown as Anomaly[];
}

export async function resolveAnomaly(id: string, note: string): Promise<Anomaly> {
  const trimmed = note.trim();
  const { data } = await callFunction<{ anomaly: Anomaly }>(
    `anomalies/${encodeURIComponent(id)}/resolve`,
    { token: await accessToken(), body: trimmed ? { note: trimmed } : {} },
  );
  return data.anomaly;
}
