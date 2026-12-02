// POST /scan: a checkpoint device (operated by a signed-in operator) submits
// one signed scan.
//
// Body: { device_id, seq, prev_hash, payload: { tag_id, device_id, timestamp,
// nonce }, signature }, as built by createSignedScan in @securechain/core.
//
// 1. the caller is a signed-in operator
// 2. the device exists and is active
// 3. the caller is assigned to the device
// 4. the scanned tag is a registered item
// 5. the Ed25519 signature verifies (Postgres cannot check this itself);
//    a mismatch is logged as a signature_mismatch anomaly, then rejected
// 6. idempotency: the same signed scan already recorded -> 200 with the original
// 7. payload.timestamp is within the allowed clock window
// 8. append_ledger_entry (assignment again, head, duplicate window, nonce)
// 9. anomaly rules (packages/core/src/rules.ts); any finding flags the item,
//    which still accepts later scans
// 10. 201 with the new entry, the item's status, and any anomalies raised

import {
  type AnomalyFinding,
  buildSignedMessage,
  byteaToHex,
  chainDeviceFromRow,
  chainEntryFromRow,
  chainItemFromRow,
  checkScanTimestamp,
  evaluateScan,
  hexToBytea,
  routeDeviceFromRow,
  SCAN_MAX_AGE_MS,
  UUID_RE,
  SCAN_MAX_FUTURE_MS,
  signatureMismatchFinding,
  verifyScan,
} from '../../../packages/core/src/index.ts';
import { fetchEntries } from '../_shared/chain.ts';
import { ApiError, json, readJsonObject, requireMethod, serve } from '../_shared/http.ts';
import { mapAppendError } from '../_shared/ledger.ts';
import { parseScanRequest } from '../_shared/requests.ts';
import {
  type AnomalyRow,
  DEVICE_COLUMNS,
  ENTRY_COLUMNS,
  entryJson,
  ITEM_COLUMNS,
  must,
  publicAnomalyJson,
  type DeviceRow,
  type EntryRow,
  type ItemRow,
} from '../_shared/rows.ts';
import { authenticate, requireRole, serviceClient } from '../_shared/supabase.ts';

const DUPLICATE_WINDOW_MS = 60_000; // matches the scan_window constraint in Postgres

export async function handleScan(req: Request): Promise<Response> {
  requireMethod(req, 'POST');
  const db = serviceClient();
  const caller = await authenticate(req, db);
  requireRole(caller, 'operator');
  const scan = parseScanRequest(await readJsonObject(req));

  // Device: known and active.
  const device = must(
    await db
      .from('devices')
      .select(DEVICE_COLUMNS)
      .eq('id', scan.device_id)
      .maybeSingle<DeviceRow>(),
    'device lookup',
  );
  if (!device) throw new ApiError(404, 'unknown_device', 'No device is registered with that id.');
  if (device.status !== 'active') {
    throw new ApiError(
      403,
      'device_revoked',
      'This device has been revoked and can no longer scan.',
      {
        revoked_at: device.revoked_at,
      },
    );
  }

  // The caller must operate this device. Checked before the signature, so an
  // operator can't log anomalies (and flag items) through devices they don't
  // hold. append_ledger_entry checks it again inside the transaction.
  const assigned = must(
    await db
      .from('device_assignments')
      .select('device_id')
      .eq('device_id', device.id)
      .eq('operator_id', caller.userId)
      .maybeSingle(),
    'assignment lookup',
  );
  if (!assigned) {
    throw new ApiError(403, 'scan_not_permitted', 'You are not assigned to this device.');
  }

  // Item: the scanned tag.
  const item = must(
    await db
      .from('items')
      .select(ITEM_COLUMNS)
      .eq('tag_id', scan.payload.tag_id)
      .maybeSingle<ItemRow>(),
    'item lookup',
  );
  if (!item) throw new ApiError(404, 'unknown_tag', 'No item is registered with that tag_id.');
  if (scan.item_id !== undefined && scan.item_id !== item.id) {
    throw new ApiError(400, 'item_mismatch', 'item_id does not match the item with that tag_id.');
  }

  // Signature over exactly what the device signed.
  const message = buildSignedMessage({
    itemId: item.id,
    seq: scan.seq,
    prevHash: scan.prev_hash,
    deviceId: device.id,
    payload: scan.payload,
  });
  if (!verifyScan(message, scan.signature, byteaToHex(device.public_key))) {
    const finding = signatureMismatchFinding({
      deviceId: device.id,
      seq: scan.seq,
      timestamp: scan.payload.timestamp,
    });
    try {
      await recordFindings(db, item.id, null, [finding]);
    } catch (error) {
      // Still reject the scan; failing to log the attempt must not let it through.
      console.error('could not record signature_mismatch', error);
    }
    throw new ApiError(
      422,
      'invalid_signature',
      'The signature does not verify for this device and scan. The attempt has been logged.',
    );
  }

  // Idempotency: a retry of an already-recorded scan returns the original entry.
  const recorded = await findBySignature(db, scan.signature);
  if (recorded)
    return json(200, { entry: entryJson(recorded), duplicate: true, reason: 'already_recorded' });
  const nonceOwner = must(
    await db
      .from('ledger_entries')
      .select('id')
      .eq('payload->>nonce', scan.payload.nonce)
      .maybeSingle(),
    'nonce lookup',
  );
  if (nonceOwner) {
    throw new ApiError(409, 'nonce_reused', 'This nonce was already used by a different scan.');
  }

  // Clock window (checked after idempotency so late retries still get their original).
  const clock = checkScanTimestamp(scan.payload.timestamp, Date.now());
  if (!clock.ok) {
    throw new ApiError(
      422,
      'timestamp_out_of_range',
      clock.reason === 'in_future'
        ? 'payload.timestamp is too far in the future. Check the device clock.'
        : 'payload.timestamp is too far in the past. Sign scans when you submit them.',
      {
        reason: clock.reason,
        skew_ms: clock.skewMs,
        max_future_ms: SCAN_MAX_FUTURE_MS,
        max_age_ms: SCAN_MAX_AGE_MS,
      },
    );
  }

  const { data, error } = await db.rpc('append_ledger_entry', {
    p_item_id: item.id,
    p_device_id: device.id,
    p_operator_id: caller.userId,
    p_seq: scan.seq,
    p_prev_hash: scan.prev_hash,
    p_payload: scan.payload,
    p_signature: scan.signature,
  });
  if (error) {
    if (error.code === 'SCDUP') {
      const original = await findDuplicate(db, scan.signature, item.id, device.id);
      if (original)
        return json(200, {
          entry: entryJson(original.entry),
          duplicate: true,
          reason: original.reason,
        });
    }
    throw mapAppendError(error);
  }
  const entry = data as EntryRow;

  // Anomaly rules. The entry is already recorded, so a failure here is logged
  // and reported (anomaly_check: 'failed') rather than turned into an error.
  let anomalies: AnomalyRow[] = [];
  let anomalyCheck: 'ok' | 'failed' = 'ok';
  try {
    const findings = await evaluateEntry(db, item, entry, device);
    if (findings.length > 0) anomalies = await recordFindings(db, item.id, entry.id, findings);
  } catch (error) {
    anomalyCheck = 'failed';
    console.error('anomaly evaluation failed', error);
  }

  return json(201, {
    entry: entryJson(entry),
    item_status: anomalies.length > 0 ? 'flagged' : item.status,
    anomalies: anomalies.map(publicAnomalyJson),
    anomaly_check: anomalyCheck,
  });
}

type Db = ReturnType<typeof serviceClient>;

async function findBySignature(db: Db, signatureHex: string): Promise<EntryRow | null> {
  return must(
    await db
      .from('ledger_entries')
      .select(ENTRY_COLUMNS)
      .eq('signature', hexToBytea(signatureHex))
      .maybeSingle<EntryRow>(),
    'signature lookup',
  );
}

/** Builds the rule context for a new entry and runs every rule. */
async function evaluateEntry(
  db: Db,
  item: ItemRow,
  entry: EntryRow,
  device: DeviceRow,
): Promise<AnomalyFinding[]> {
  // The chain up to this entry only, so a concurrent later scan can't make it
  // look like the head moved.
  const entries = await fetchEntries(db, item.id, { upToSeq: entry.seq });
  const deviceIds = [...new Set(entries.map((e) => e.device_id))];
  const devices = must(
    await db.from('devices').select(DEVICE_COLUMNS).in('id', deviceIds).returns<DeviceRow[]>(),
    'chain device lookup',
  );
  const devicesById = new Map(devices.map((d) => [d.id, d]));
  const previousEntry = entries.find((e) => e.seq === entry.seq - 1);
  const previousDevice = previousEntry && devicesById.get(previousEntry.device_id);

  const configuredMinTransitSeconds =
    previousDevice && previousDevice.id !== device.id
      ? await configuredTransit(db, previousDevice.id, device.id)
      : null;

  return evaluateScan({
    item: {
      ...chainItemFromRow(item),
      current_seq: entry.seq,
      current_head_hash: byteaToHex(entry.entry_hash),
    },
    entry: chainEntryFromRow(entry),
    device: routeDeviceFromRow(device),
    previous:
      previousEntry && previousDevice
        ? { entry: chainEntryFromRow(previousEntry), device: routeDeviceFromRow(previousDevice) }
        : null,
    chain: { entries: entries.map(chainEntryFromRow), devices: devices.map(chainDeviceFromRow) },
    configuredMinTransitSeconds,
  });
}

/** Admin-configured minimum transit time for a checkpoint pair (exact direction first). */
async function configuredTransit(db: Db, fromId: string, toId: string): Promise<number | null> {
  // Both ids come from the database, but this filter is built as a string, so never trust that.
  if (!UUID_RE.test(fromId) || !UUID_RE.test(toId))
    throw new Error('transit lookup: bad device id');
  const rows = must(
    await db
      .from('checkpoint_transit_times')
      .select('from_device_id, min_transit_seconds')
      .or(
        `and(from_device_id.eq.${fromId},to_device_id.eq.${toId}),` +
          `and(from_device_id.eq.${toId},to_device_id.eq.${fromId})`,
      )
      .returns<{ from_device_id: string; min_transit_seconds: number }[]>(),
    'transit lookup',
  );
  const row = rows.find((r) => r.from_device_id === fromId) ?? rows[0];
  return row?.min_transit_seconds ?? null;
}

/** Records findings (deduped where they carry a dedupe key); this also flags the item. */
async function recordFindings(
  db: Db,
  itemId: string,
  entryId: string | null,
  findings: AnomalyFinding[],
): Promise<AnomalyRow[]> {
  const { data, error } = await db.rpc('record_anomalies', {
    p_findings: findings.map((f) => ({
      item_id: itemId,
      ledger_entry_id: entryId,
      rule: f.rule,
      severity: f.severity,
      details: f.details,
      dedupe_key: f.dedupeKey ?? null,
    })),
  });
  if (error) throw new Error(`record_anomalies: ${error.message}`);
  return data as AnomalyRow[];
}

/** After SCDUP: the concurrent twin of this exact scan, or the device's scan within the window. */
async function findDuplicate(
  db: Db,
  signatureHex: string,
  itemId: string,
  deviceId: string,
): Promise<{ entry: EntryRow; reason: string } | null> {
  const twin = await findBySignature(db, signatureHex);
  if (twin) return { entry: twin, reason: 'already_recorded' };
  const recent = must(
    await db
      .from('ledger_entries')
      .select(ENTRY_COLUMNS)
      .eq('item_id', itemId)
      .eq('device_id', deviceId)
      .gte('created_at', new Date(Date.now() - DUPLICATE_WINDOW_MS - 5_000).toISOString())
      .order('seq', { ascending: false })
      .limit(1)
      .maybeSingle<EntryRow>(),
    'duplicate lookup',
  );
  return recent ? { entry: recent, reason: 'scanned_within_window' } : null;
}

Deno.serve(serve(handleScan));
