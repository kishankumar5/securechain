// POST /scan: a checkpoint device (operated by a signed-in operator) submits
// one signed scan.
//
// Body: { device_id, seq, prev_hash, payload: { tag_id, device_id, timestamp,
// nonce }, signature }, as built by createSignedScan in @securechain/core.
//
// 1. the caller is a signed-in operator
// 2. the device exists and is active
// 3. the scanned tag is a registered item
// 4. the Ed25519 signature verifies (Postgres cannot check this itself)
// 5. idempotency: the same signed scan already recorded -> 200 with the original
// 6. payload.timestamp is within the allowed clock window
// 7. append_ledger_entry (operator assignment, head, duplicate window, nonce)
// 8. anomaly evaluation (rules arrive in Phase 4)
// 9. 201 with the new entry

import {
  buildSignedMessage,
  byteaToHex,
  chainDeviceFromRow,
  chainEntryFromRow,
  chainItemFromRow,
  checkScanTimestamp,
  evaluateScan,
  hexToBytea,
  SCAN_MAX_AGE_MS,
  SCAN_MAX_FUTURE_MS,
  verifyScan,
} from '../../../packages/core/src/index.ts';
import { ApiError, json, readJsonObject, requireMethod, serve } from '../_shared/http.ts';
import { mapAppendError } from '../_shared/ledger.ts';
import { parseScanRequest } from '../_shared/requests.ts';
import {
  DEVICE_COLUMNS,
  ENTRY_COLUMNS,
  entryJson,
  ITEM_COLUMNS,
  must,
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
    throw new ApiError(
      422,
      'invalid_signature',
      'The signature does not verify for this device and scan.',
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

  // Anomaly evaluation. Rules arrive in Phase 4; findings flag the item.
  const findings = evaluateScan({
    item: {
      ...chainItemFromRow(item),
      current_seq: entry.seq,
      current_head_hash: byteaToHex(entry.entry_hash),
    },
    entry: chainEntryFromRow(entry),
    device: chainDeviceFromRow(device),
  });
  if (findings.length > 0) {
    must(
      await db.from('anomalies').insert(
        findings.map((f) => ({
          item_id: item.id,
          ledger_entry_id: entry.id,
          rule: f.rule,
          severity: f.severity,
          details: f.details,
        })),
      ),
      'anomaly insert',
    );
    must(await db.from('items').update({ status: 'flagged' }).eq('id', item.id), 'flag item');
  }

  return json(201, { entry: entryJson(entry), anomalies: findings });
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
