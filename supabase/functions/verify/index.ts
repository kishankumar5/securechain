// GET /verify?tag_id=TAG-0001 (public, no auth).
//
// Returns the item, its full ledger, the devices that signed it, a chain
// integrity result recomputed here with @securechain/core, and any open
// anomalies. Operator identity is never included. Clients should still
// recompute the integrity result themselves from the returned data.

import {
  chainDeviceFromRow,
  chainEntryFromRow,
  chainItemFromRow,
  TAG_ID_RE,
  verifyChain,
} from '../../../packages/core/src/index.ts';
import { fetchEntries } from '../_shared/chain.ts';
import { ApiError, json, requireMethod, routeSegments, serve } from '../_shared/http.ts';
import {
  ANOMALY_COLUMNS,
  DEVICE_COLUMNS,
  deviceJson,
  entryJson,
  ITEM_COLUMNS,
  itemJson,
  must,
  publicAnomalyJson,
  type AnomalyRow,
  type DeviceRow,
  type ItemRow,
} from '../_shared/rows.ts';
import { serviceClient } from '../_shared/supabase.ts';

const MAX_ENTRIES = 10_000;

export async function handleVerify(req: Request): Promise<Response> {
  requireMethod(req, 'GET');
  const tagId = new URL(req.url).searchParams.get('tag_id') ?? routeSegments(req)[0];
  if (!tagId || !TAG_ID_RE.test(tagId)) {
    throw new ApiError(400, 'invalid_request', 'Pass the item tag as ?tag_id=<tag>.');
  }

  // Service role is used only for reads; nothing here touches operator data.
  const db = serviceClient();
  const item = must(
    await db.from('items').select(ITEM_COLUMNS).eq('tag_id', tagId).maybeSingle<ItemRow>(),
    'item lookup',
  );
  if (!item) throw new ApiError(404, 'item_not_found', 'No item is registered with that tag_id.');

  const [entries, anomaliesResult] = await Promise.all([
    // Every entry, paged past PostgREST's row cap (not just up to the head, so
    // rows beyond it would show up as a head mismatch).
    fetchEntries(db, item.id, { max: MAX_ENTRIES }),
    db
      .from('anomalies')
      .select(ANOMALY_COLUMNS)
      .eq('item_id', item.id)
      .eq('status', 'open')
      .order('created_at')
      .returns<AnomalyRow[]>(),
  ]);
  if (entries.length > MAX_ENTRIES) {
    throw new ApiError(
      413,
      'chain_too_long',
      `This item has more than ${MAX_ENTRIES} ledger entries, more than one verify response returns.`,
    );
  }
  const anomalies = must(anomaliesResult, 'anomaly lookup');

  const deviceIds = [...new Set(entries.map((e) => e.device_id))];
  const devices =
    deviceIds.length === 0
      ? []
      : must(
          await db
            .from('devices')
            .select(DEVICE_COLUMNS)
            .in('id', deviceIds)
            .returns<DeviceRow[]>(),
          'device lookup',
        );

  const integrity = verifyChain(entries.map(chainEntryFromRow), {
    item: chainItemFromRow(item),
    devices: devices.map(chainDeviceFromRow),
  });

  return json(200, {
    item: itemJson(item),
    entries: entries.map(entryJson),
    devices: devices.map(deviceJson),
    integrity: {
      ok: integrity.ok,
      first_broken_index: integrity.firstBrokenIndex,
      issues: integrity.issues,
      verified_at: new Date().toISOString(),
      note: 'Computed by the server. Recompute it from entries and devices with @securechain/core to verify independently.',
    },
    open_anomalies: anomalies.map(publicAnomalyJson),
  });
}

Deno.serve(serve(handleVerify));
