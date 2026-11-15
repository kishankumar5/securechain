// Admin-only anomaly review.
//
//   GET  /anomalies[?item_id=<uuid>]   open anomalies, newest first
//   POST /anomalies/<id>/resolve       body: { note? }
//
// Queries run as the caller, so RLS enforces admin access and the resolve
// trigger records the admin in resolved_by.

import {
  ApiError,
  json,
  readJsonObject,
  requireMethod,
  routeSegments,
  serve,
} from '../_shared/http.ts';
import { parseResolveRequest, parseUuid } from '../_shared/requests.ts';
import { ANOMALY_COLUMNS, must, type AnomalyRow } from '../_shared/rows.ts';
import { authenticate, requireRole, serviceClient, userClient } from '../_shared/supabase.ts';

const LIST_COLUMNS = `${ANOMALY_COLUMNS}, item:items(tag_id), entry:ledger_entries(seq)`;

export async function handleAnomalies(req: Request): Promise<Response> {
  const segments = routeSegments(req);
  if (segments.length === 0) return await list(req);
  if (segments.length === 2 && segments[1] === 'resolve') return await resolve(req, segments[0]);
  throw new ApiError(404, 'route_not_found', 'Use GET /anomalies or POST /anomalies/<id>/resolve.');
}

async function list(req: Request): Promise<Response> {
  requireMethod(req, 'GET');
  const caller = await authenticate(req, serviceClient());
  requireRole(caller, 'admin');

  const itemId = new URL(req.url).searchParams.get('item_id');
  let query = userClient(caller.token)
    .from('anomalies')
    .select(LIST_COLUMNS)
    .eq('status', 'open')
    .order('created_at', { ascending: false })
    .limit(200);
  if (itemId !== null) query = query.eq('item_id', parseUuid(itemId, 'item_id'));
  const anomalies = must(await query, 'anomaly list');
  return json(200, { anomalies });
}

async function resolve(req: Request, rawId: string | undefined): Promise<Response> {
  requireMethod(req, 'POST');
  const id = parseUuid(rawId, 'anomaly id');
  const caller = await authenticate(req, serviceClient());
  requireRole(caller, 'admin');
  const { note } = parseResolveRequest(await readJsonObject(req));

  const db = userClient(caller.token);
  const resolved = must(
    await db
      .from('anomalies')
      .update({ status: 'resolved', resolution_note: note })
      .eq('id', id)
      .eq('status', 'open')
      .select(ANOMALY_COLUMNS)
      .maybeSingle<AnomalyRow>(),
    'anomaly resolve',
  );
  if (resolved) return json(200, { anomaly: resolved });

  const existing = must(
    await db.from('anomalies').select('id, status').eq('id', id).maybeSingle(),
    'anomaly lookup',
  );
  if (!existing) throw new ApiError(404, 'anomaly_not_found', 'No anomaly has that id.');
  throw new ApiError(409, 'anomaly_already_resolved', 'This anomaly was already resolved.');
}

Deno.serve(serve(handleAnomalies));
