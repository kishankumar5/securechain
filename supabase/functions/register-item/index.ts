// POST /register-item (admin only).
//
// Body: { tag_id, description }. Creates the item and its chain's genesis:
// Postgres derives genesis_hash from (id, tag_id) and starts the head there
// (seq 0). The first scan links to it. The genesis is an anchor hash, not a
// ledger row: every ledger row must carry a device signature.

import { byteaToHex, genesisHash } from '../../../packages/core/src/index.ts';
import { ApiError, json, readJsonObject, requireMethod, serve } from '../_shared/http.ts';
import { parseItemRegistration } from '../_shared/requests.ts';
import { ITEM_COLUMNS, itemJson, type ItemRow } from '../_shared/rows.ts';
import { authenticate, requireRole, serviceClient, userClient } from '../_shared/supabase.ts';

export async function handleRegisterItem(req: Request): Promise<Response> {
  requireMethod(req, 'POST');
  const caller = await authenticate(req, serviceClient());
  requireRole(caller, 'admin');
  const registration = parseItemRegistration(await readJsonObject(req));

  const { data, error } = await userClient(caller.token)
    .from('items')
    .insert(registration)
    .select(ITEM_COLUMNS)
    .single<ItemRow>();
  if (error) {
    if (error.code === '23505') {
      throw new ApiError(409, 'tag_exists', 'An item with this tag_id is already registered.');
    }
    if (error.code === '42501')
      throw new ApiError(403, 'admin_required', 'Only admins can do this.');
    throw new Error(`item insert: ${error.message}`);
  }

  // Postgres and @securechain/core must agree on the genesis; a mismatch is a bug.
  const genesis = byteaToHex(data.genesis_hash);
  if (genesis !== genesisHash(data.id, data.tag_id)) {
    throw new Error(`genesis mismatch for item ${data.id}`);
  }

  return json(201, { item: itemJson(data), genesis: { seq: 0, hash: genesis } });
}

Deno.serve(serve(handleRegisterItem));
