// POST /register-device (admin only).
//
// Body: { name, location, sequence_order, public_key, lat_e6?, lon_e6? }.
// The device generates its Ed25519 key pair itself; only the 32-byte public
// key is ever sent. Any field that looks like a private key is rejected.
// The insert runs as the caller, so RLS and column grants enforce admin access.

import { hexToBytea } from '../../../packages/core/src/index.ts';
import { ApiError, json, readJsonObject, requireMethod, serve } from '../_shared/http.ts';
import { parseDeviceRegistration } from '../_shared/requests.ts';
import { DEVICE_COLUMNS, deviceJson, type DeviceRow } from '../_shared/rows.ts';
import { authenticate, requireRole, serviceClient, userClient } from '../_shared/supabase.ts';

export async function handleRegisterDevice(req: Request): Promise<Response> {
  requireMethod(req, 'POST');
  const caller = await authenticate(req, serviceClient());
  requireRole(caller, 'admin');
  const device = parseDeviceRegistration(await readJsonObject(req));

  const { data, error } = await userClient(caller.token)
    .from('devices')
    .insert({ ...device, public_key: hexToBytea(device.public_key) })
    .select(DEVICE_COLUMNS)
    .single<DeviceRow>();
  if (error) {
    if (error.code === '23505') {
      throw new ApiError(
        409,
        'device_exists',
        'A device with this public key is already registered.',
      );
    }
    if (error.code === '42501')
      throw new ApiError(403, 'admin_required', 'Only admins can do this.');
    throw new Error(`device insert: ${error.message}`);
  }
  return json(201, { device: deviceJson(data) });
}

Deno.serve(serve(handleRegisterDevice));
