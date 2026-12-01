// What every route command needs: the simulator's devices, their keys, and
// signed-in admin and operator sessions.

import { byteaToHex } from '@securechain/core';
import type { SimConfig } from './config.ts';
import { expectStatus, rest, type Session, signIn } from './http.ts';
import { Keystore, type SimDevice } from './keystore.ts';
import type { Log } from './output.ts';

export class SetupNeeded extends Error {
  override name = 'SetupNeeded';
}

/** Which of these devices are registered, active, and still have the same public key. */
export async function liveDeviceIds(
  cfg: SimConfig,
  devices: readonly SimDevice[],
): Promise<Set<string>> {
  const live = new Set<string>();
  for (let i = 0; i < devices.length; i += 100) {
    const batch = devices.slice(i, i + 100);
    const res = expectStatus(
      await rest(
        cfg,
        `/devices?id=in.(${batch.map((d) => d.id).join(',')})&select=id,status,public_key`,
      ),
      200,
      'look up devices',
    );
    for (const row of res.body as { id: string; status: string; public_key: string }[]) {
      const known = batch.find((d) => d.id === row.id);
      if (known && row.status === 'active' && byteaToHex(row.public_key) === known.public_key)
        live.add(row.id);
    }
  }
  return live;
}

export interface RouteContext {
  cfg: SimConfig;
  keystore: Keystore;
  route: SimDevice[];
  legSeconds: number;
  keys: Map<string, Uint8Array>;
  admin: Session;
  operator: Session;
  log: Log;
}

export async function routeContext(cfg: SimConfig, log: Log): Promise<RouteContext> {
  const keystore = new Keystore(cfg.keystoreDir);
  const index = keystore.readIndex();
  const rerun = 'Run `npm run sim -- setup` first.';
  if (!index?.route) throw new SetupNeeded(`The simulator has no checkpoint route yet. ${rerun}`);
  if (index.server !== cfg.url) {
    throw new SetupNeeded(
      `The keystore's devices belong to ${index.server}, not ${cfg.url}. ${rerun}`,
    );
  }
  const live = await liveDeviceIds(cfg, index.route.devices);
  if (live.size !== index.route.devices.length) {
    throw new SetupNeeded(
      `Some of the simulator's checkpoint devices are gone or revoked (was the database reset?). ${rerun}`,
    );
  }
  const keys = new Map(index.route.devices.map((d) => [d.id, keystore.loadKey(d.id)]));
  const [admin, operator] = await Promise.all([signIn(cfg, cfg.admin), signIn(cfg, cfg.operator)]);
  return {
    cfg,
    keystore,
    route: [...index.route.devices].sort((a, b) => a.sequence_order - b.sequence_order),
    legSeconds: index.route.legSeconds,
    keys,
    admin,
    operator,
    log,
  };
}

export function deviceLabel(device: SimDevice): string {
  return `#${device.sequence_order} ${device.location}`;
}
