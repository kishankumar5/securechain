// setup: register N checkpoint devices through the API, keep their private
// keys in the local keystore, assign them to the operator, and configure
// demo-scale transit times between them.

import { generateKeyPair, randomNonce } from '@securechain/core';
import type { SimConfig } from '../config.ts';
import { liveDeviceIds } from '../context.ts';
import { callFunction, expectStatus, rest, signIn } from '../http.ts';
import { Keystore, type SimDevice } from '../keystore.ts';
import { color, consoleLog, heading, type Log } from '../output.ts';
import { planRoute, transitTimes } from '../route.ts';

export interface SetupOptions {
  count?: number;
  /** Minimum transit per route step, in seconds (time-compressed). */
  legSeconds?: number;
  /** Register a new route even if the current one is still usable. */
  force?: boolean;
  log?: Log;
}

export interface SetupResult {
  devices: SimDevice[];
  reused: boolean;
  legSeconds: number;
}

export async function setup(cfg: SimConfig, options: SetupOptions = {}): Promise<SetupResult> {
  const count = options.count ?? 4;
  const legSeconds = options.legSeconds ?? 2;
  const log = options.log ?? consoleLog;
  if (!Number.isSafeInteger(count) || count < 2 || count > 50) {
    throw new RangeError('--count must be between 2 and 50.');
  }
  if (!Number.isFinite(legSeconds) || legSeconds < 1 || legSeconds > 3600) {
    throw new RangeError('--leg-seconds must be between 1 and 3600.');
  }

  const keystore = new Keystore(cfg.keystoreDir);
  const existing = keystore.readIndex();
  const sameServer = existing?.server === cfg.url;
  if (sameServer && existing?.route && !options.force && existing.route.devices.length === count) {
    const live = await liveDeviceIds(cfg, existing.route.devices);
    if (live.size === count) {
      heading(log, `Route already set up (${count} checkpoints). Use --force for a new one.`);
      printRoute(log, existing.route.devices);
      return {
        devices: existing.route.devices,
        reused: true,
        legSeconds: existing.route.legSeconds,
      };
    }
  }

  const [admin, operator] = await Promise.all([signIn(cfg, cfg.admin), signIn(cfg, cfg.operator)]);
  const run = randomNonce().slice(0, 4);
  heading(log, `Registering ${count} checkpoint devices (sim ${run})`);

  const devices: SimDevice[] = [];
  for (const planned of planRoute(count, run)) {
    // The key pair is made here; only the public key goes to the server.
    const { secretKey, publicKey } = generateKeyPair();
    const res = expectStatus(
      await callFunction(cfg, 'register-device', {
        token: admin.token,
        body: {
          name: planned.name,
          location: planned.location,
          sequence_order: planned.sequence_order,
          public_key: publicKey,
          ...(planned.lat_e6 !== null && { lat_e6: planned.lat_e6, lon_e6: planned.lon_e6 }),
        },
      }),
      201,
      `register ${planned.name}`,
    );
    const device: SimDevice = { ...planned, id: res.body.device.id, public_key: publicKey };
    keystore.saveKey(device.id, secretKey);
    secretKey.fill(0);
    devices.push(device);
    log(`  ${color.ok('✓')} ${device.name} ${color.dim(device.id)}`);
  }

  expectStatus(
    await rest(cfg, '/device_assignments', {
      token: admin.token,
      method: 'POST',
      body: devices.map((d) => ({ device_id: d.id, operator_id: operator.userId })),
    }),
    201,
    'assign the devices to the operator',
  );
  log(`  ${color.ok('✓')} assigned to ${cfg.operator.email}`);

  const transit = transitTimes(
    devices.map((d) => d.id),
    legSeconds,
  );
  expectStatus(
    await rest(cfg, '/checkpoint_transit_times', {
      token: admin.token,
      method: 'POST',
      body: transit,
    }),
    201,
    'configure transit times',
  );
  log(
    `  ${color.ok('✓')} minimum transit ${legSeconds} s per leg ${color.dim(`(time-compressed; ${transit.length} checkpoint pairs)`)}`,
  );

  keystore.writeIndex({
    version: 1,
    server: cfg.url,
    route: { createdAt: new Date().toISOString(), legSeconds, devices },
    load: sameServer ? (existing?.load ?? null) : null,
  });
  log(
    `  ${color.ok('✓')} private keys saved to ${keystore.dir} ${color.dim('(gitignored, mode 0600)')}`,
  );
  printRoute(log, devices);
  return { devices, reused: false, legSeconds };
}

function printRoute(log: Log, devices: readonly SimDevice[]): void {
  log();
  for (const d of devices)
    log(`  ${color.bold(String(d.sequence_order))}  ${d.location.padEnd(24)} ${color.dim(d.name)}`);
}
