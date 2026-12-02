// load: many devices scanning the same few items at once. Reports latency
// percentiles and checks that every chain is still one unbroken line (no
// forks): contiguous seq, every prev_hash pointing at the entry before it, no
// two entries sharing a predecessor, and verifyChain passing.
//
// Load devices share route position 1 and have no coordinates, so racing
// scans don't trip the anomaly rules. Each device scans each item once, so the
// 60-second duplicate window never applies.

import { generateKeyPair, randomNonce } from '@securechain/core';
import type { SimConfig } from '../config.ts';
import { liveDeviceIds } from '../context.ts';
import { callFunction, expectStatus, rest, signIn } from '../http.ts';
import { Keystore, type SimDevice } from '../keystore.ts';
import { errorCode, fetchRecord, readHead, recorded, submitScan, verifyRecord } from '../ledger.ts';
import {
  check,
  color,
  consoleLog,
  heading,
  type Log,
  ms,
  summarize,
  type Summary,
} from '../output.ts';

export interface LoadOptions {
  devices?: number;
  items?: number;
  /** Scans per device (default: one per item). Each round every device takes a different item. */
  rounds?: number;
  /** POSTs allowed per scan, counting re-signs after stale_head. */
  maxAttempts?: number;
  log?: Log;
}

export interface ChainReport {
  tagId: string;
  entries: number;
  expected: number;
  forks: number;
  verified: boolean;
}

export interface LoadReport {
  devices: number;
  items: number;
  accepted: number;
  staleRetries: number;
  transientRetries: number;
  maxAttempts: number;
  errors: Record<string, number>;
  wallMs: number;
  scanLatency: Summary;
  requestLatency: Summary;
  chains: ChainReport[];
  forks: number;
  passed: boolean;
}

async function mapLimit<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, i: number) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const i = next++;
        results[i] = await fn(items[i]!, i);
      }
    }),
  );
  return results;
}

/** Reuses load devices from the keystore if they're still registered; registers the rest. */
export async function loadDevices(cfg: SimConfig, count: number, log: Log): Promise<SimDevice[]> {
  const keystore = new Keystore(cfg.keystoreDir);
  const index = keystore.readIndex();
  const sameServer = index?.server === cfg.url;
  const known = sameServer ? (index?.load?.devices ?? []) : [];
  const live = known.length > 0 ? await liveDeviceIds(cfg, known) : new Set<string>();
  const reusable = known.filter((d) => live.has(d.id) && keystore.hasKey(d.id));
  if (reusable.length >= count) return reusable.slice(0, count);

  const [admin, operator] = await Promise.all([signIn(cfg, cfg.admin), signIn(cfg, cfg.operator)]);
  const missing = count - reusable.length;
  const run = randomNonce().slice(0, 4);
  log(color.dim(`  registering ${missing} load devices…`));
  const created = await mapLimit(
    Array.from({ length: missing }, (_, i) => i),
    8,
    async (i) => {
      const { secretKey, publicKey } = generateKeyPair();
      const n = reusable.length + i + 1;
      const res = expectStatus(
        await callFunction(cfg, 'register-device', {
          token: admin.token,
          body: {
            name: `Load scanner ${String(n).padStart(2, '0')} (sim ${run})`,
            location: 'Load test bench',
            sequence_order: 1,
            public_key: publicKey,
          },
        }),
        201,
        'register a load device',
      );
      const device: SimDevice = {
        id: res.body.device.id,
        name: res.body.device.name,
        location: 'Load test bench',
        sequence_order: 1,
        lat_e6: null,
        lon_e6: null,
        public_key: publicKey,
      };
      keystore.saveKey(device.id, secretKey);
      secretKey.fill(0);
      return device;
    },
  );
  expectStatus(
    await rest(cfg, '/device_assignments', {
      token: admin.token,
      method: 'POST',
      body: created.map((d) => ({ device_id: d.id, operator_id: operator.userId })),
    }),
    201,
    'assign the load devices',
  );
  const devices = [...reusable, ...created];
  const latest = keystore.readIndex();
  keystore.writeIndex({
    version: 1,
    server: cfg.url,
    route: latest?.server === cfg.url ? latest.route : null,
    load: { devices },
  });
  return devices;
}

/** Fork and integrity check for one item's chain. */
export function inspectChain(record: {
  item: { genesis_hash: string; current_seq: number };
  entries: { seq: number; prev_hash: string; entry_hash: string }[];
}): { forks: number; contiguous: boolean } {
  const entries = [...record.entries].sort((a, b) => a.seq - b.seq);
  let forks = 0;
  const predecessors = new Map<string, number>();
  for (const e of entries) predecessors.set(e.prev_hash, (predecessors.get(e.prev_hash) ?? 0) + 1);
  for (const n of predecessors.values()) if (n > 1) forks += n - 1;
  const contiguous =
    entries.every(
      (e, i) =>
        e.seq === i + 1 &&
        e.prev_hash === (i === 0 ? record.item.genesis_hash : entries[i - 1]!.entry_hash),
    ) && record.item.current_seq === entries.length;
  return { forks, contiguous };
}

export async function load(cfg: SimConfig, options: LoadOptions = {}): Promise<LoadReport> {
  const log = options.log ?? consoleLog;
  const deviceCount = options.devices ?? 50;
  const itemCount = options.items ?? 5;
  const maxAttempts = options.maxAttempts ?? 60;
  const rounds = options.rounds ?? itemCount;
  if (!Number.isSafeInteger(deviceCount) || deviceCount < 1 || deviceCount > 500) {
    throw new RangeError('--devices must be between 1 and 500.');
  }
  if (!Number.isSafeInteger(itemCount) || itemCount < 1 || itemCount > 100) {
    throw new RangeError('--items must be between 1 and 100.');
  }
  if (!Number.isSafeInteger(rounds) || rounds < 1 || rounds > itemCount) {
    throw new RangeError('--rounds must be between 1 and the number of items.');
  }

  heading(log, `Load test: ${deviceCount} devices × ${itemCount} items, all at once`);
  const devices = await loadDevices(cfg, deviceCount, log);
  const keystore = new Keystore(cfg.keystoreDir);
  const keys = new Map(devices.map((d) => [d.id, keystore.loadKey(d.id)]));
  const [admin, operator] = await Promise.all([signIn(cfg, cfg.admin), signIn(cfg, cfg.operator)]);

  const run = randomNonce().slice(0, 6).toUpperCase();
  const tags = Array.from(
    { length: itemCount },
    (_, i) => `LOAD-${run}-${String(i + 1).padStart(2, '0')}`,
  );
  await mapLimit(tags, 8, async (tag) =>
    expectStatus(
      await callFunction(cfg, 'register-item', {
        token: admin.token,
        body: { tag_id: tag, description: 'Load test item' },
      }),
      201,
      `register ${tag}`,
    ),
  );
  log(
    color.dim(
      `  items ${tags[0]} … ${tags.at(-1)}; ${rounds === itemCount ? 'every device scans every item once' : `each device scans ${rounds} different items`}`,
    ),
  );

  const accepted = new Map(tags.map((t) => [t, 0]));
  const scanMs: number[] = [];
  const requestMs: number[] = [];
  const errors: Record<string, number> = {};
  let staleRetries = 0;
  let transientRetries = 0;
  let worstAttempts = 0;

  const started = performance.now();
  await Promise.all(
    devices.map(async (device, d) => {
      for (let r = 0; r < rounds; r++) {
        const tag = tags[(d + r) % tags.length]!;
        const t0 = performance.now();
        try {
          const head = await readHead(cfg, tag);
          const res = await submitScan(cfg, operator.token, device, keys.get(device.id)!, tag, {
            ...(head && { head }),
            maxAttempts,
          });
          requestMs.push(...res.requestMs);
          staleRetries += res.staleRetries;
          transientRetries += res.transientRetries;
          worstAttempts = Math.max(worstAttempts, res.attempts);
          if (recorded(res)) {
            accepted.set(tag, accepted.get(tag)! + 1);
            scanMs.push(performance.now() - t0);
          } else {
            const code = errorCode(res) ?? `http_${res.status}`;
            errors[code] = (errors[code] ?? 0) + 1;
          }
        } catch (error) {
          const code = (error as { code?: string }).code ?? 'client_error';
          errors[code] = (errors[code] ?? 0) + 1;
        }
      }
    }),
  );
  const wallMs = performance.now() - started;

  const chains: ChainReport[] = [];
  for (const tag of tags) {
    const record = await fetchRecord(cfg, tag);
    const { forks, contiguous } = inspectChain(record);
    chains.push({
      tagId: tag,
      entries: record.entries.length,
      expected: accepted.get(tag)!,
      forks,
      verified: contiguous && verifyRecord(record).ok,
    });
  }
  const forks = chains.reduce((sum, c) => sum + c.forks, 0);
  const total = [...accepted.values()].reduce((a, b) => a + b, 0);
  const scanLatency = summarize(scanMs);
  const requestLatency = summarize(requestMs);
  const errorCount = Object.values(errors).reduce((a, b) => a + b, 0);

  const racers = Math.ceil(deviceCount / itemCount);

  log();
  log(`  scans accepted     ${color.bold(String(total))} of ${deviceCount * rounds}`);
  log(
    `  throughput         ${(total / (wallMs / 1000)).toFixed(1)} scans/s over ${(wallMs / 1000).toFixed(1)} s`,
  );
  log(
    `  request latency    p50 ${ms(requestLatency.p50)} · p95 ${ms(requestLatency.p95)} · p99 ${ms(requestLatency.p99)} · max ${ms(requestLatency.max)} ${color.dim(`(each of ${requestLatency.count} POST /scan round trips)`)}`,
  );
  log(
    `  scan latency       p50 ${ms(scanLatency.p50)} · p95 ${ms(scanLatency.p95)} · max ${ms(scanLatency.max)} ${color.dim('(end to end, including waiting for a turn on a busy chain)')}`,
  );
  log(
    `  contention         ~${racers} devices racing per chain · ${staleRetries} stale-head re-signs ${color.dim(`(worst: ${worstAttempts} attempts for one scan)`)} · ${transientRetries} transient retries`,
  );
  if (errorCount > 0) log(`  errors             ${color.bad(JSON.stringify(errors))}`);
  log();

  const results = [
    check(
      log,
      errorCount === 0,
      errorCount === 0 ? 'every scan was accepted' : `${errorCount} scans failed`,
    ),
    check(log, forks === 0, `zero chain forks across ${chains.length} chains`),
    check(
      log,
      chains.every((c) => c.verified && c.entries === c.expected),
      `every chain is contiguous, verifies, and holds exactly the accepted scans (${chains.map((c) => c.entries).join(', ')})`,
    ),
    check(
      log,
      requestLatency.p95 < 2000,
      `p95 scan round trip ${ms(requestLatency.p95)} is under the 2 s target`,
    ),
  ];
  return {
    devices: deviceCount,
    items: itemCount,
    accepted: total,
    staleRetries,
    transientRetries,
    maxAttempts: worstAttempts,
    errors,
    wallMs,
    scanLatency,
    requestLatency,
    chains,
    forks,
    passed: results.every(Boolean),
  };
}
