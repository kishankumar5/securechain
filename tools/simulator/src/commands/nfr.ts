// nfr: measures the non-functional requirements against a running stack.
//
//   1. A scan's round trip stays under 2 s.
//   2. 50 concurrent devices don't degrade it (no errors, still under 2 s, no forks).
//   3. 100% of duplicate scans inside the 60 s window are rejected.
//   4. The public verify endpoint works without signing in, and leaks no operator identity.

import { createSignedScan, randomNonce } from '@securechain/core';
import type { SimConfig } from '../config.ts';
import { callFunction, expectStatus, type HttpResult, rest, signIn } from '../http.ts';
import { Keystore } from '../keystore.ts';
import {
  fetchRecord,
  readHead,
  recorded,
  resubmit,
  submitScan,
  verifyRecord,
  type CustodyRecord,
} from '../ledger.ts';
import { check, color, consoleLog, heading, type Log, ms, silentLog } from '../output.ts';
import { load, loadDevices, type LoadReport } from './load.ts';

export interface Requirement {
  id: string;
  title: string;
  passed: boolean;
  evidence: string[];
}

/** "no errors", or the failure codes with counts. */
function errorSummary(errors: Record<string, number>): string {
  const entries = Object.entries(errors);
  return entries.length === 0
    ? 'no errors'
    : `errors: ${entries.map(([code, n]) => `${code} ×${n}`).join(', ')}`;
}

function latencyLine(label: string, report: LoadReport): string {
  const r = report.requestLatency;
  const s = report.scanLatency;
  const rate = report.accepted / (report.wallMs / 1000);
  return `${label}: ${report.accepted} scans at ${rate.toFixed(0)} scans/s; round trip p50 ${ms(r.p50)}, p95 ${ms(r.p95)}, p99 ${ms(r.p99)}, max ${ms(r.max)}; end to end p95 ${ms(s.p95)}, max ${ms(s.max)}`;
}

async function scanLatency(
  cfg: SimConfig,
  log: Log,
): Promise<{ req: Requirement; baseline: LoadReport }> {
  heading(log, '1. Scan round trip under 2 s (one device, no contention)');
  const baseline = await load(cfg, { devices: 1, items: 30, log: silentLog });
  const worst = Math.max(baseline.requestLatency.max, baseline.scanLatency.max);
  const evidence = [latencyLine('1 device, sequential', baseline)];
  const passed =
    check(log, baseline.accepted === 30, `${baseline.accepted} of 30 sequential scans accepted`) &&
    check(
      log,
      worst < 2000,
      `slowest scan ${ms(worst)} (round trip p95 ${ms(baseline.requestLatency.p95)})`,
    );
  return {
    req: { id: 'scan-latency', title: 'Scan completes in under 2 s', passed, evidence },
    baseline,
  };
}

async function concurrency(cfg: SimConfig, baseline: LoadReport, log: Log): Promise<Requirement> {
  heading(log, '2. 50 devices at once without degradation');
  // Every device scans a different item in each round: pure concurrency, no shared chains.
  const spread = await load(cfg, { devices: 50, items: 50, rounds: 4, log: silentLog });
  // Then ~10 devices racing for each chain: the fork check under contention.
  const racing = await load(cfg, { devices: 50, items: 5, log: silentLog });
  const ratio = spread.requestLatency.p95 / Math.max(1, baseline.requestLatency.p95);
  const evidence = [
    latencyLine('50 devices, separate items', spread),
    latencyLine('50 devices racing for 5 chains', racing),
    `p95 round trip at 50 devices is ${ratio.toFixed(1)}× the single-device p95`,
    `racing: ${racing.staleRetries} stale-head re-signs, ${racing.transientRetries} transient retries, ${racing.forks} forks`,
  ];
  const results = [
    check(
      log,
      spread.accepted === 200 && Object.keys(spread.errors).length === 0,
      `separate items: ${spread.accepted} of 200 accepted, ${errorSummary(spread.errors)}`,
    ),
    check(
      log,
      spread.requestLatency.p95 < 2000,
      `separate items: round trip p95 ${ms(spread.requestLatency.p95)} (single device: ${ms(baseline.requestLatency.p95)})`,
    ),
    check(
      log,
      racing.accepted === 250 && Object.keys(racing.errors).length === 0,
      `racing: ${racing.accepted} of 250 accepted, ${errorSummary(racing.errors)}`,
    ),
    check(
      log,
      racing.requestLatency.p95 < 2000,
      `racing: round trip p95 ${ms(racing.requestLatency.p95)}`,
    ),
    check(
      log,
      racing.forks === 0 && racing.chains.every((c) => c.verified),
      `racing: ${racing.forks} forks, ${racing.chains.filter((c) => c.verified).length} of ${racing.chains.length} chains contiguous and verified`,
    ),
  ];
  return {
    id: 'concurrency',
    title: '50 concurrent devices without degradation',
    passed: results.every(Boolean),
    evidence,
  };
}

async function duplicates(cfg: SimConfig, log: Log): Promise<Requirement> {
  heading(log, '3. Duplicate scans inside the 60 s window are rejected');
  const devices = await loadDevices(cfg, 2, silentLog);
  const [device, other] = devices as [(typeof devices)[0], (typeof devices)[0]];
  const keystore = new Keystore(cfg.keystoreDir);
  const key = keystore.loadKey(device.id);
  const otherKey = keystore.loadKey(other.id);
  const [admin, operator] = await Promise.all([signIn(cfg, cfg.admin), signIn(cfg, cfg.operator)]);

  const run = randomNonce().slice(0, 6).toUpperCase();
  const tags = Array.from({ length: 10 }, (_, i) => `DUP-${run}-${String(i + 1).padStart(2, '0')}`);
  for (const tag of [...tags, `DUP-${run}-BURST`]) {
    expectStatus(
      await callFunction(cfg, 'register-item', {
        token: admin.token,
        body: { tag_id: tag, description: 'Duplicate-window test item' },
      }),
      201,
      `register ${tag}`,
    );
  }

  let attempts = 0;
  let rejected = 0;
  const isDuplicateOf = (res: HttpResult, entryId: string) =>
    res.status === 200 && res.body?.duplicate === true && res.body?.entry?.id === entryId;

  for (const tag of tags) {
    const first = await submitScan(cfg, operator.token, device, key, tag);
    if (first.status !== 201)
      throw new Error(`The first scan of ${tag} wasn't recorded (${first.status}).`);
    const entryId = first.body.entry.id;
    // Three byte-for-byte replays.
    for (let i = 0; i < 3; i++) {
      attempts++;
      if (isDuplicateOf(await resubmit(cfg, operator.token, first.submission), entryId)) rejected++;
    }
    // Three freshly signed re-scans (new nonce, current head) from the same device.
    for (let i = 0; i < 3; i++) {
      attempts++;
      const head = await readHead(cfg, tag);
      const fresh = createSignedScan({
        secretKey: key,
        itemId: head!.itemId,
        tagId: tag,
        deviceId: device.id,
        head: { seq: head!.seq, hash: head!.hash },
      });
      if (
        isDuplicateOf(
          await callFunction(cfg, 'scan', { token: operator.token, body: fresh }),
          entryId,
        )
      )
        rejected++;
    }
  }

  // Ten scans from one device fired at once against the same head: exactly one may land.
  const burstTag = `DUP-${run}-BURST`;
  const head = await readHead(cfg, burstTag);
  const burst = await Promise.all(
    Array.from({ length: 10 }, () =>
      submitScan(cfg, operator.token, device, key, burstTag, { head: head!, maxAttempts: 10 }),
    ),
  );
  const landed = burst.filter((r) => r.status === 201);
  const burstRejected = burst.filter(
    (r) =>
      r.status === 200 &&
      r.body?.duplicate === true &&
      r.body?.entry?.id === landed[0]?.body.entry.id,
  );
  attempts += burst.length - landed.length;
  rejected += burstRejected.length;

  const records: CustodyRecord[] = await Promise.all(
    [...tags, burstTag].map((t) => fetchRecord(cfg, t)),
  );
  const extraEntries = records.reduce((sum, r) => sum + (r.entries.length - 1), 0);

  // Control: the window is per device, so a different device is still recorded.
  const control = await submitScan(cfg, operator.token, other, otherKey, tags[0]!);

  const evidence = [
    `${rejected} of ${attempts} duplicate attempts rejected (30 exact replays, 30 re-signed re-scans, 9 concurrent re-scans)`,
    `${landed.length} of 10 concurrent scans from one device recorded; ${extraEntries} extra entries across ${records.length} chains`,
    `control: a different device scanning within the window is ${recorded(control) ? 'recorded' : `refused (${control.status})`}`,
  ];
  const results = [
    check(
      log,
      rejected === attempts,
      `${rejected} of ${attempts} duplicates rejected (100% required)`,
    ),
    check(
      log,
      landed.length === 1,
      `${landed.length} of 10 simultaneous scans from one device recorded`,
    ),
    check(
      log,
      extraEntries === 0,
      `no chain gained an extra entry (${records.length} chains checked)`,
    ),
    check(
      log,
      recorded(control),
      'a different device inside the window is still recorded (the window is per device)',
    ),
  ];
  return {
    id: 'duplicates',
    title: '100% duplicate rejection within the 60 s window',
    passed: results.every(Boolean),
    evidence,
  };
}

async function publicVerify(cfg: SimConfig, log: Log): Promise<Requirement> {
  heading(log, '4. Public verify without signing in');
  const operator = await signIn(cfg, cfg.operator); // only to know which identity must not appear
  // Any item with history; the load and duplicate runs above always leave some.
  const items = expectStatus(
    await rest(cfg, '/items?current_seq=gt.0&select=tag_id&limit=1'),
    200,
    'find an item',
  );
  const tag: string = items.body[0]?.tag_id ?? 'TAG-0001';
  const url = `${cfg.url}/functions/v1/verify?tag_id=${encodeURIComponent(tag)}`;

  const bare = await fetch(url); // no apikey, no Authorization
  const withKey = await fetch(url, { headers: { apikey: cfg.publishableKey } }); // what the browser sends
  const body = (await withKey.json()) as CustodyRecord;
  const text = JSON.stringify(body);
  const leaks =
    /operator/i.test(text) || text.includes(operator.userId) || text.includes(cfg.operator.email);

  // Tables anyone may read, and tables an anonymous caller must not see.
  const anonRead = async (table: string) => (await rest(cfg, `/${table}?select=*&limit=1`)).body;
  const publicTables = await Promise.all(['items', 'ledger_entries', 'devices'].map(anonRead));
  const privateTables = await Promise.all(
    [
      'profiles',
      'ledger_entry_operators',
      'device_assignments',
      'anomalies',
      'checkpoint_transit_times',
    ].map(anonRead),
  );
  const privateRows = privateTables.filter((rows) => Array.isArray(rows) && rows.length > 0).length;

  const evidence = [
    `GET /verify?tag_id=${tag} with no headers at all: ${bare.status}`,
    `with only the publishable key (no session): ${withKey.status}; ${body.entries?.length ?? 0} entries; recomputed in the client: ${verifyRecord(body).ok ? 'verifies' : 'fails'}`,
    `operator identity in the response: ${leaks ? 'FOUND' : 'none'}`,
    `anonymous reads: items, ledger_entries, devices readable; profiles, ledger_entry_operators, device_assignments, anomalies, checkpoint_transit_times returned ${privateRows === 0 ? 'no rows' : `rows from ${privateRows} tables`}`,
  ];
  const results = [
    check(
      log,
      withKey.status === 200 && verifyRecord(body).ok,
      `verify works with no session (${withKey.status}) and the record recomputes`,
    ),
    check(log, bare.status === 200, `it works even with no headers at all (${bare.status})`),
    check(
      log,
      !leaks,
      leaks
        ? 'operator identity FOUND in the public response'
        : 'no operator identity in the public response',
    ),
    check(
      log,
      publicTables.every((rows) => Array.isArray(rows) && rows.length > 0),
      publicTables.every((rows) => Array.isArray(rows) && rows.length > 0)
        ? 'anonymous callers can read items, ledger_entries, and devices'
        : 'anonymous callers could NOT read every public table',
    ),
    check(
      log,
      privateRows === 0,
      privateRows === 0
        ? 'anonymous callers see nothing in the private tables'
        : `anonymous callers see rows in ${privateRows} private tables`,
    ),
  ];
  return {
    id: 'public-verify',
    title: 'Public verify works without authentication',
    passed: results.every(Boolean),
    evidence,
  };
}

export async function nfr(cfg: SimConfig, options: { log?: Log } = {}): Promise<Requirement[]> {
  const log = options.log ?? consoleLog;
  const { req: latency, baseline } = await scanLatency(cfg, log);
  const results = [
    latency,
    await concurrency(cfg, baseline, log),
    await duplicates(cfg, log),
    await publicVerify(cfg, log),
  ];
  heading(log, 'Summary');
  for (const r of results) {
    log(`  ${r.passed ? color.ok('PASS') : color.bad('FAIL')}  ${r.title}`);
    for (const line of r.evidence) log(color.dim(`        ${line}`));
  }
  return results;
}
