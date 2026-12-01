// journey <tag>: a legitimate trip through every checkpoint in route order,
// with realistic (time-compressed) delays. It should raise no anomalies.

import type { SimConfig } from '../config.ts';
import { routeContext } from '../context.ts';
import {
  anomalyRules,
  ensureItem,
  fetchRecord,
  lastScanAt,
  routePosition,
  verifyRecord,
  waitSince,
} from '../ledger.ts';
import { check, color, consoleLog, heading, type Log, sleep } from '../output.ts';
import { scanStep } from '../steps.ts';

export interface JourneyOptions {
  /** Random wait between checkpoints, in seconds. Never shorter than the configured leg time. */
  minDelay?: number;
  maxDelay?: number;
  log?: Log;
}

export interface JourneyResult {
  tagId: string;
  recorded: number;
  anomalies: string[];
  chainOk: boolean;
  passed: boolean;
}

export async function journey(
  cfg: SimConfig,
  tagId: string,
  options: JourneyOptions = {},
): Promise<JourneyResult> {
  const log = options.log ?? consoleLog;
  const ctx = await routeContext(cfg, log);
  const minDelay = Math.max(options.minDelay ?? ctx.legSeconds + 1, ctx.legSeconds);
  const maxDelay = Math.max(options.maxDelay ?? ctx.legSeconds + 4, minDelay);

  const created = await ensureItem(cfg, ctx.admin.token, tagId, 'Simulated shipment');
  const record = await fetchRecord(cfg, tagId);
  const start = routePosition(record);
  if (start >= ctx.route.length) {
    throw new Error(`${tagId} has already reached the last checkpoint. Use a new tag.`);
  }

  heading(
    log,
    `Journey for ${tagId}${created ? ' (new item)' : ''}: checkpoints ${start + 1}–${ctx.route.length}, ${minDelay}–${maxDelay} s apart`,
  );
  let since = lastScanAt(record);
  let recorded = 0;
  const anomalies: string[] = [];
  for (const device of ctx.route.slice(start)) {
    if (since) {
      const delay = (minDelay + Math.random() * (maxDelay - minDelay)) * 1000;
      await sleep(delay - (Date.now() - Date.parse(since)));
      await waitSince(since, ctx.legSeconds); // never faster than the configured transit
    }
    const res = await scanStep(ctx, device, tagId);
    if (res.status !== 201) break;
    recorded++;
    anomalies.push(...anomalyRules(res));
    since = res.body.entry.created_at;
  }

  const final = await fetchRecord(cfg, tagId);
  const verification = verifyRecord(final);
  log();
  const results = [
    check(
      log,
      recorded === ctx.route.length - start,
      `${recorded} of ${ctx.route.length - start} scans recorded`,
    ),
    check(
      log,
      anomalies.length === 0,
      anomalies.length === 0 ? 'no anomalies raised' : `anomalies: ${anomalies.join(', ')}`,
    ),
    check(
      log,
      verification.ok,
      verification.ok
        ? `chain verified locally: ${final.entries.length} entries, signatures and hashes recomputed`
        : `chain failed verification at entry #${(verification.firstBrokenIndex ?? 0) + 1}`,
    ),
  ];
  log(
    `  ${color.dim('Public record:')} ${color.accent(`${cfg.webUrl}/verify/${encodeURIComponent(tagId)}`)}`,
  );
  return {
    tagId,
    recorded,
    anomalies,
    chainOk: verification.ok,
    passed: results.every(Boolean),
  };
}
