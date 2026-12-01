// attack <tag> <type>: one attack scenario, with its expected outcome checked.
// Every attack must be caught: refused, flagged as an anomaly, or (for direct
// database tampering) exposed by verifyChain.

import { generateKeyPair } from '@securechain/core';
import type { SimConfig } from '../config.ts';
import { deviceLabel, routeContext, type RouteContext } from '../context.ts';
import { type Json } from '../http.ts';
import {
  anomalyRules,
  ensureItem,
  errorCode,
  fetchRecord,
  lastScanAt,
  resubmit,
  routePosition,
  verifyRecord,
  waitSince,
  type CustodyRecord,
} from '../ledger.ts';
import { check, color, consoleLog, heading, type Log, ms } from '../output.ts';
import { scanStep } from '../steps.ts';
import { backdateEntry } from '../tamper.ts';

export const ATTACKS = [
  'skip-checkpoint',
  'impossible-travel',
  'forged-signature',
  'replay',
  'tamper-db',
] as const;
export type AttackType = (typeof ATTACKS)[number];

export function isAttack(value: string): value is AttackType {
  return (ATTACKS as readonly string[]).includes(value);
}

export interface AttackResult {
  type: AttackType;
  tagId: string;
  checks: { ok: boolean; label: string }[];
  passed: boolean;
}

interface Scenario {
  ctx: RouteContext;
  tagId: string;
  record: CustodyRecord;
  /** Route position of the item's latest scan. */
  pos: number;
  /** tamper-db: which entry to edit. */
  seq?: number;
  expect: (ok: boolean, label: string) => boolean;
  /** The device at a 1-based route position. */
  at: (position: number) => RouteContext['route'][number];
  /** A legitimate scan at the next checkpoint, waiting out the configured transit time first. */
  advance: () => Promise<Json>;
}

function needCheckpoints(s: Scenario, ahead: number): void {
  const n = s.ctx.route.length;
  if (s.pos + ahead > n) {
    throw new Error(
      `${s.tagId} is at checkpoint ${s.pos} of ${n}; this attack needs ${ahead} more. Use a new tag.`,
    );
  }
}

const SCENARIOS: Record<
  AttackType,
  { title: (s: Scenario) => string; run: (s: Scenario) => Promise<void> }
> = {
  'skip-checkpoint': {
    title: (s) => `Skip checkpoint ${s.pos + 1}: scan at ${s.pos + 2} next`,
    async run(s) {
      needCheckpoints(s, 2);
      // Wait out the transit time, so the skip is the only thing wrong.
      await waitSince(lastScanAt(s.record), s.ctx.legSeconds * 2);
      const res = await scanStep(s.ctx, s.at(s.pos + 2), s.tagId, {
        note: `skips checkpoint ${s.pos + 1}`,
      });
      const rules = anomalyRules(res);
      s.expect(res.status === 201, 'the scan is still recorded (every scan is)');
      s.expect(rules.includes('skipped_checkpoint'), 'skipped_checkpoint raised');
      s.expect(rules.length === 1, 'no other rule fired');
      s.expect(res.body?.item_status === 'flagged', 'the item is flagged');
    },
  },

  'impossible-travel': {
    title: (s) => `Impossible travel: checkpoint ${s.pos + 1}, then ${s.pos + 2} immediately`,
    async run(s) {
      needCheckpoints(s, 2);
      const first = await s.advance();
      s.expect(
        first.status === 201 && anomalyRules(first).length === 0,
        'the first scan is legitimate',
      );
      const second = await scanStep(s.ctx, s.at(s.pos + 2), s.tagId, {
        note: 'right after the first',
      });
      const finding = second.body?.anomalies?.find((a: Json) => a.rule === 'impossible_travel');
      s.expect(second.status === 201, 'the second scan is still recorded');
      s.expect(
        Boolean(finding),
        finding
          ? `impossible_travel raised: ${finding.details.elapsed_seconds} s against a ${finding.details.min_transit_seconds} s minimum`
          : 'impossible_travel raised',
      );
      s.expect(second.body?.item_status === 'flagged', 'the item is flagged');
    },
  },

  'forged-signature': {
    title: () => 'Forged signature: a scan signed with a key that isn’t the device’s',
    async run(s) {
      const device = s.at(Math.min(s.pos + 1, s.ctx.route.length));
      const before = s.record.item.current_seq;
      const forger = generateKeyPair();
      const res = await scanStep(s.ctx, device, s.tagId, {
        signWith: forger.secretKey,
        note: 'wrong key',
      });
      forger.secretKey.fill(0);
      s.expect(
        res.status === 422 && errorCode(res) === 'invalid_signature',
        'refused: 422 invalid_signature',
      );
      const after = await fetchRecord(s.ctx.cfg, s.tagId);
      const logged = after.open_anomalies.find(
        (a) => a.rule === 'signature_mismatch' && a.details?.device_id === device.id,
      );
      s.expect(after.item.current_seq === before, 'nothing was added to the chain');
      s.expect(
        Boolean(logged),
        `the attempt is logged as signature_mismatch${logged?.occurrences > 1 ? ` (${logged.occurrences} attempts so far)` : ''}`,
      );
      s.expect(after.item.status === 'flagged', 'the item is flagged');
      s.expect(verifyRecord(after).ok, 'the chain itself still verifies');
    },
  },

  replay: {
    title: () => 'Replay: resend a recorded scan, then re-sign it',
    async run(s) {
      needCheckpoints(s, 1);
      const original = await s.advance();
      s.expect(
        original.status === 201,
        `the original scan is recorded as #${original.body?.entry?.seq}`,
      );
      const entryId = original.body?.entry?.id;
      const device = s.at(s.pos + 1);

      const replay = await resubmit(s.ctx.cfg, s.ctx.operator.token, original.submission);
      s.ctx.log(
        `  ${deviceLabel(device).padEnd(28)} ${color.warn(`${replay.status} ${replay.body?.reason ?? errorCode(replay) ?? ''}`)} ${color.dim(ms(replay.ms))}${color.dim(' same bytes again')}`,
      );
      s.expect(
        replay.status === 200 &&
          replay.body?.reason === 'already_recorded' &&
          replay.body?.entry?.id === entryId,
        'an exact replay gets the original entry back; nothing new is recorded',
      );

      const resigned = await scanStep(s.ctx, device, s.tagId, {
        note: 'fresh nonce and signature',
      });
      s.expect(
        resigned.status === 200 &&
          resigned.body?.reason === 'scanned_within_window' &&
          resigned.body?.entry?.id === entryId,
        'a re-signed scan from the same device within 60 s is the same scan',
      );

      const after = await fetchRecord(s.ctx.cfg, s.tagId);
      s.expect(
        after.item.current_seq === original.body?.entry?.seq,
        `the chain still ends at #${after.item.current_seq}`,
      );
      s.expect(verifyRecord(after).ok, 'the chain verifies');
    },
  },

  'tamper-db': {
    title: () => 'Tamper with the database: backdate a recorded scan directly in Postgres',
    async run(s) {
      const dbUrl = s.ctx.cfg.dbUrl;
      if (!dbUrl) {
        throw new Error(
          'tamper-db needs the local database. Start the stack (`npm run db:start`) or set SIM_DB_URL.',
        );
      }
      let record = s.record;
      // Make sure there's some history to tamper with.
      while (record.entries.length < 2 && routePosition(record) < s.ctx.route.length) {
        await waitSince(lastScanAt(record), s.ctx.legSeconds);
        const res = await scanStep(s.ctx, s.at(routePosition(record) + 1), s.tagId, {
          note: 'legitimate',
        });
        if (res.status !== 201)
          throw new Error(`Couldn't record a legitimate scan (${res.status}).`);
        record = await fetchRecord(s.ctx.cfg, s.tagId);
      }
      if (record.entries.length === 0) throw new Error(`${s.tagId} has no entries to tamper with.`);
      s.expect(
        verifyRecord(record).ok,
        `before: the chain of ${record.entries.length} entries verifies`,
      );

      const seq = s.seq ?? Math.ceil(record.entries.length / 2);
      const entry = record.entries.find((e) => e.seq === seq);
      if (!entry) throw new Error(`${s.tagId} has no entry #${seq}.`);
      const backdated = new Date(Date.parse(entry.payload.timestamp) - 3 * 3_600_000).toISOString();
      await backdateEntry(dbUrl, record.item.id, seq, backdated);
      s.ctx.log(
        `  ${color.bad('UPDATE')} ledger_entries #${seq}: payload.timestamp ${entry.payload.timestamp} → ${backdated} ${color.dim('(append-only trigger switched off for the edit)')}`,
      );

      const after = await fetchRecord(s.ctx.cfg, s.tagId);
      const result = verifyRecord(after);
      const codes = result.issues.filter((i) => i.index === seq - 1).map((i) => i.code);
      s.expect(!result.ok, 'verifyChain detects the edit');
      s.expect(result.firstBrokenIndex === seq - 1, `the first broken entry is #${seq}`);
      s.expect(
        codes.includes('bad_signature') && codes.includes('entry_hash_mismatch'),
        `its signature and entry hash no longer match its contents (${codes.join(', ')})`,
      );
      s.expect(after.integrity?.ok === false, 'the server’s own check agrees');

      const pos = routePosition(after);
      if (pos < s.ctx.route.length) {
        await waitSince(lastScanAt(after), s.ctx.legSeconds);
        const next = await scanStep(s.ctx, s.at(pos + 1), s.tagId, {
          note: 'the next legitimate scan',
        });
        s.expect(
          anomalyRules(next).includes('broken_chain'),
          'the next scan raises broken_chain (critical)',
        );
      } else {
        s.ctx.log(
          color.dim(
            '  At the last checkpoint, so no follow-up scan. The next scan of this item raises broken_chain.',
          ),
        );
      }
    },
  },
};

export async function attack(
  cfg: SimConfig,
  tagId: string,
  type: AttackType,
  options: { seq?: number; log?: Log } = {},
): Promise<AttackResult> {
  const log = options.log ?? consoleLog;
  const ctx = await routeContext(cfg, log);
  await ensureItem(cfg, ctx.admin.token, tagId, 'Simulated shipment');
  const record = await fetchRecord(cfg, tagId);
  const checks: AttackResult['checks'] = [];
  const at = (position: number) => {
    const device = ctx.route[position - 1];
    if (!device) throw new Error(`There is no checkpoint ${position}.`);
    return device;
  };
  const scenario: Scenario = {
    ctx,
    tagId,
    record,
    pos: routePosition(record),
    ...(options.seq !== undefined && { seq: options.seq }),
    expect: (ok, label) => {
      checks.push({ ok, label });
      return check(log, ok, label);
    },
    at,
    advance: async () => {
      await waitSince(lastScanAt(record), ctx.legSeconds);
      return scanStep(ctx, at(scenario.pos + 1), tagId, { note: 'legitimate' });
    },
  };

  heading(log, `Attack on ${tagId}. ${SCENARIOS[type].title(scenario)}`);
  await SCENARIOS[type].run(scenario);
  const passed = checks.length > 0 && checks.every((c) => c.ok);
  log();
  log(
    passed
      ? color.ok('  Caught, as expected.')
      : color.bad('  Not caught as expected. See the ✗ lines above.'),
  );
  log(
    `  ${color.dim('Public record:')} ${color.accent(`${cfg.webUrl}/verify/${encodeURIComponent(tagId)}`)}`,
  );
  return { type, tagId, checks, passed };
}
