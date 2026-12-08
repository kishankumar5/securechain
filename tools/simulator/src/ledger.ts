// Reading items and chains, submitting signed scans, and verifying chains
// locally with @securechain/core (never trusting the server's verdict).

import {
  byteaToHex,
  createSignedScan,
  isHex,
  verifyChain,
  type ChainVerification,
  type ScanSubmission,
} from '@securechain/core';
import type { SimConfig } from './config.ts';
import { callFunction, expectStatus, type HttpResult, type Json, rest } from './http.ts';
import type { SimDevice } from './keystore.ts';
import { sleep } from './output.ts';

export interface Head {
  itemId: string;
  tagId: string;
  seq: number;
  hash: string;
}

/** The item's current chain head, from the public items table. Null if the tag isn't registered. */
export async function readHead(cfg: SimConfig, tagId: string): Promise<Head | null> {
  const res = expectStatus(
    await rest(
      cfg,
      `/items?tag_id=eq.${encodeURIComponent(tagId)}&select=id,current_seq,current_head_hash`,
    ),
    200,
    `look up ${tagId}`,
  );
  const row = res.body[0];
  if (!row) return null;
  return { itemId: row.id, tagId, seq: row.current_seq, hash: byteaToHex(row.current_head_hash) };
}

/** Registers the item if its tag is new. Returns true if it was created. */
export async function ensureItem(
  cfg: SimConfig,
  adminToken: string,
  tagId: string,
  description: string,
): Promise<boolean> {
  if (await readHead(cfg, tagId)) return false;
  const res = await callFunction(cfg, 'register-item', {
    token: adminToken,
    body: { tag_id: tagId, description },
  });
  if (res.status === 409) return false; // registered concurrently
  expectStatus(res, 201, `register ${tagId}`);
  return true;
}

/** The public verify response (docs/API.md): item, entries, devices, open anomalies. */
export interface CustodyRecord {
  item: Json;
  entries: Json[];
  devices: Json[];
  integrity: Json;
  open_anomalies: Json[];
}

export async function fetchRecord(cfg: SimConfig, tagId: string): Promise<CustodyRecord> {
  const res = expectStatus(
    await callFunction(cfg, 'verify', { query: { tag_id: tagId } }),
    200,
    `fetch the record for ${tagId}`,
  );
  return res.body as CustodyRecord;
}

/** Recomputes every hash and signature of a record, ignoring the server's `integrity`. */
export function verifyRecord(record: CustodyRecord): ChainVerification {
  return verifyChain(
    record.entries.map((e) => ({
      item_id: e.item_id,
      seq: e.seq,
      device_id: e.device_id,
      payload: e.payload,
      signature: e.signature,
      prev_hash: e.prev_hash,
      entry_hash: e.entry_hash,
      created_at_ms: Date.parse(e.created_at),
    })),
    {
      item: {
        id: record.item.id,
        tag_id: record.item.tag_id,
        genesis_hash: record.item.genesis_hash,
        current_seq: record.item.current_seq,
        current_head_hash: record.item.current_head_hash,
      },
      devices: record.devices.map((d) => ({
        id: d.id,
        public_key: d.public_key,
        revoked_at_ms: d.revoked_at === null ? null : Date.parse(d.revoked_at),
      })),
    },
  );
}

/** Route position of the item's latest scan (0 before its first scan). */
export function routePosition(record: CustodyRecord): number {
  const last = record.entries.at(-1);
  if (!last) return 0;
  return record.devices.find((d) => d.id === last.device_id)?.sequence_order ?? 0;
}

export function lastScanAt(record: CustodyRecord): string | null {
  return record.entries.at(-1)?.created_at ?? null;
}

/** Waits until at least `seconds` have passed since `since` (server time), plus a margin. */
export async function waitSince(since: string | null, seconds: number): Promise<number> {
  if (!since || seconds <= 0) return 0;
  const remaining = Date.parse(since) + seconds * 1000 + 300 - Date.now();
  if (remaining > 0) await sleep(remaining);
  return Math.max(0, remaining);
}

export interface ScanOutcome extends HttpResult {
  /** The last body submitted (for replays). */
  submission: ScanSubmission;
  /** POSTs made in all. */
  attempts: number;
  /** Re-signs after stale_head (another scan landed first). */
  staleRetries: number;
  /** Resends of the same body after a transient gateway or network failure. */
  transientRetries: number;
  /** Round trip of each POST. */
  requestMs: number[];
}

// Gateway and runtime failures, including 546, the edge runtime's "worker
// resource limit" status on hosted Supabase.
const TRANSIENT_STATUSES = new Set([502, 503, 504, 546]);

/**
 * A failure of the platform rather than an answer from the scan function:
 * a gateway or resource-limit status, or any 5xx without the function's
 * `{ error: { code } }` body. The local edge runtime, for example, answers
 * 500 with its own body when a request reaches a worker it just retired.
 * The scan function's own 500 (`internal_error`) is not retried.
 */
export function isTransientFailure(res: Pick<HttpResult, 'status' | 'body'>): boolean {
  if (TRANSIENT_STATUSES.has(res.status)) return true;
  return res.status >= 500 && typeof res.body?.error?.code !== 'string';
}

/** Full-jitter exponential backoff: 0..min(cap, base * 2^n) ms. */
export function backoffMs(retry: number, baseMs = 10, capMs = 250): number {
  return Math.random() * Math.min(capMs, baseMs * 2 ** retry);
}

/**
 * Signs and submits the next entry for a tag.
 *
 * - On `stale_head` (another scan landed first) it re-signs against the head
 *   the server reports, after a short jittered backoff.
 * - On a transient failure (see isTransientFailure, or a dropped connection)
 *   it resends the identical body. If the first attempt did commit, the server's exact
 *   replay check answers with the original entry, so nothing is recorded twice.
 */
export async function submitScan(
  cfg: SimConfig,
  operatorToken: string,
  device: SimDevice,
  secretKey: Uint8Array,
  tagId: string,
  options: { head?: Head; maxAttempts?: number; signWith?: Uint8Array } = {},
): Promise<ScanOutcome> {
  let head = options.head ?? (await readHead(cfg, tagId));
  if (!head) throw new Error(`${tagId} isn't registered.`);
  const maxAttempts = options.maxAttempts ?? 3;
  const requestMs: number[] = [];
  let staleRetries = 0;
  let transientRetries = 0;
  let submission: ScanSubmission | null = null;

  for (let attempt = 1; ; attempt++) {
    submission ??= createSignedScan({
      secretKey: options.signWith ?? secretKey,
      itemId: head.itemId,
      tagId,
      deviceId: device.id,
      head: { seq: head.seq, hash: head.hash },
    });
    let res: HttpResult;
    try {
      res = await callFunction(cfg, 'scan', { token: operatorToken, body: submission });
    } catch (error) {
      if (attempt >= maxAttempts) throw error;
      transientRetries++;
      await sleep(100 * transientRetries);
      continue;
    }
    requestMs.push(res.ms);
    const outcome = () => ({
      ...res,
      submission: submission!,
      attempts: attempt,
      staleRetries,
      transientRetries,
      requestMs,
    });
    if (attempt >= maxAttempts) return outcome();

    if (isTransientFailure(res)) {
      transientRetries++;
      await sleep(100 * transientRetries);
      continue; // same body
    }
    const details = res.body?.error?.details;
    if (
      res.status === 409 &&
      res.body?.error?.code === 'stale_head' &&
      typeof details?.current_seq === 'number' &&
      isHex(details.current_head_hash, 32)
    ) {
      head = { ...head, seq: details.current_seq, hash: details.current_head_hash };
      submission = null; // re-sign against the new head
      await sleep(backoffMs(staleRetries++));
      continue;
    }
    return outcome();
  }
}

/** True if the scan is in the chain: newly recorded, or recorded by an earlier attempt of this same body. */
export function recorded(res: ScanOutcome): boolean {
  return (
    res.status === 201 ||
    (res.status === 200 && res.transientRetries > 0 && res.body?.reason === 'already_recorded')
  );
}

/** Sends an already-signed scan body again, byte for byte. */
export function resubmit(
  cfg: SimConfig,
  operatorToken: string,
  submission: ScanSubmission,
): Promise<HttpResult> {
  return callFunction(cfg, 'scan', { token: operatorToken, body: submission });
}

export function anomalyRules(res: HttpResult): string[] {
  return Array.isArray(res.body?.anomalies)
    ? res.body.anomalies.map((a: Json) => String(a.rule))
    : [];
}

export function errorCode(res: HttpResult): string | null {
  return typeof res.body?.error?.code === 'string' ? res.body.error.code : null;
}
