// Operator scan: read the item's head, sign the next entry with this
// browser's device key, and submit it to the scan Edge Function.

import {
  buildSignedMessage,
  byteaToHex,
  createScanPayload,
  isHex,
  verifyScan,
} from '@securechain/core';
import { ApiError, callFunction, fromPostgrest } from './api.ts';
import { KeystoreError, signWithDeviceKey } from './keystore.ts';
import { accessToken, supabase } from './supabase.ts';
import type { Anomaly, ItemStatus, LedgerEntry } from './types.ts';

export type ScanStage = 'head' | 'signing' | 'submitting';

export type ScanOutcome =
  | {
      kind: 'recorded';
      entry: LedgerEntry;
      itemStatus: ItemStatus;
      anomalies: Anomaly[];
      anomalyCheck: 'ok' | 'failed';
    }
  | { kind: 'duplicate'; entry: LedgerEntry; reason: string };

interface Head {
  itemId: string;
  seq: number;
  hash: string;
}

async function readHead(tagId: string): Promise<Head> {
  const { data, error } = await supabase
    .from('items')
    .select('id, current_seq, current_head_hash')
    .eq('tag_id', tagId)
    .maybeSingle();
  if (error) throw fromPostgrest(error, 'read the item');
  if (!data) throw new ApiError(404, 'unknown_tag', `No item is registered with tag ${tagId}.`);
  const row = data as { id: string; current_seq: number; current_head_hash: string };
  return { itemId: row.id, seq: row.current_seq, hash: byteaToHex(row.current_head_hash) };
}

const MAX_ATTEMPTS = 3;

export async function submitScan(options: {
  deviceId: string;
  /** The device's registered public key (hex): the signature is checked against it before sending. */
  publicKey: string;
  tagId: string;
  onStage?: (stage: ScanStage) => void;
}): Promise<ScanOutcome> {
  const { deviceId, publicKey, tagId, onStage } = options;
  const token = await accessToken();
  onStage?.('head');
  let head = await readHead(tagId);

  for (let attempt = 1; ; attempt++) {
    onStage?.('signing');
    const payload = createScanPayload({ tagId, deviceId });
    const seq = head.seq + 1;
    const message = buildSignedMessage({
      itemId: head.itemId,
      seq,
      prevHash: head.hash,
      deviceId,
      payload,
    });
    const signature = await signWithDeviceKey(deviceId, message);
    // A key that doesn't match the registered one would be rejected and logged
    // publicly as a forged scan. Catch that here instead.
    if (!verifyScan(message, signature, publicKey)) {
      throw new KeystoreError(
        'key_mismatch',
        "The key in this browser doesn't match this device's registered public key, so the scan wasn't sent.",
      );
    }

    onStage?.('submitting');
    try {
      const { data } = await callFunction<Record<string, unknown>>('scan', {
        token,
        body: {
          item_id: head.itemId,
          device_id: deviceId,
          seq,
          prev_hash: head.hash,
          payload,
          signature,
        },
      });
      const entry = data.entry as LedgerEntry;
      if (data.duplicate === true) {
        return { kind: 'duplicate', entry, reason: String(data.reason ?? 'already_recorded') };
      }
      return {
        kind: 'recorded',
        entry,
        itemStatus: data.item_status === 'flagged' ? 'flagged' : 'ok',
        anomalies: Array.isArray(data.anomalies) ? (data.anomalies as Anomaly[]) : [],
        anomalyCheck: data.anomaly_check === 'failed' ? 'failed' : 'ok',
      };
    } catch (error) {
      // Another scan moved the head after we read it: re-sign against the new head.
      const details = error instanceof ApiError ? error.details : undefined;
      if (
        error instanceof ApiError &&
        error.code === 'stale_head' &&
        attempt < MAX_ATTEMPTS &&
        typeof details?.current_seq === 'number' &&
        typeof details.current_head_hash === 'string' &&
        isHex(details.current_head_hash, 32)
      ) {
        head = { ...head, seq: details.current_seq, hash: details.current_head_hash };
        continue;
      }
      throw error;
    }
  }
}
