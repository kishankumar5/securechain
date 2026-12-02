// Cross-checks @securechain/core against the real database through the API:
// scans signed by the library are appended by append_ledger_entry, Postgres
// computes the same hashes, and the chain verifies from public reads alone.
//
// Needs the local stack (npm run db:start). Each run creates its own items
// and devices; the ledger is append-only, so `npm run db:reset` clears them.
import { beforeAll, describe, expect, inject, it } from 'vitest';
import {
  buildSignedMessage,
  byteaToHex,
  chainDeviceFromRow,
  chainEntryFromRow,
  chainItemFromRow,
  computeEntryHash,
  createSignedScan,
  generateKeyPair,
  genesisHash,
  hexToBytea,
  randomNonce,
  signScan,
  verifyChain,
  type DeviceKeyPair,
  type DeviceRow,
  type ItemRow,
  type LedgerEntryRow,
  type ScanSubmission,
} from '../../src/index.ts';

const { url, publishableKey, secretKey } = inject('supabase');
const SEED_OPERATOR = 'a0000000-0000-4000-8000-000000000002';
const service = {
  apikey: secretKey,
  Authorization: `Bearer ${secretKey}`,
  'Content-Type': 'application/json',
  Prefer: 'return=representation',
};
const anon = { apikey: publishableKey };

/** Signs in as the seed admin: setup writes go through RLS like the real app's do. */
async function adminHeaders(): Promise<Record<string, string>> {
  const response = await fetch(`${url}/auth/v1/token?grant_type=password`, {
    method: 'POST',
    headers: { apikey: publishableKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@example.com', password: 'local-dev-admin' }),
  });
  const { access_token } = (await response.json()) as { access_token: string };
  return {
    apikey: publishableKey,
    Authorization: `Bearer ${access_token}`,
    'Content-Type': 'application/json',
    Prefer: 'return=representation',
  };
}

async function api<T>(
  path: string,
  init: { headers: Record<string, string>; method?: string; body?: unknown },
) {
  const response = await fetch(`${url}/rest/v1${path}`, {
    method: init.method ?? 'GET',
    headers: init.headers,
    ...(init.body !== undefined && { body: JSON.stringify(init.body) }),
  });
  return { status: response.status, body: (await response.json()) as T };
}

const append = (scan: ScanSubmission) =>
  api<LedgerEntryRow & { code?: string }>('/rpc/append_ledger_entry', {
    headers: service,
    method: 'POST',
    body: {
      p_item_id: scan.item_id,
      p_device_id: scan.device_id,
      p_operator_id: SEED_OPERATOR,
      p_seq: scan.seq,
      p_prev_hash: scan.prev_hash,
      p_payload: scan.payload,
      p_signature: scan.signature,
    },
  });

async function head(itemId: string) {
  const { body } = await api<ItemRow[]>(`/items?id=eq.${itemId}`, { headers: anon });
  const item = chainItemFromRow(body[0]!);
  return { item, head: { seq: item.current_seq, hash: item.current_head_hash } };
}

async function publicChain(itemId: string) {
  const [items, entries] = await Promise.all([
    api<ItemRow[]>(`/items?id=eq.${itemId}`, { headers: anon }),
    api<LedgerEntryRow[]>(`/ledger_entries?item_id=eq.${itemId}&order=seq`, { headers: anon }),
  ]);
  const deviceIds = [...new Set(entries.body.map((e) => e.device_id))];
  const devices = await api<DeviceRow[]>(`/devices?id=in.(${deviceIds.join(',')})`, {
    headers: anon,
  });
  return {
    item: chainItemFromRow(items.body[0]!),
    entries: entries.body.map(chainEntryFromRow),
    devices: devices.body.map(chainDeviceFromRow),
    raw: entries.body,
  };
}

const run = randomNonce().slice(0, 8);
const keys: DeviceKeyPair[] = [generateKeyPair(), generateKeyPair()];
const deviceIds: string[] = [];
const items: Record<'main' | 'nonce' | 'forged', ItemRow> = {} as never;

beforeAll(async () => {
  // The service role only ever appends (through the RPC); it can't write these tables.
  const admin = await adminHeaders();
  const devices = await api<{ id: string }[]>('/devices', {
    headers: admin,
    method: 'POST',
    body: keys.map((k, i) => ({
      name: `Integration ${run} #${i + 1}`,
      location: 'Test bench',
      sequence_order: i + 1,
      public_key: hexToBytea(k.publicKey),
    })),
  });
  expect(devices.status).toBe(201);
  deviceIds.push(...devices.body.map((d) => d.id));

  const assigned = await api('/device_assignments', {
    headers: admin,
    method: 'POST',
    body: deviceIds.map((device_id) => ({ device_id, operator_id: SEED_OPERATOR })),
  });
  expect(assigned.status).toBe(201);

  const created = await api<ItemRow[]>('/items', {
    headers: admin,
    method: 'POST',
    body: ['main', 'nonce', 'forged'].map((name) => ({
      tag_id: `ITEST-${run}-${name.toUpperCase()}`,
      description: `Integration test item (${name})`,
    })),
  });
  expect(created.status).toBe(201);
  [items.main, items.nonce, items.forged] = created.body as [ItemRow, ItemRow, ItemRow];
});

describe('core <-> Postgres', () => {
  it('Postgres computes the same genesis hash as genesisHash()', async () => {
    const { item } = await head(items.main.id);
    expect(item.genesis_hash).toBe(genesisHash(item.id, item.tag_id));
    expect(item.current_head_hash).toBe(item.genesis_hash);
  });

  it('library-signed scans append, Postgres computes the same entry hash, and the chain verifies publicly', async () => {
    for (const d of [0, 1]) {
      const { item, head: current } = await head(items.main.id);
      const scan = createSignedScan({
        secretKey: keys[d]!.secretKey,
        itemId: item.id,
        tagId: item.tag_id,
        deviceId: deviceIds[d]!,
        head: current,
      });
      const { status, body } = await append(scan);
      expect(status).toBe(200);
      const message = buildSignedMessage({
        itemId: scan.item_id,
        seq: scan.seq,
        prevHash: scan.prev_hash,
        deviceId: scan.device_id,
        payload: scan.payload,
      });
      expect(byteaToHex(body.entry_hash)).toBe(
        computeEntryHash(message, scan.signature, Date.parse(body.created_at)),
      );
    }

    const chain = await publicChain(items.main.id);
    const result = verifyChain(chain.entries, chain);
    expect(result.issues).toEqual([]);
    expect(result.ok).toBe(true);
    expect(chain.entries).toHaveLength(2);
    expect(JSON.stringify(chain.raw)).not.toContain(SEED_OPERATOR);
  });

  it('a stale head is rejected with SC409', async () => {
    const { item } = await head(items.main.id);
    const scan = createSignedScan({
      secretKey: keys[0]!.secretKey,
      itemId: item.id,
      tagId: item.tag_id,
      deviceId: deviceIds[0]!,
      head: { seq: 0, hash: item.genesis_hash },
    });
    const { body } = await append(scan);
    expect(body.code).toBe('SC409');
  });

  it('a payload naming another item is rejected with SC400', async () => {
    const { item, head: current } = await head(items.nonce.id);
    const scan = createSignedScan({
      secretKey: keys[0]!.secretKey,
      itemId: item.id,
      tagId: items.main.tag_id,
      deviceId: deviceIds[0]!,
      head: current,
    });
    expect((await append(scan)).body.code).toBe('SC400');
  });

  it('a reused nonce is rejected with SCDUP', async () => {
    const nonce = randomNonce();
    for (const [d, expected] of [
      [0, 200],
      [1, 'SCDUP'],
    ] as const) {
      const { item, head: current } = await head(items.nonce.id);
      const scan = createSignedScan({
        secretKey: keys[d]!.secretKey,
        itemId: item.id,
        tagId: item.tag_id,
        deviceId: deviceIds[d]!,
        head: current,
        nonce,
      });
      const { status, body } = await append(scan);
      expect(expected === 200 ? status : body.code).toBe(expected);
    }
  });

  it('Postgres cannot check Ed25519, so verifyChain catches a bad signature it accepted', async () => {
    // This is why submit-scan must verify signatures before calling append_ledger_entry.
    const { item, head: current } = await head(items.forged.id);
    const scan = createSignedScan({
      secretKey: keys[0]!.secretKey,
      itemId: item.id,
      tagId: item.tag_id,
      deviceId: deviceIds[0]!,
      head: current,
    });
    const message = buildSignedMessage({
      itemId: scan.item_id,
      seq: scan.seq,
      prevHash: scan.prev_hash,
      deviceId: scan.device_id,
      payload: scan.payload,
    });
    const forged = { ...scan, signature: signScan(message, keys[1]!.secretKey) };
    expect((await append(forged)).status).toBe(200);

    const chain = await publicChain(items.forged.id);
    const result = verifyChain(chain.entries, chain);
    expect(result.ok).toBe(false);
    expect(result.firstBrokenIndex).toBe(0);
    expect(result.issues.map((i) => i.code)).toEqual(['bad_signature']);
  });
});
