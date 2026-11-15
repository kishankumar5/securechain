// Runs the shared vectors and core behavior under Deno, the runtime of the
// Supabase Edge Functions:  deno test --allow-read packages/core/test/deno/
import assert from 'node:assert/strict';
import {
  buildSignedMessage,
  canonicalize,
  computeEntryHash,
  createSignedScan,
  generateKeyPair,
  genesisHash,
  hexToBytes,
  publicKeyFromSecretKey,
  sha256Hex,
  signScan,
  verifyChain,
  verifyScan,
  type ChainEntry,
} from '../../src/index.ts';
import vectors from '../vectors.json' with { type: 'json' };

Deno.test('canonical JSON vectors', () => {
  for (const { input, output } of vectors.canonical)
    assert.equal(canonicalize(JSON.parse(input)), output);
});

Deno.test('genesis, signed message, and entry hash vectors', () => {
  for (const v of vectors.genesis) assert.equal(genesisHash(v.item_id, v.tag_id), v.hash);
  const [m] = vectors.signed_message;
  const f = m!.fields;
  const message = buildSignedMessage({
    itemId: f.item_id,
    seq: f.seq,
    prevHash: f.prev_hash,
    deviceId: f.device_id,
    payload: f.payload,
  });
  assert.equal(message, m!.message);
  assert.equal(sha256Hex(message), m!.sha256);
  const [e] = vectors.entry_hash;
  assert.equal(computeEntryHash(e!.message, e!.signature, e!.created_at_ms), e!.hash);
});

Deno.test('Ed25519 vectors', () => {
  const rfc = vectors.ed25519.rfc8032_test1;
  assert.equal(publicKeyFromSecretKey(hexToBytes(rfc.secret_key, 32)), rfc.public_key);
  const scan = vectors.ed25519.scan;
  assert.equal(signScan(scan.message, hexToBytes(scan.secret_key, 32)), scan.signature);
  assert.equal(verifyScan(scan.message, scan.signature, scan.public_key), true);
});

Deno.test('vector chain verifies and a modified middle entry is caught', () => {
  const { item, devices, entries } = vectors.chain;
  const context = { item, devices: devices.map((d) => ({ ...d, revoked_at_ms: null })) };
  assert.equal(verifyChain(entries as ChainEntry[], context).ok, true);

  const tampered = structuredClone(entries) as ChainEntry[];
  tampered[0]!.payload.timestamp = '2026-01-01T00:00:00.000Z';
  const result = verifyChain(tampered, context);
  assert.equal(result.ok, false);
  assert.equal(result.firstBrokenIndex, 0);
});

Deno.test('fresh keys sign and verify with Web Crypto randomness', () => {
  const { secretKey, publicKey } = generateKeyPair();
  const scan = createSignedScan({
    secretKey,
    itemId: 'e0000000-0000-4000-8000-000000000001',
    tagId: 'TAG-0001',
    deviceId: 'd0000000-0000-4000-8000-000000000001',
    head: { seq: 0, hash: genesisHash('e0000000-0000-4000-8000-000000000001', 'TAG-0001') },
  });
  const message = buildSignedMessage({
    itemId: scan.item_id,
    seq: scan.seq,
    prevHash: scan.prev_hash,
    deviceId: scan.device_id,
    payload: scan.payload,
  });
  assert.equal(verifyScan(message, scan.signature, publicKey), true);
});
