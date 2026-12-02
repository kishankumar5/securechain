// Unit tests for request validation, error mapping, and HTTP helpers.
//   deno test --config supabase/functions/deno.json supabase/functions/_tests/requests_test.ts
import assert from 'node:assert/strict';
import {
  createSignedScan,
  generateKeyPair,
  genesisHash,
} from '../../../packages/core/src/index.ts';
import { ApiError, readJsonObject, routeSegments, serve } from '../_shared/http.ts';
import { mapAppendError } from '../_shared/ledger.ts';
import {
  parseDeviceRegistration,
  parseItemRegistration,
  parseResolveRequest,
  parseScanRequest,
} from '../_shared/requests.ts';

function assertApiError(fn: () => unknown, status: number, code: string): void {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof ApiError, `expected ApiError, got ${error}`);
    assert.equal(error.status, status);
    assert.equal(error.code, code);
    return;
  }
  assert.fail(`expected ${status} ${code}`);
}

const ITEM = 'e0000000-0000-4000-8000-000000000001';
const DEVICE = 'd0000000-0000-4000-8000-000000000001';
const keys = generateKeyPair();
const signed = createSignedScan({
  secretKey: keys.secretKey,
  itemId: ITEM,
  tagId: 'TAG-0001',
  deviceId: DEVICE,
  head: { seq: 0, hash: genesisHash(ITEM, 'TAG-0001') },
});
const scanBody = (): Record<string, unknown> => {
  const { item_id: _item, ...rest } = structuredClone(signed);
  return rest;
};

Deno.test('parseScanRequest accepts what createSignedScan builds, with or without item_id', () => {
  assert.equal(parseScanRequest(scanBody()).seq, 1);
  assert.equal(parseScanRequest({ ...scanBody(), item_id: ITEM }).item_id, ITEM);
});

Deno.test('parseScanRequest rejects malformed scans', () => {
  const cases: [string, Record<string, unknown>, string][] = [
    ['an unknown field', { ...scanBody(), extra: 1 }, 'invalid_request'],
    [
      'an uppercase device_id',
      { ...scanBody(), device_id: DEVICE.toUpperCase() },
      'invalid_request',
    ],
    ['seq 0', { ...scanBody(), seq: 0 }, 'invalid_request'],
    ['a string seq', { ...scanBody(), seq: '1' }, 'invalid_request'],
    ['a fractional seq', { ...scanBody(), seq: 1.5 }, 'invalid_request'],
    [
      'uppercase prev_hash',
      { ...scanBody(), prev_hash: signed.prev_hash.toUpperCase() },
      'invalid_request',
    ],
    [
      'a short signature',
      { ...scanBody(), signature: signed.signature.slice(2) },
      'invalid_request',
    ],
    ['a bad item_id', { ...scanBody(), item_id: 'nope' }, 'invalid_request'],
    [
      'a payload with an extra field',
      { ...scanBody(), payload: { ...signed.payload, x: 1 } },
      'invalid_payload',
    ],
    [
      'a payload timestamp without ms',
      { ...scanBody(), payload: { ...signed.payload, timestamp: '2026-11-16T10:00:00Z' } },
      'invalid_payload',
    ],
    [
      'a payload naming another device',
      { ...scanBody(), payload: { ...signed.payload, device_id: ITEM } },
      'invalid_payload',
    ],
  ];
  for (const [label, body, code] of cases) {
    try {
      parseScanRequest(body);
      assert.fail(`accepted ${label}`);
    } catch (error) {
      assert.ok(error instanceof ApiError, label);
      assert.equal(error.code, code, label);
      assert.equal(error.status, 400, label);
    }
  }
});

const device = () => ({
  name: 'Dock 1',
  location: 'Boston',
  sequence_order: 1,
  public_key: keys.publicKey,
});

Deno.test('parseDeviceRegistration accepts a public key and optional coordinates', () => {
  assert.deepEqual(parseDeviceRegistration(device()), device());
  const withCoords = parseDeviceRegistration({
    ...device(),
    lat_e6: 42_360_082,
    lon_e6: -71_058_880,
  });
  assert.equal(withCoords.lon_e6, -71_058_880);
});

Deno.test('parseDeviceRegistration refuses anything that looks like a private key', () => {
  for (const field of ['private_key', 'secretKey', 'seed', 'privKey']) {
    assertApiError(
      () => parseDeviceRegistration({ ...device(), [field]: 'ab'.repeat(32) }),
      400,
      'private_key_not_allowed',
    );
  }
  // A 64-byte Ed25519 secret key pasted into public_key.
  assertApiError(
    () => parseDeviceRegistration({ ...device(), public_key: 'ab'.repeat(64) }),
    400,
    'private_key_not_allowed',
  );
});

Deno.test('parseDeviceRegistration rejects invalid public keys and fields', () => {
  assertApiError(
    () => parseDeviceRegistration({ ...device(), public_key: '01' + '00'.repeat(31) }),
    400,
    'invalid_public_key',
  );
  assertApiError(
    () => parseDeviceRegistration({ ...device(), public_key: keys.publicKey.toUpperCase() }),
    400,
    'invalid_public_key',
  );
  assertApiError(
    () => parseDeviceRegistration({ ...device(), public_key: 'abcd' }),
    400,
    'invalid_public_key',
  );
  assertApiError(() => parseDeviceRegistration({ ...device(), lat_e6: 1 }), 400, 'invalid_request');
  assertApiError(
    () => parseDeviceRegistration({ ...device(), name: '  ' }),
    400,
    'invalid_request',
  );
  assertApiError(
    () => parseDeviceRegistration({ ...device(), sequence_order: 0 }),
    400,
    'invalid_request',
  );
  assertApiError(
    () => parseDeviceRegistration({ ...device(), owner: 'x' }),
    400,
    'invalid_request',
  );
});

Deno.test('parseItemRegistration', () => {
  assert.deepEqual(parseItemRegistration({ tag_id: 'TAG-9', description: ' Box ' }), {
    tag_id: 'TAG-9',
    description: 'Box',
  });
  assertApiError(
    () => parseItemRegistration({ tag_id: '-bad', description: 'x' }),
    400,
    'invalid_request',
  );
  assertApiError(
    () => parseItemRegistration({ tag_id: 'TAG-9', description: '' }),
    400,
    'invalid_request',
  );
  assertApiError(
    () => parseItemRegistration({ tag_id: 'TAG-9', description: 'x', status: 'ok' }),
    400,
    'invalid_request',
  );
});

Deno.test('parseResolveRequest', () => {
  assert.deepEqual(parseResolveRequest({}), { note: null });
  assert.deepEqual(parseResolveRequest({ note: 'Checked on site' }), { note: 'Checked on site' });
  assertApiError(() => parseResolveRequest({ note: 'x'.repeat(1001) }), 400, 'invalid_request');
  assertApiError(() => parseResolveRequest({ status: 'resolved' }), 400, 'invalid_request');
});

Deno.test('mapAppendError maps every append_ledger_entry code', () => {
  const head = 'ab'.repeat(32);
  const stale = mapAppendError({
    code: 'SC409',
    message: 'stale',
    details: `current_seq=4 current_head_hash=${head}`,
  });
  assert.equal(stale.status, 409);
  assert.equal(stale.code, 'stale_head');
  assert.deepEqual(stale.details, { current_seq: 4, current_head_hash: head });
  const expected: [string, number, string][] = [
    ['SC400', 400, 'invalid_scan'],
    ['SC403', 403, 'scan_not_permitted'],
    ['SC404', 404, 'not_found'],
    ['SCDUP', 409, 'duplicate_scan'],
    ['XX000', 500, 'internal_error'],
  ];
  for (const [sqlstate, status, code] of expected) {
    const error = mapAppendError({ code: sqlstate, message: 'm' });
    assert.equal(error.status, status, sqlstate);
    assert.equal(error.code, code, sqlstate);
  }
});

Deno.test('routeSegments strips the function name', () => {
  const at = (path: string) => routeSegments(new Request(`http://localhost${path}`));
  assert.deepEqual(at('/anomalies'), []);
  assert.deepEqual(at('/anomalies/abc/resolve'), ['abc', 'resolve']);
  assert.deepEqual(at('/functions/v1/anomalies/abc/resolve'), ['abc', 'resolve']);
});

Deno.test('readJsonObject enforces JSON objects and a size limit', async () => {
  const post = (body: string) => new Request('http://localhost/x', { method: 'POST', body });
  await assert.rejects(readJsonObject(post('{nope')), (e: ApiError) => e.code === 'invalid_json');
  await assert.rejects(readJsonObject(post('[1]')), (e: ApiError) => e.code === 'invalid_request');
  await assert.rejects(
    readJsonObject(post(`"${'x'.repeat(100)}"`), 50),
    (e: ApiError) => e.status === 413,
  );
  assert.deepEqual(await readJsonObject(post('{"a":1}')), { a: 1 });
});

Deno.test('serve() returns the shared error shape and hides unexpected errors', async () => {
  const known = await serve(() =>
    Promise.reject(new ApiError(409, 'stale_head', 'moved', { current_seq: 2 })),
  )(new Request('http://localhost/x'));
  assert.equal(known.status, 409);
  assert.equal(known.headers.get('access-control-allow-origin'), '*');
  assert.deepEqual(await known.json(), {
    error: { code: 'stale_head', message: 'moved', details: { current_seq: 2 } },
  });

  const originalError = console.error;
  console.error = () => {};
  try {
    const unknown = await serve(() => Promise.reject(new Error('db password is hunter2')))(
      new Request('http://localhost/x'),
    );
    assert.equal(unknown.status, 500);
    const body = await unknown.json();
    assert.equal(body.error.code, 'internal_error');
    assert.ok(!JSON.stringify(body).includes('hunter2'));
  } finally {
    console.error = originalError;
  }

  const preflight = await serve(() => Promise.reject(new Error('unreachable')))(
    new Request('http://localhost/x', { method: 'OPTIONS' }),
  );
  assert.equal(preflight.status, 204);
});

Deno.test('integers fit the 32-bit columns they are stored in', () => {
  assertApiError(() => parseScanRequest({ ...scanBody(), seq: 2 ** 31 }), 400, 'invalid_request');
  assertApiError(
    () => parseDeviceRegistration({ ...device(), sequence_order: 2 ** 31 }),
    400,
    'invalid_request',
  );
  assert.equal(
    parseDeviceRegistration({ ...device(), sequence_order: 2 ** 31 - 1 }).sequence_order,
    2 ** 31 - 1,
  );
});

Deno.test('public text refuses control and text-direction characters', () => {
  for (const bad of ['Dock\u0000 1', 'Dock\n1', 'Dock\u0085', 'Rotterdam‮', '⁦Boston⁩']) {
    assertApiError(
      () => parseDeviceRegistration({ ...device(), location: bad }),
      400,
      'invalid_request',
    );
  }
  assertApiError(
    () => parseItemRegistration({ tag_id: 'TAG-1', description: 'a\u0007b' }),
    400,
    'invalid_request',
  );
  // Ordinary non-ASCII text is fine.
  assert.equal(
    parseDeviceRegistration({ ...device(), location: 'Zürich, CH · 東京' }).location,
    'Zürich, CH · 東京',
  );
  // Resolution notes may span lines, but still can't carry direction overrides.
  assert.deepEqual(parseResolveRequest({ note: 'Line one\nLine two\tok' }), {
    note: 'Line one\nLine two\tok',
  });
  assertApiError(() => parseResolveRequest({ note: 'ok‮' }), 400, 'invalid_request');
});

Deno.test('readJsonObject limits the body it reads, whatever Content-Length says', async () => {
  // A streamed body has no Content-Length, so the limit must hold while reading.
  const streamed = (chunks: string[]) =>
    new Request('http://localhost/x', {
      method: 'POST',
      body: new ReadableStream({
        start(controller) {
          for (const c of chunks) controller.enqueue(new TextEncoder().encode(c));
          controller.close();
        },
      }),
    });
  await assert.rejects(
    readJsonObject(streamed(['{"a":"', 'x'.repeat(60), '"}']), 50),
    (e: ApiError) => e.status === 413,
  );
  assert.deepEqual(await readJsonObject(streamed(['{"a":', '1}'])), { a: 1 });
  // Invalid UTF-8 is a bad request, not silently replaced.
  const invalidUtf8 = new Request('http://localhost/x', {
    method: 'POST',
    body: new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]),
  });
  await assert.rejects(readJsonObject(invalidUtf8), (e: ApiError) => e.code === 'invalid_json');
});
