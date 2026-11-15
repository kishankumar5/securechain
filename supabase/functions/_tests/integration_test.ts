// Integration tests for every Edge Function, against the local stack
// (npm run db:start). Run with `npm run test:functions`.
//
// Each run registers its own devices and items through the functions, so
// runs don't collide. The ledger is append-only; `npm run db:reset` clears it.
import assert from 'node:assert/strict';
import {
  buildSignedMessage,
  computeEntryHash,
  createSignedScan,
  generateKeyPair,
  genesisHash,
  randomNonce,
  signScan,
  type DeviceKeyPair,
  type ScanSubmission,
} from '../../../packages/core/src/index.ts';

// ---------------------------------------------------------------------------
// Local stack plumbing
// ---------------------------------------------------------------------------

async function localSupabase() {
  const out = await new Deno.Command('npx', {
    args: ['supabase', 'status', '-o', 'env'],
    stderr: 'null',
  }).output();
  if (!out.success)
    throw new Error('Local Supabase is not running. Start it with `npm run db:start`.');
  const env = new Map<string, string>();
  for (const line of new TextDecoder().decode(out.stdout).split('\n')) {
    const match = /^([A-Z_]+)="?(.*?)"?$/.exec(line.trim());
    if (match) env.set(match[1]!, match[2]!);
  }
  return {
    url: env.get('API_URL')!,
    publishable: env.get('PUBLISHABLE_KEY')!,
    secret: env.get('SECRET_KEY')!,
  };
}

const local = await localSupabase();
const SEED_ADMIN = {
  id: 'a0000000-0000-4000-8000-000000000001',
  email: 'admin@example.com',
  password: 'local-dev-admin',
};
const SEED_OPERATOR = {
  id: 'a0000000-0000-4000-8000-000000000002',
  email: 'operator@example.com',
  password: 'local-dev-operator',
};

async function signIn(email: string, password: string): Promise<string> {
  const res = await fetch(`${local.url}/auth/v1/token?grant_type=password`, {
    method: 'POST',
    headers: { apikey: local.publishable, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const body = await res.json();
  assert.equal(res.status, 200, `sign-in failed for ${email}: ${JSON.stringify(body)}`);
  return body.access_token;
}

// deno-lint-ignore no-explicit-any
type Json = any;
interface Call {
  status: number;
  body: Json;
  ms: number;
}

async function call(
  fn: string,
  options: { method?: string; token?: string; body?: unknown; query?: string } = {},
): Promise<Call> {
  const started = performance.now();
  const res = await fetch(`${local.url}/functions/v1/${fn}${options.query ?? ''}`, {
    method: options.method ?? (options.body === undefined ? 'GET' : 'POST'),
    headers: {
      apikey: local.publishable,
      'Content-Type': 'application/json',
      ...(options.token && { Authorization: `Bearer ${options.token}` }),
    },
    ...(options.body !== undefined && { body: JSON.stringify(options.body) }),
  });
  const body = await res.json();
  return { status: res.status, body, ms: performance.now() - started };
}

/** PostgREST with a user token or the secret key, for setup the functions don't cover. */
async function rest(path: string, token: string, init: { method?: string; body?: unknown } = {}) {
  const res = await fetch(`${local.url}/rest/v1${path}`, {
    method: init.method ?? 'GET',
    headers: {
      apikey: token === local.secret ? local.secret : local.publishable,
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      Prefer: 'return=representation',
    },
    ...(init.body !== undefined && { body: JSON.stringify(init.body) }),
  });
  return { status: res.status, body: await res.json() };
}

function expectError(result: Call, status: number, code: string): void {
  assert.equal(
    result.status,
    status,
    `expected ${status} ${code}, got ${result.status} ${JSON.stringify(result.body)}`,
  );
  assert.equal(result.body.error?.code, code, JSON.stringify(result.body));
  assert.equal(typeof result.body.error?.message, 'string');
}

/** The body a device sends: a signed scan without item_id (the server finds it by tag). */
function scanBody(scan: ScanSubmission): Record<string, unknown> {
  const { item_id: _ignored, ...body } = scan;
  return body;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

Deno.test('Edge Functions against local Supabase', async (t) => {
  const admin = await signIn(SEED_ADMIN.email, SEED_ADMIN.password);
  const operator = await signIn(SEED_OPERATOR.email, SEED_OPERATOR.password);
  const run = randomNonce().slice(0, 8);
  const keys: DeviceKeyPair[] = Array.from({ length: 4 }, () => generateKeyPair());
  const devices: Json[] = [];
  const items: Record<string, Json> = {};
  const scanTimes: number[] = [];

  const head = async (tag: string) => {
    const { body } = await call('verify', { query: `?tag_id=${tag}` });
    return {
      seq: body.item.current_seq as number,
      hash: body.item.current_head_hash as string,
      item: body.item,
    };
  };
  const signFor = async (
    d: number,
    tag: string,
    extra: { nonce?: string; timestamp?: Date } = {},
  ) => {
    const current = await head(tag);
    return createSignedScan({
      secretKey: keys[d]!.secretKey,
      itemId: current.item.id,
      tagId: tag,
      deviceId: devices[d]!.id,
      head: current,
      ...extra,
    });
  };
  const scan = async (body: Record<string, unknown>, token = operator) => {
    const result = await call('scan', { token, body });
    scanTimes.push(result.ms);
    return result;
  };

  await t.step('register-device: admin registers checkpoints with public keys only', async () => {
    for (const [i, k] of keys.entries()) {
      const result = await call('register-device', {
        token: admin,
        body: {
          name: `IT ${run} #${i + 1}`,
          location: 'Integration bench',
          sequence_order: i + 1,
          public_key: k.publicKey,
        },
      });
      assert.equal(result.status, 201, JSON.stringify(result.body));
      assert.equal(result.body.device.public_key, k.publicKey);
      assert.equal(result.body.device.status, 'active');
      devices.push(result.body.device);
    }
    // Devices 0-2 are assigned to the seed operator; device 3 deliberately is not.
    const assigned = await rest('/device_assignments', admin, {
      method: 'POST',
      body: devices.slice(0, 3).map((d) => ({ device_id: d.id, operator_id: SEED_OPERATOR.id })),
    });
    assert.equal(assigned.status, 201);
  });

  await t.step('register-device: rejections', async () => {
    const valid = {
      name: 'X',
      location: 'Y',
      sequence_order: 1,
      public_key: generateKeyPair().publicKey,
    };
    expectError(await call('register-device', { body: valid }), 401, 'unauthorized');
    expectError(
      await call('register-device', { token: operator, body: valid }),
      403,
      'admin_required',
    );
    expectError(
      await call('register-device', {
        token: admin,
        body: { ...valid, private_key: 'ab'.repeat(32) },
      }),
      400,
      'private_key_not_allowed',
    );
    expectError(
      await call('register-device', {
        token: admin,
        body: { ...valid, public_key: '01' + '00'.repeat(31) },
      }),
      400,
      'invalid_public_key',
    );
    expectError(
      await call('register-device', {
        token: admin,
        body: { ...valid, public_key: keys[0]!.publicKey },
      }),
      409,
      'device_exists',
    );
  });

  await t.step('register-item: creates the item and its genesis', async () => {
    for (const name of ['A', 'B', 'C']) {
      const tag = `IT-${run}-${name}`;
      const result = await call('register-item', {
        token: admin,
        body: { tag_id: tag, description: `Item ${name}` },
      });
      assert.equal(result.status, 201, JSON.stringify(result.body));
      const { item, genesis } = result.body;
      assert.equal(genesis.seq, 0);
      assert.equal(genesis.hash, genesisHash(item.id, tag));
      assert.equal(item.current_head_hash, genesis.hash);
      assert.equal(item.current_seq, 0);
      items[name] = item;
    }
  });

  await t.step('register-item: rejections', async () => {
    expectError(
      await call('register-item', {
        token: admin,
        body: { tag_id: items.A.tag_id, description: 'dup' },
      }),
      409,
      'tag_exists',
    );
    expectError(
      await call('register-item', { token: admin, body: { tag_id: '-bad', description: 'x' } }),
      400,
      'invalid_request',
    );
    expectError(
      await call('register-item', {
        token: operator,
        body: { tag_id: `IT-${run}-Z`, description: 'x' },
      }),
      403,
      'admin_required',
    );
  });

  const recorded: Json[] = [];
  let lastBody: Record<string, unknown> = {};

  await t.step(
    'scan: happy path along the route, with server hashes matching the library',
    async () => {
      for (const d of [0, 1, 2]) {
        const signed = await signFor(d, items.A.tag_id);
        lastBody = scanBody(signed);
        const result = await scan(lastBody);
        assert.equal(result.status, 201, JSON.stringify(result.body));
        const { entry } = result.body;
        assert.equal(entry.seq, d + 1);
        assert.deepEqual(result.body.anomalies, []);
        const message = buildSignedMessage({
          itemId: signed.item_id,
          seq: signed.seq,
          prevHash: signed.prev_hash,
          deviceId: signed.device_id,
          payload: signed.payload,
        });
        assert.equal(
          entry.entry_hash,
          computeEntryHash(message, signed.signature, Date.parse(entry.created_at)),
        );
        recorded.push(entry);
      }
    },
  );

  await t.step('verify: public, recomputed integrity, no operator identity', async () => {
    const result = await call('verify', { query: `?tag_id=${items.A.tag_id}` });
    assert.equal(result.status, 200);
    assert.equal(result.body.integrity.ok, true);
    assert.equal(result.body.integrity.first_broken_index, null);
    assert.equal(result.body.entries.length, 3);
    assert.equal(result.body.devices.length, 3);
    assert.deepEqual(result.body.open_anomalies, []);
    assert.ok(!JSON.stringify(result.body).includes(SEED_OPERATOR.id), 'operator id leaked');
  });

  await t.step('scan: bad signature is rejected and nothing is appended', async () => {
    const signed = await signFor(0, items.A.tag_id);
    const message = buildSignedMessage({
      itemId: signed.item_id,
      seq: signed.seq,
      prevHash: signed.prev_hash,
      deviceId: signed.device_id,
      payload: signed.payload,
    });
    const forged = { ...scanBody(signed), signature: signScan(message, keys[1]!.secretKey) };
    expectError(await scan(forged), 422, 'invalid_signature');
    assert.equal((await head(items.A.tag_id)).seq, 3);
  });

  await t.step('scan: duplicates return the original entry and append nothing', async () => {
    const replay = await scan(lastBody);
    assert.equal(replay.status, 200, JSON.stringify(replay.body));
    assert.equal(replay.body.duplicate, true);
    assert.equal(replay.body.reason, 'already_recorded');
    assert.equal(replay.body.entry.id, recorded[2].id);

    // The same device scanning the same item again within 60 s (fresh nonce and head).
    const again = await scan(scanBody(await signFor(2, items.A.tag_id)));
    assert.equal(again.status, 200, JSON.stringify(again.body));
    assert.equal(again.body.duplicate, true);
    assert.equal(again.body.reason, 'scanned_within_window');
    assert.equal(again.body.entry.id, recorded[2].id);
    assert.equal((await head(items.A.tag_id)).seq, 3);
  });

  await t.step('scan: unknown tag', async () => {
    const signed = createSignedScan({
      secretKey: keys[0]!.secretKey,
      itemId: crypto.randomUUID(),
      tagId: `NO-SUCH-TAG-${run}`,
      deviceId: devices[0].id,
      head: { seq: 0, hash: 'ab'.repeat(32) },
    });
    expectError(await scan(scanBody(signed)), 404, 'unknown_tag');
  });

  await t.step('scan: unknown device', async () => {
    const stranger = crypto.randomUUID();
    const signed = await signFor(0, items.B.tag_id);
    const body = {
      ...scanBody(signed),
      device_id: stranger,
      payload: { ...signed.payload, device_id: stranger },
    };
    expectError(await scan(body), 404, 'unknown_device');
  });

  await t.step('scan: stale head returns the current head', async () => {
    const stale = createSignedScan({
      secretKey: keys[0]!.secretKey,
      itemId: items.A.id,
      tagId: items.A.tag_id,
      deviceId: devices[0].id,
      head: { seq: 0, hash: items.A.genesis_hash },
    });
    const result = await scan(scanBody(stale));
    expectError(result, 409, 'stale_head');
    assert.deepEqual(result.body.error.details, {
      current_seq: 3,
      current_head_hash: recorded[2].entry_hash,
    });
  });

  await t.step('scan: timestamps far in the future or past', async () => {
    const future = await scan(
      scanBody(await signFor(0, items.B.tag_id, { timestamp: new Date(Date.now() + 10 * 60_000) })),
    );
    expectError(future, 422, 'timestamp_out_of_range');
    assert.equal(future.body.error.details.reason, 'in_future');
    const past = await scan(
      scanBody(
        await signFor(0, items.B.tag_id, { timestamp: new Date(Date.now() - 2 * 3_600_000) }),
      ),
    );
    expectError(past, 422, 'timestamp_out_of_range');
    assert.equal(past.body.error.details.reason, 'too_old');
  });

  await t.step('scan: a reused nonce is rejected', async () => {
    const reused = await signFor(0, items.B.tag_id, { nonce: recorded[0].payload.nonce });
    expectError(await scan(scanBody(reused)), 409, 'nonce_reused');
  });

  await t.step('scan: caller and device permissions', async () => {
    expectError(await scan(scanBody(await signFor(3, items.B.tag_id))), 403, 'scan_not_permitted');
    expectError(
      await scan(scanBody(await signFor(0, items.B.tag_id)), admin),
      403,
      'operator_required',
    );
    expectError(
      await call('scan', { body: scanBody(await signFor(0, items.B.tag_id)) }),
      401,
      'unauthorized',
    );
    expectError(await call('scan', { token: 'not-a-jwt', body: {} }), 401, 'unauthorized');
  });

  await t.step('scan: revoked device', async () => {
    const revoked = await rest(`/devices?id=eq.${devices[1].id}`, admin, {
      method: 'PATCH',
      body: { status: 'revoked' },
    });
    assert.equal(revoked.status, 200);
    const result = await scan(scanBody(await signFor(1, items.B.tag_id)));
    expectError(result, 403, 'device_revoked');
    assert.ok(result.body.error.details.revoked_at);
  });

  await t.step('scan: malformed requests', async () => {
    const res = await fetch(`${local.url}/functions/v1/scan`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${operator}`, 'Content-Type': 'application/json' },
      body: '{not json',
    });
    expectError({ status: res.status, body: await res.json(), ms: 0 }, 400, 'invalid_json');
    expectError(await scan({ device_id: devices[0].id }), 400, 'invalid_request');
    expectError(await call('scan', { token: operator }), 405, 'method_not_allowed');
  });

  await t.step('verify: catches a wrongly signed entry that Postgres accepted', async () => {
    // Bypass the scan function (which would refuse it) by calling the RPC directly.
    const signed = await signFor(0, items.C.tag_id);
    const message = buildSignedMessage({
      itemId: signed.item_id,
      seq: signed.seq,
      prevHash: signed.prev_hash,
      deviceId: signed.device_id,
      payload: signed.payload,
    });
    const appended = await rest('/rpc/append_ledger_entry', local.secret, {
      method: 'POST',
      body: {
        p_item_id: signed.item_id,
        p_device_id: signed.device_id,
        p_operator_id: SEED_OPERATOR.id,
        p_seq: signed.seq,
        p_prev_hash: signed.prev_hash,
        p_payload: signed.payload,
        p_signature: signScan(message, keys[2]!.secretKey),
      },
    });
    assert.equal(appended.status, 200, JSON.stringify(appended.body));
    const result = await call('verify', { query: `?tag_id=${items.C.tag_id}` });
    assert.equal(result.body.integrity.ok, false);
    assert.equal(result.body.integrity.first_broken_index, 0);
    assert.deepEqual(
      result.body.integrity.issues.map((i: Json) => i.code),
      ['bad_signature'],
    );
  });

  await t.step('verify: unknown tag and bad input', async () => {
    expectError(
      await call('verify', { query: `?tag_id=NO-SUCH-TAG-${run}` }),
      404,
      'item_not_found',
    );
    expectError(await call('verify'), 400, 'invalid_request');
  });

  await t.step(
    'anomalies: listed publicly by verify, reviewed and resolved by admins',
    async () => {
      const inserted = await rest('/anomalies', local.secret, {
        method: 'POST',
        body: {
          item_id: items.A.id,
          ledger_entry_id: recorded[1].id,
          rule: 'integration_test',
          severity: 'high',
          details: { run },
        },
      });
      assert.equal(inserted.status, 201, JSON.stringify(inserted.body));
      const anomalyId = inserted.body[0].id;

      const shown = await call('verify', { query: `?tag_id=${items.A.tag_id}` });
      assert.equal(shown.body.open_anomalies.length, 1);
      assert.equal(shown.body.open_anomalies[0].rule, 'integration_test');
      assert.ok(!('resolved_by' in shown.body.open_anomalies[0]));

      expectError(await call('anomalies', { token: operator }), 403, 'admin_required');
      const listed = await call('anomalies', { token: admin, query: `?item_id=${items.A.id}` });
      assert.equal(listed.status, 200);
      assert.equal(listed.body.anomalies[0].id, anomalyId);
      assert.equal(listed.body.anomalies[0].item.tag_id, items.A.tag_id);
      assert.equal(listed.body.anomalies[0].entry.seq, 2);

      expectError(
        await call(`anomalies/${anomalyId}/resolve`, { token: operator, body: {} }),
        403,
        'admin_required',
      );
      const resolved = await call(`anomalies/${anomalyId}/resolve`, {
        token: admin,
        body: { note: 'Checked' },
      });
      assert.equal(resolved.status, 200, JSON.stringify(resolved.body));
      assert.equal(resolved.body.anomaly.status, 'resolved');
      assert.equal(resolved.body.anomaly.resolved_by, SEED_ADMIN.id);
      assert.equal(resolved.body.anomaly.resolution_note, 'Checked');

      expectError(
        await call(`anomalies/${anomalyId}/resolve`, { token: admin, body: {} }),
        409,
        'anomaly_already_resolved',
      );
      expectError(
        await call(`anomalies/${crypto.randomUUID()}/resolve`, { token: admin, body: {} }),
        404,
        'anomaly_not_found',
      );
      expectError(
        await call('anomalies/not-a-uuid/resolve', { token: admin, body: {} }),
        400,
        'invalid_request',
      );
      expectError(await call('anomalies/whatever', { token: admin }), 404, 'route_not_found');
      assert.deepEqual(
        (await call('verify', { query: `?tag_id=${items.A.tag_id}` })).body.open_anomalies,
        [],
      );
    },
  );

  await t.step('performance: every scan round trip is under 2 seconds', () => {
    const sorted = [...scanTimes].sort((a, b) => a - b);
    const pct = (p: number) =>
      sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))]!;
    console.log(
      `scan round trips: n=${sorted.length} median=${pct(50).toFixed(0)}ms p95=${pct(95).toFixed(0)}ms max=${sorted.at(-1)!.toFixed(0)}ms`,
    );
    assert.ok(sorted.at(-1)! < 2_000, `slowest scan took ${sorted.at(-1)!.toFixed(0)} ms`);
  });
});
