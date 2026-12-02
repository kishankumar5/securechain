// One integration test per anomaly rule, each driven through the scan Edge
// Function against the local stack (npm run db:start).
import assert from 'node:assert/strict';
import {
  buildSignedMessage,
  createSignedScan,
  generateKeyPair,
  randomNonce,
  signScan,
  type DeviceKeyPair,
} from '../../../packages/core/src/index.ts';
import {
  call,
  type Call,
  expectError,
  type Json,
  local,
  rest,
  scanBody,
  SEED_ADMIN,
  SEED_OPERATOR,
  signIn,
} from './local.ts';

const SHENZHEN = { lat_e6: 22_543_096, lon_e6: 114_057_865 };
const LONG_BEACH = { lat_e6: 33_754_185, lon_e6: -118_216_458 };

interface Checkpoint {
  key: DeviceKeyPair;
  id: string;
  order: number;
}

Deno.test('anomaly rules through the scan function', async (t) => {
  const admin = await signIn(SEED_ADMIN.email, SEED_ADMIN.password);
  const operator = await signIn(SEED_OPERATOR.email, SEED_OPERATOR.password);
  const run = randomNonce().slice(0, 8);

  // Checkpoints for this run, all assigned to the seed operator.
  const specs: Record<string, { order: number; coords?: { lat_e6: number; lon_e6: number } }> = {
    R1: { order: 1 },
    R2: { order: 2 },
    R3: { order: 3 },
    R1b: { order: 1 }, // a second scanner at route position 1
    G1: { order: 1, coords: SHENZHEN },
    G2: { order: 2, coords: LONG_BEACH },
    C1: { order: 1 },
    C2: { order: 2 },
  };
  const cp: Record<string, Checkpoint> = {};
  for (const [name, spec] of Object.entries(specs)) {
    const key = generateKeyPair();
    const res = await call('register-device', {
      token: admin,
      body: {
        name: `AN ${run} ${name}`,
        location: `Anomaly bench ${name}`,
        sequence_order: spec.order,
        public_key: key.publicKey,
        ...spec.coords,
      },
    });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    cp[name] = { key, id: res.body.device.id, order: spec.order };
  }
  const assigned = await rest('/device_assignments', admin, {
    method: 'POST',
    body: Object.values(cp).map((c) => ({ device_id: c.id, operator_id: SEED_OPERATOR.id })),
  });
  assert.equal(assigned.status, 201, JSON.stringify(assigned.body));

  const newItem = async (name: string) => {
    const tag = `AN-${run}-${name}`;
    const res = await call('register-item', {
      token: admin,
      body: { tag_id: tag, description: name },
    });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    return res.body.item as Json;
  };
  const view = async (tag: string) => (await call('verify', { query: `?tag_id=${tag}` })).body;
  const sign = async (checkpoint: Checkpoint, tag: string, signer = checkpoint.key) => {
    const { item } = await view(tag);
    return createSignedScan({
      secretKey: signer.secretKey,
      itemId: item.id,
      tagId: tag,
      deviceId: checkpoint.id,
      head: { seq: item.current_seq, hash: item.current_head_hash },
    });
  };
  const scan = async (checkpoint: Checkpoint, tag: string): Promise<Call> => {
    const res = await call('scan', {
      token: operator,
      body: scanBody(await sign(checkpoint, tag)),
    });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    assert.equal(res.body.anomaly_check, 'ok');
    return res;
  };
  const rules = (res: Call) => res.body.anomalies.map((a: Json) => a.rule);

  await t.step('a clean journey along the route raises nothing', async () => {
    const item = await newItem('clean');
    for (const name of ['R1', 'R2', 'R3']) {
      const res = await scan(cp[name]!, item.tag_id);
      assert.deepEqual(res.body.anomalies, []);
      assert.equal(res.body.item_status, 'ok');
    }
    assert.equal((await view(item.tag_id)).item.status, 'ok');
  });

  await t.step('rule 1: impossible travel against a configured pair minimum', async () => {
    const configured = await rest('/checkpoint_transit_times', admin, {
      method: 'POST',
      body: { from_device_id: cp.C1!.id, to_device_id: cp.C2!.id, min_transit_seconds: 3_600 },
    });
    assert.equal(configured.status, 201, JSON.stringify(configured.body));

    const item = await newItem('travel-configured');
    assert.deepEqual(rules(await scan(cp.C1!, item.tag_id)), []);
    const res = await scan(cp.C2!, item.tag_id);
    assert.deepEqual(rules(res), ['impossible_travel']);
    assert.equal(res.body.item_status, 'flagged');
    const [finding] = res.body.anomalies;
    assert.equal(finding.severity, 'high');
    assert.equal(finding.details.source, 'configured');
    assert.equal(finding.details.min_transit_seconds, 3_600);
    assert.equal(finding.ledger_entry_id, res.body.entry.id);
  });

  await t.step('rule 1: impossible travel against the distance default', async () => {
    const item = await newItem('travel-distance');
    assert.deepEqual(rules(await scan(cp.G1!, item.tag_id)), []);
    const res = await scan(cp.G2!, item.tag_id);
    assert.deepEqual(rules(res), ['impossible_travel']);
    assert.equal(res.body.anomalies[0].details.source, 'distance');
    assert.equal(res.body.anomalies[0].details.min_transit_seconds, 46_650); // Shenzhen to Long Beach at 900 km/h
  });

  await t.step('rule 2: skipped checkpoint', async () => {
    const item = await newItem('skipped');
    assert.deepEqual(rules(await scan(cp.R1!, item.tag_id)), []);
    const res = await scan(cp.R3!, item.tag_id);
    assert.deepEqual(rules(res), ['skipped_checkpoint']);
    assert.deepEqual(res.body.anomalies[0].details.skipped_sequence_orders, [2]);
    assert.equal(res.body.anomalies[0].severity, 'medium');
  });

  await t.step('rule 3: out of order (moving backwards)', async () => {
    const item = await newItem('backwards');
    await scan(cp.R1!, item.tag_id);
    await scan(cp.R2!, item.tag_id);
    const res = await scan(cp.R1b!, item.tag_id);
    assert.deepEqual(rules(res), ['out_of_order']);
    assert.equal(res.body.anomalies[0].details.from_sequence_order, 2);
    assert.equal(res.body.anomalies[0].details.to_sequence_order, 1);
  });

  await t.step('rule 4: broken chain, raised once and counted on later scans', async () => {
    const item = await newItem('broken');
    // A wrongly signed entry slipped in beneath the API (the scan function would refuse it).
    const signed = await sign(cp.R1!, item.tag_id, cp.R2!.key);
    const forged = await rest('/rpc/append_ledger_entry', local.secret, {
      method: 'POST',
      body: {
        p_item_id: signed.item_id,
        p_device_id: signed.device_id,
        p_operator_id: SEED_OPERATOR.id,
        p_seq: signed.seq,
        p_prev_hash: signed.prev_hash,
        p_payload: signed.payload,
        p_signature: signed.signature,
      },
    });
    assert.equal(forged.status, 200, JSON.stringify(forged.body));

    const first = await scan(cp.R2!, item.tag_id);
    assert.deepEqual(rules(first), ['broken_chain']);
    assert.equal(first.body.anomalies[0].severity, 'critical');
    assert.equal(first.body.anomalies[0].details.first_broken_index, 0);
    assert.equal(first.body.anomalies[0].occurrences, 1);

    const second = await scan(cp.R3!, item.tag_id);
    assert.deepEqual(rules(second), ['broken_chain']);
    assert.equal(second.body.anomalies[0].id, first.body.anomalies[0].id);
    assert.equal(second.body.anomalies[0].occurrences, 2);
  });

  await t.step(
    'rule 5: signature mismatch is logged even though the scan is rejected',
    async () => {
      const item = await newItem('forged');
      const forge = async () => {
        const signed = await sign(cp.R1!, item.tag_id);
        const message = buildSignedMessage({
          itemId: signed.item_id,
          seq: signed.seq,
          prevHash: signed.prev_hash,
          deviceId: signed.device_id,
          payload: signed.payload,
        });
        const body = { ...scanBody(signed), signature: signScan(message, cp.R2!.key.secretKey) };
        return await call('scan', { token: operator, body });
      };

      expectError(await forge(), 422, 'invalid_signature');
      let state = await view(item.tag_id);
      assert.equal(state.item.status, 'flagged');
      assert.equal(state.item.current_seq, 0, 'nothing was appended');
      assert.equal(state.open_anomalies.length, 1);
      assert.equal(state.open_anomalies[0].rule, 'signature_mismatch');
      assert.equal(state.open_anomalies[0].details.device_id, cp.R1!.id);
      assert.equal(state.open_anomalies[0].ledger_entry_id, null);

      expectError(await forge(), 422, 'invalid_signature');
      state = await view(item.tag_id);
      assert.equal(state.open_anomalies.length, 1, 'repeats share one anomaly');
      assert.equal(state.open_anomalies[0].occurrences, 2);
    },
  );

  await t.step('a flagged item still accepts scans and shows as flagged', async () => {
    const tag = `AN-${run}-forged`;
    const res = await scan(cp.R1!, tag);
    assert.equal(res.body.entry.seq, 1);
    assert.deepEqual(res.body.anomalies, []);
    assert.equal(res.body.item_status, 'flagged');
    const state = await view(tag);
    assert.equal(state.item.status, 'flagged');
    assert.equal(state.integrity.ok, true, 'the rejected forgery never entered the chain');
  });

  await t.step('resolving an item’s last open anomaly clears its flag', async () => {
    const tag = `AN-${run}-skipped`;
    const [anomaly] = (await view(tag)).open_anomalies;
    const resolved = await call(`anomalies/${anomaly.id}/resolve`, {
      token: admin,
      body: { note: 'Re-routed on purpose' },
    });
    assert.equal(resolved.status, 200, JSON.stringify(resolved.body));
    const state = await view(tag);
    assert.equal(state.item.status, 'ok');
    assert.deepEqual(state.open_anomalies, []);
  });
  await t.step(
    'an operator not assigned to the device can neither scan nor flag the item',
    async () => {
      const key = generateKeyPair();
      const res = await call('register-device', {
        token: admin,
        body: {
          name: `AN ${run} unassigned`,
          location: 'Anomaly bench unassigned',
          sequence_order: 1,
          public_key: key.publicKey,
        },
      });
      assert.equal(res.status, 201, JSON.stringify(res.body));
      const unassigned: Checkpoint = { key, id: res.body.device.id, order: 1 };
      const item = await newItem('unassigned');

      // A forgery is refused before it can be logged as a signature_mismatch.
      const forged = await sign(unassigned, item.tag_id, generateKeyPair());
      expectError(
        await call('scan', { token: operator, body: scanBody(forged) }),
        403,
        'scan_not_permitted',
      );
      // So is a correctly signed scan: the operator doesn't hold this device.
      const genuine = await sign(unassigned, item.tag_id);
      expectError(
        await call('scan', { token: operator, body: scanBody(genuine) }),
        403,
        'scan_not_permitted',
      );

      const state = await view(item.tag_id);
      assert.equal(state.item.status, 'ok');
      assert.equal(state.item.current_seq, 0);
      assert.deepEqual(state.open_anomalies, []);
    },
  );
});
