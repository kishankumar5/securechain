import { generateKeyPair, genesisHash } from '@securechain/core';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { resolveConfig } from '../src/config.ts';
import { isTransientFailure, submitScan } from '../src/ledger.ts';

describe('isTransientFailure', () => {
  it('retries gateway and resource-limit statuses whatever the body', () => {
    for (const status of [502, 503, 504, 546]) {
      expect(isTransientFailure({ status, body: null }), String(status)).toBe(true);
    }
  });

  it('retries a 5xx from the platform, which lacks the function error shape', () => {
    // The local edge runtime's answer when a request reaches a retired worker.
    expect(
      isTransientFailure({ status: 500, body: { code: 'WORKER_ERROR', message: 'retired' } }),
    ).toBe(true);
    expect(isTransientFailure({ status: 500, body: 'Internal Server Error' })).toBe(true);
  });

  it('does not retry the scan function’s own answers', () => {
    const own = (status: number, code: string) => ({
      status,
      body: { error: { code, message: '' } },
    });
    expect(isTransientFailure(own(500, 'internal_error'))).toBe(false);
    expect(isTransientFailure(own(409, 'stale_head'))).toBe(false);
    expect(isTransientFailure(own(422, 'invalid_signature'))).toBe(false);
    expect(isTransientFailure({ status: 201, body: { entry: {} } })).toBe(false);
  });
});

describe('submitScan resends the identical body after a platform failure', () => {
  const cfg = resolveConfig(
    { SUPABASE_URL: 'http://127.0.0.1:54321', SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_test' },
    null,
  );
  const item = '30000000-0000-4000-8000-0000000000ee';
  const device = {
    id: 'b0000000-0000-4000-8000-0000000000ee',
    name: 'Test',
    location: 'Bench',
    sequence_order: 1,
    lat_e6: null,
    lon_e6: null,
    public_key: '',
  };
  const head = { itemId: item, tagId: 'TAG-RETRY', seq: 0, hash: genesisHash(item, 'TAG-RETRY') };
  const respond = (status: number, body: unknown) =>
    new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });

  afterEach(() => vi.unstubAllGlobals());

  it('recovers from a retired worker without signing a second scan', async () => {
    const bodies: string[] = [];
    const answers = [
      respond(500, { code: 'WORKER_ERROR', message: 'worker already retired' }),
      respond(201, { entry: { seq: 1 } }),
    ];
    vi.stubGlobal('fetch', async (_url: string, init: RequestInit) => {
      bodies.push(String(init.body));
      return answers.shift()!;
    });
    const res = await submitScan(cfg, 'token', device, generateKeyPair().secretKey, 'TAG-RETRY', {
      head,
    });
    expect(res.status).toBe(201);
    expect(res.transientRetries).toBe(1);
    expect(bodies).toHaveLength(2);
    expect(bodies[1]).toBe(bodies[0]); // same nonce, same signature: a replay if the first one landed
  });

  it('does not retry the function’s own internal error', async () => {
    let calls = 0;
    vi.stubGlobal('fetch', async () => {
      calls++;
      return respond(500, { error: { code: 'internal_error', message: 'boom' } });
    });
    const res = await submitScan(cfg, 'token', device, generateKeyPair().secretKey, 'TAG-RETRY', {
      head,
    });
    expect(res.status).toBe(500);
    expect(calls).toBe(1);
  });
});
