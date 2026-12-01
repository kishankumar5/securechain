// Every simulator command against the local stack (npm run db:start), with a
// throwaway keystore and a 1-second leg time so it runs quickly.

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { randomNonce } from '@securechain/core';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { attack, ATTACKS } from '../../src/commands/attack.ts';
import { journey } from '../../src/commands/journey.ts';
import { load } from '../../src/commands/load.ts';
import { setup } from '../../src/commands/setup.ts';
import { loadConfig, type SimConfig } from '../../src/config.ts';
import { routeContext, SetupNeeded } from '../../src/context.ts';
import { fetchRecord, verifyRecord } from '../../src/ledger.ts';
import { silentLog } from '../../src/output.ts';

const run = randomNonce().slice(0, 6).toUpperCase();
let dir: string;
let cfg: SimConfig;

beforeAll(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'securechain-sim-'));
  cfg = loadConfig({ keystoreDir: path.join(dir, 'keys') });
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('simulator against the local stack', () => {
  it('asks for setup before anything else', async () => {
    await expect(routeContext(cfg, silentLog)).rejects.toBeInstanceOf(SetupNeeded);
  });

  it('sets up a route, and reuses it while it still works', async () => {
    const first = await setup(cfg, { count: 4, legSeconds: 1, log: silentLog });
    expect(first.reused).toBe(false);
    expect(first.devices.map((d) => d.sequence_order)).toEqual([1, 2, 3, 4]);
    const again = await setup(cfg, { count: 4, legSeconds: 1, log: silentLog });
    expect(again.reused).toBe(true);
    expect(again.devices.map((d) => d.id)).toEqual(first.devices.map((d) => d.id));
  });

  it('runs a legitimate journey with no anomalies', async () => {
    const tag = `SIM-${run}-JOURNEY`;
    const result = await journey(cfg, tag, { minDelay: 1.1, maxDelay: 1.3, log: silentLog });
    expect(result).toMatchObject({ recorded: 4, anomalies: [], chainOk: true, passed: true });
    const record = await fetchRecord(cfg, tag);
    expect(record.item.status).toBe('ok');
    expect(verifyRecord(record).ok).toBe(true);
  });

  it.each(ATTACKS)('catches the %s attack', async (type) => {
    const result = await attack(cfg, `SIM-${run}-${type.toUpperCase()}`, type, { log: silentLog });
    expect(result.checks.filter((c) => !c.ok)).toEqual([]);
    expect(result.passed).toBe(true);
  });

  it('keeps every chain fork-free under concurrent scans', async () => {
    const report = await load(cfg, { devices: 12, items: 3, log: silentLog });
    expect(report.accepted).toBe(36);
    expect(report.errors).toEqual({});
    expect(report.forks).toBe(0);
    expect(report.chains.every((c) => c.verified && c.entries === 12)).toBe(true);
    expect(report.passed).toBe(true);
  });
});
