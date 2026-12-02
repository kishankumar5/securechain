// prune: remove key files for devices this server no longer knows (after a
// database reset, most simulator keys point at nothing). Lists them unless
// --yes is given. Keys of devices that still exist, revoked or not, are kept.

import type { SimConfig } from '../config.ts';
import { expectStatus, rest } from '../http.ts';
import { Keystore } from '../keystore.ts';
import { color, consoleLog, heading, type Log } from '../output.ts';

export async function prune(
  cfg: SimConfig,
  options: { yes?: boolean; log?: Log } = {},
): Promise<{ orphaned: string[]; deleted: number }> {
  const log = options.log ?? consoleLog;
  const keystore = new Keystore(cfg.keystoreDir);
  const ids = keystore.listKeyIds();
  const known = new Set<string>();
  for (let i = 0; i < ids.length; i += 100) {
    const batch = ids.slice(i, i + 100);
    const res = expectStatus(
      await rest(cfg, `/devices?id=in.(${batch.join(',')})&select=id`),
      200,
      'look up devices',
    );
    for (const row of res.body as { id: string }[]) known.add(row.id);
  }
  const orphaned = ids.filter((id) => !known.has(id));

  heading(
    log,
    `${ids.length} key files; ${orphaned.length} belong to devices ${cfg.url} doesn't have`,
  );
  if (orphaned.length === 0) return { orphaned, deleted: 0 };
  if (!options.yes) {
    log(color.dim(`  Run with --yes to delete them from ${keystore.dir}.`));
    return { orphaned, deleted: 0 };
  }
  for (const id of orphaned) keystore.deleteKey(id);

  // Drop them from the index too.
  const index = keystore.readIndex();
  if (index) {
    const keep = <T extends { id: string }>(devices: T[]) =>
      devices.filter((d) => !orphaned.includes(d.id));
    keystore.writeIndex({
      ...index,
      route: index.route && { ...index.route, devices: keep(index.route.devices) },
      load: index.load && { devices: keep(index.load.devices) },
    });
  }
  log(`  ${color.ok('✓')} deleted ${orphaned.length} key files`);
  return { orphaned, deleted: orphaned.length };
}
