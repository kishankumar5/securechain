// Direct database tampering for the tamper-db attack. LOCAL DATABASES ONLY.
//
// This plays an attacker with direct Postgres access (the table owner),
// bypassing the API entirely. The append-only trigger is switched off for one
// transaction, a ledger row is edited, and the trigger is switched back on.
// The point is to show that the chain itself exposes the edit.

import pg from 'pg';
import { isLocalUrl } from './config.ts';

export class TamperRefused extends Error {
  override name = 'TamperRefused';
}

/**
 * Refuses anything but a local database. The hostname alone isn't enough:
 * libpq-style connection strings can name another server in ?host= or
 * ?hostaddr=, and pg honours those over the URL's hostname.
 */
export function assertLocalDatabase(dbUrl: string): void {
  let url: URL;
  try {
    url = new URL(dbUrl);
  } catch {
    throw new TamperRefused('tamper-db needs a postgres:// connection URL.');
  }
  const redirected = ['host', 'hostaddr'].some((key) => url.searchParams.has(key));
  if (!['postgres:', 'postgresql:'].includes(url.protocol) || !isLocalUrl(dbUrl) || redirected) {
    throw new TamperRefused(
      'tamper-db only ever runs against a local database (127.0.0.1 or localhost).',
    );
  }
}

/** Backdates the payload timestamp of one ledger entry. */
export async function backdateEntry(
  dbUrl: string,
  itemId: string,
  seq: number,
  timestamp: string,
): Promise<void> {
  assertLocalDatabase(dbUrl);
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();
  try {
    await client.query('begin');
    await client.query(
      'alter table public.ledger_entries disable trigger ledger_entries_append_only',
    );
    const res = await client.query(
      `update public.ledger_entries
          set payload = jsonb_set(payload, '{timestamp}', to_jsonb($1::text))
        where item_id = $2 and seq = $3`,
      [timestamp, itemId, seq],
    );
    if (res.rowCount !== 1) throw new Error(`No ledger entry #${seq} for item ${itemId}.`);
    await client.query(
      'alter table public.ledger_entries enable trigger ledger_entries_append_only',
    );
    await client.query('commit');
  } catch (error) {
    await client.query('rollback').catch(() => undefined);
    throw error;
  } finally {
    await client.end();
  }
}
