// Reading an item's ledger in full. PostgREST caps every response at
// max_rows (1000 in config.toml), so a single select would silently cut long
// chains short, which looks exactly like a truncated chain. This pages by seq
// until it has everything.

import { ENTRY_COLUMNS, type EntryRow, must } from './rows.ts';

/**
 * Anything with supabase-js's from(): the service client, or a fake in tests.
 * (Typing the builder chain structurally trips TypeScript's instantiation depth.)
 */
// deno-lint-ignore no-explicit-any
export type EntrySource = { from(table: 'ledger_entries'): any };

const PAGE_SIZE = 1000;

/**
 * Entries of an item in seq order, optionally only up to `upToSeq`, and at
 * most `max` of them (returns max + 1 rows if there are more, so callers can tell).
 */
export async function fetchEntries(
  db: EntrySource,
  itemId: string,
  options: { upToSeq?: number; max?: number } = {},
): Promise<EntryRow[]> {
  const max = options.max ?? Number.POSITIVE_INFINITY;
  const entries: EntryRow[] = [];
  let after = 0;
  while (entries.length <= max) {
    let query = db
      .from('ledger_entries')
      .select(ENTRY_COLUMNS)
      .eq('item_id', itemId)
      .gt('seq', after);
    if (options.upToSeq !== undefined) query = query.lte('seq', options.upToSeq);
    const page = must<EntryRow[]>(await query.order('seq').limit(PAGE_SIZE), 'chain lookup');
    if (page.length === 0) break;
    entries.push(...page);
    after = page.at(-1)!.seq;
    if (options.upToSeq !== undefined && after >= options.upToSeq) break;
  }
  return entries.length > max ? entries.slice(0, max + 1) : entries;
}
