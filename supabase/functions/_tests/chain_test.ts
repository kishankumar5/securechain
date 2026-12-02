// fetchEntries pages past PostgREST's row cap. A fake client stands in for
// supabase-js and caps every response at 3 rows, like max_rows would.
import assert from 'node:assert/strict';
import { fetchEntries } from '../_shared/chain.ts';
import type { EntryRow } from '../_shared/rows.ts';

function fakeDb(total: number, cap: number) {
  const rows = Array.from({ length: total }, (_, i) => ({ seq: i + 1 }) as EntryRow);
  let queries = 0;
  const db = {
    from: () => ({
      select: () => ({
        eq: () => {
          let gt = 0;
          let lte = Number.POSITIVE_INFINITY;
          const q = {
            gt: (_c: string, v: number) => ((gt = v), q),
            lte: (_c: string, v: number) => ((lte = v), q),
            order: () => q,
            limit: (n: number) => {
              queries++;
              const data = rows
                .filter((r) => r.seq > gt && r.seq <= lte)
                .slice(0, Math.min(n, cap));
              return Promise.resolve({ data, error: null });
            },
          };
          return q;
        },
      }),
    }),
  };
  return { db, queries: () => queries };
}

Deno.test('fetchEntries reads a whole chain past the server row cap', async () => {
  const { db, queries } = fakeDb(10, 3);
  const entries = await fetchEntries(db, 'item');
  assert.deepEqual(
    entries.map((e) => e.seq),
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
  );
  assert.equal(queries(), 5); // 4 pages, then an empty one
});

Deno.test('fetchEntries stops at upToSeq without an extra query', async () => {
  const { db, queries } = fakeDb(10, 3);
  const entries = await fetchEntries(db, 'item', { upToSeq: 6 });
  assert.deepEqual(
    entries.map((e) => e.seq),
    [1, 2, 3, 4, 5, 6],
  );
  assert.equal(queries(), 2);
});

Deno.test('fetchEntries returns max + 1 rows when there are more than max', async () => {
  const { db } = fakeDb(10, 3);
  assert.equal((await fetchEntries(db, 'item', { max: 4 })).length, 5);
  assert.equal((await fetchEntries(db, 'item', { max: 20 })).length, 10);
});
