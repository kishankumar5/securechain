-- Structural guarantees: RLS everywhere, and no role can write the ledger directly.
begin;
create extension if not exists pgtap with schema extensions;
select plan(19);

select is(
  (select count(*) from pg_class c join pg_namespace n on n.oid = c.relnamespace
   where n.nspname = 'public' and c.relkind = 'r' and not c.relrowsecurity),
  0::bigint,
  'every table in public has RLS enabled'
);

-- Public verification data is readable without login; nothing else is.
select ok(has_table_privilege('anon', 'public.items', 'select'), 'anon can read items');
select ok(has_table_privilege('anon', 'public.ledger_entries', 'select'), 'anon can read ledger_entries');
select ok(has_table_privilege('anon', 'public.devices', 'select'), 'anon can read devices (public keys)');
select ok(not has_table_privilege('anon', 'public.profiles', 'select'), 'anon cannot read profiles');
select ok(not has_table_privilege('anon', 'public.device_assignments', 'select'), 'anon cannot read device_assignments');
select ok(not has_table_privilege('anon', 'public.ledger_entry_operators', 'select'), 'anon cannot read ledger_entry_operators');
select ok(not has_table_privilege('anon', 'public.anomalies', 'select'), 'anon cannot read anomalies');

-- Nobody writes the ledger directly, not even the service role.
select ok(not has_table_privilege(r, 'public.ledger_entries', 'insert, update, delete, truncate'),
          r || ' cannot write ledger_entries directly')
from unnest(array['anon', 'authenticated', 'service_role']) as r;
select ok(not has_table_privilege(r, 'public.ledger_entry_operators', 'insert, update, delete, truncate'),
          r || ' cannot write ledger_entry_operators directly')
from unnest(array['anon', 'authenticated', 'service_role']) as r;

-- Only the service role may call append_ledger_entry.
select ok(not has_function_privilege('anon',
  'public.append_ledger_entry(uuid, uuid, uuid, integer, text, jsonb, text)', 'execute'),
  'anon cannot call append_ledger_entry');
select ok(not has_function_privilege('authenticated',
  'public.append_ledger_entry(uuid, uuid, uuid, integer, text, jsonb, text)', 'execute'),
  'authenticated cannot call append_ledger_entry');
select ok(has_function_privilege('service_role',
  'public.append_ledger_entry(uuid, uuid, uuid, integer, text, jsonb, text)', 'execute'),
  'service_role can call append_ledger_entry');

-- Item heads can't be written through the API at all.
select ok(not has_column_privilege(r, 'public.items', 'current_head_hash', 'update'),
          r || ' cannot update items.current_head_hash')
from unnest(array['authenticated', 'service_role']) as r;

select * from finish();
rollback;
