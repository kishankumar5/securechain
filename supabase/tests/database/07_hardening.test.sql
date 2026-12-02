-- Phase 7 hardening: derived item status, no direct service_role writes, no
-- default EXECUTE on new functions, and fixed device provenance.
begin;
create extension if not exists pgtap with schema extensions;
select plan(21);

\ir fixtures.psql

-- items.status ---------------------------------------------------------------

select ok(not has_column_privilege('authenticated', 'public.items', 'status', 'UPDATE'),
  'no API role can set items.status');
select ok(has_column_privilege('authenticated', 'public.items', 'description', 'UPDATE'),
  'admins can still edit an item''s description (RLS limits it to admins)');

select pg_temp.login('admin');
select throws_ok(
  $$ update public.items set status = 'flagged' where id = pg_temp.fx('item1') $$,
  '42501', null, 'an admin cannot set items.status directly');
select lives_ok(
  $$ update public.items set description = 'Edited' where id = pg_temp.fx('item1') $$,
  'an admin can edit the description');
reset role;

-- service_role ---------------------------------------------------------------

select ok(
  not bool_or(has_table_privilege('service_role', 'public.' || t, p)),
  'service_role has no INSERT, UPDATE or DELETE on profiles, devices, assignments, items, anomalies')
from unnest(array['profiles', 'devices', 'device_assignments', 'items', 'anomalies']) as t,
     unnest(array['INSERT', 'UPDATE', 'DELETE']) as p;
select ok(
  not bool_or(has_any_column_privilege('service_role', 'public.' || t, 'UPDATE')),
  'service_role has no column-level UPDATE on items or anomalies either')
from unnest(array['items', 'anomalies']) as t;
select ok(
  bool_and(has_table_privilege('service_role', 'public.' || t, 'SELECT')),
  'service_role still reads every table')
from unnest(array['profiles', 'devices', 'device_assignments', 'items', 'ledger_entries',
                  'ledger_entry_operators', 'anomalies', 'checkpoint_transit_times']) as t;
select ok(
  has_function_privilege('service_role',
    'public.append_ledger_entry(uuid, uuid, uuid, integer, text, jsonb, text)', 'EXECUTE')
  and has_function_privilege('service_role', 'public.record_anomalies(jsonb)', 'EXECUTE'),
  'service_role still runs append_ledger_entry and record_anomalies');

-- Default privileges -----------------------------------------------------------

create function public.hardening_probe() returns integer language sql as $$ select 1 $$;
select ok(not has_function_privilege('anon', 'public.hardening_probe()', 'EXECUTE'),
  'a newly created function is not executable by anon');
select ok(not has_function_privilege('authenticated', 'public.hardening_probe()', 'EXECUTE'),
  'nor by authenticated');
create function private.hardening_probe() returns integer language sql as $$ select 1 $$;
select ok(not has_function_privilege('anon', 'private.hardening_probe()', 'EXECUTE'),
  'the same holds outside public');

-- Device provenance -------------------------------------------------------------

select pg_temp.append('item1', 'dev1', 'op', 1, pg_temp.head('item1'), 'a1');

select pg_temp.login('admin');
select throws_ok(
  $$ update public.devices set location = 'Somewhere else' where id = pg_temp.fx('dev1') $$,
  'SC405', null, 'a device with recorded scans cannot change location');
select throws_ok(
  $$ update public.devices set lat_e6 = 1, lon_e6 = 1 where id = pg_temp.fx('dev1') $$,
  'SC405', null, 'nor coordinates');
select throws_ok(
  $$ update public.devices set sequence_order = 9 where id = pg_temp.fx('dev1') $$,
  'SC405', null, 'nor route position');
select lives_ok(
  $$ update public.devices set name = 'Renamed scanner' where id = pg_temp.fx('dev1') $$,
  'its display name can still change');
select lives_ok(
  $$ update public.devices set location = 'Moved before use', sequence_order = 7
     where id = pg_temp.fx('dev2') $$,
  'a device with no scans can still be edited');

-- Revocation sorts after every scan that committed before it, at the
-- millisecond precision the verifier compares (this transaction started
-- before the scan above, so now() would have been earlier).
update public.devices set status = 'revoked' where id = pg_temp.fx('dev1');
reset role;
select ok(
  (select date_trunc('milliseconds', d.revoked_at) > max(e.created_at)
     from public.devices d join public.ledger_entries e on e.device_id = d.id
    where d.id = pg_temp.fx('dev1') group by d.revoked_at),
  'revoked_at is later than the device''s last scan, in whole milliseconds');
select ok(
  (select revoked_at > now() from public.devices where id = pg_temp.fx('dev1')),
  'revoked_at is not the transaction start time');

-- Status sync recomputes from open anomalies ------------------------------------

insert into public.anomalies (item_id, rule, severity, details)
values (pg_temp.fx('item2'), 'test_a', 'low', '{}'), (pg_temp.fx('item2'), 'test_b', 'low', '{}');
select is((select status::text from public.items where id = pg_temp.fx('item2')), 'flagged',
  'an anomaly flags the item');

select pg_temp.login('admin');
update public.anomalies set status = 'resolved'
  where item_id = pg_temp.fx('item2') and rule = 'test_a';
reset role;
select is((select status::text from public.items where id = pg_temp.fx('item2')), 'flagged',
  'resolving one of two open anomalies keeps it flagged');

select pg_temp.login('admin');
update public.anomalies set status = 'resolved'
  where item_id = pg_temp.fx('item2') and rule = 'test_b';
reset role;
select is((select status::text from public.items where id = pg_temp.fx('item2')), 'ok',
  'resolving the last one clears the flag');

select * from finish();
rollback;
