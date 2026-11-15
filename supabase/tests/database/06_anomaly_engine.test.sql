-- Anomaly engine storage: record_anomalies, dedupe, item flagging, transit table.
begin;
create extension if not exists pgtap with schema extensions;
\ir fixtures.psql
select plan(21);

-- ---------------------------------------------------------------------------
-- record_anomalies and item status
-- ---------------------------------------------------------------------------

select is((select status from public.items where id = pg_temp.fx('item1')), 'ok'::public.item_status,
  'items start ok');

select is(
  (select count(*) from public.record_anomalies(jsonb_build_array(
    jsonb_build_object('item_id', pg_temp.fx('item1'), 'rule', 'skipped_checkpoint', 'severity', 'medium',
                       'details', jsonb_build_object('skipped_sequence_orders', jsonb_build_array(2)))
  ))),
  1::bigint, 'record_anomalies inserts a finding');
select is((select status from public.items where id = pg_temp.fx('item1')), 'flagged'::public.item_status,
  'any anomaly flags its item');

select lives_ok($$ select pg_temp.append('item1', 'dev1', 'op', 1, pg_temp.head('item1'), '01') $$,
  'a flagged item still accepts scans');

-- Deduped findings collapse into one open anomaly.
select public.record_anomalies(jsonb_build_array(
  jsonb_build_object('item_id', pg_temp.fx('item1'), 'rule', 'signature_mismatch', 'severity', 'high',
                     'details', jsonb_build_object('attempt', 1), 'dedupe_key', 'device:x')));
select public.record_anomalies(jsonb_build_array(
  jsonb_build_object('item_id', pg_temp.fx('item1'), 'rule', 'signature_mismatch', 'severity', 'high',
                     'details', jsonb_build_object('attempt', 2), 'dedupe_key', 'device:x')));
select is((select count(*) from public.anomalies where item_id = pg_temp.fx('item1') and rule = 'signature_mismatch'),
  1::bigint, 'repeats with the same dedupe key share one open anomaly');
select is((select occurrences from public.anomalies where item_id = pg_temp.fx('item1') and rule = 'signature_mismatch'),
  2, 'and count their occurrences');
select is((select details ->> 'attempt' from public.anomalies where item_id = pg_temp.fx('item1') and rule = 'signature_mismatch'),
  '2', 'and keep the latest details');

select public.record_anomalies(jsonb_build_array(
  jsonb_build_object('item_id', pg_temp.fx('item1'), 'rule', 'signature_mismatch', 'severity', 'high',
                     'details', '{}'::jsonb, 'dedupe_key', 'device:y')));
select is((select count(*) from public.anomalies where item_id = pg_temp.fx('item1') and rule = 'signature_mismatch'),
  2::bigint, 'a different dedupe key opens a separate anomaly');

-- Resolving: the item stays flagged until its last open anomaly is resolved.
update public.anomalies set status = 'resolved' where item_id = pg_temp.fx('item1') and rule = 'skipped_checkpoint';
select is((select status from public.items where id = pg_temp.fx('item1')), 'flagged'::public.item_status,
  'the item stays flagged while other anomalies are open');
update public.anomalies set status = 'resolved' where item_id = pg_temp.fx('item1') and status = 'open';
select is((select status from public.items where id = pg_temp.fx('item1')), 'ok'::public.item_status,
  'resolving the last open anomaly returns the item to ok');

-- After resolution, the same dedupe key opens a fresh anomaly.
select public.record_anomalies(jsonb_build_array(
  jsonb_build_object('item_id', pg_temp.fx('item1'), 'rule', 'signature_mismatch', 'severity', 'high',
                     'details', '{}'::jsonb, 'dedupe_key', 'device:x')));
select is((select count(*) from public.anomalies
           where item_id = pg_temp.fx('item1') and rule = 'signature_mismatch' and status = 'open'),
  1::bigint, 'a resolved anomaly is not reopened; a new one is created');

-- Direct inserts (any path) flag the item too.
insert into public.anomalies (item_id, rule) values (pg_temp.fx('item2'), 'manual_check');
select is((select status from public.items where id = pg_temp.fx('item2')), 'flagged'::public.item_status,
  'a direct insert flags the item');

select throws_ok($$ select public.record_anomalies('{}'::jsonb) $$, 'SC400', null,
  'record_anomalies wants an array');
select throws_ok($$ update public.anomalies set dedupe_key = 'other' where rule = 'manual_check' $$, 'SC405', null,
  'dedupe_key is immutable');

-- ---------------------------------------------------------------------------
-- Privileges
-- ---------------------------------------------------------------------------

select ok(has_function_privilege('service_role', 'public.record_anomalies(jsonb)', 'execute'),
  'service_role can record anomalies');
select ok(not has_function_privilege('authenticated', 'public.record_anomalies(jsonb)', 'execute')
          and not has_function_privilege('anon', 'public.record_anomalies(jsonb)', 'execute'),
  'API users cannot record anomalies');

-- checkpoint_transit_times: admin-managed
select pg_temp.login('admin');
select lives_ok($$ insert into public.checkpoint_transit_times (from_device_id, to_device_id, min_transit_seconds)
                   values (pg_temp.fx('dev1'), pg_temp.fx('dev2'), 3600) $$,
  'admins configure transit times');
select throws_ok($$ insert into public.checkpoint_transit_times (from_device_id, to_device_id, min_transit_seconds)
                    values (pg_temp.fx('dev1'), pg_temp.fx('dev1'), 10) $$,
  '23514', null, 'a checkpoint cannot be paired with itself');
reset role;

select pg_temp.login('op');
select is((select count(*) from public.checkpoint_transit_times), 0::bigint, 'operators cannot read transit times');
select throws_ok($$ insert into public.checkpoint_transit_times (from_device_id, to_device_id, min_transit_seconds)
                    values (pg_temp.fx('dev2'), pg_temp.fx('dev3'), 1) $$,
  '42501', null, 'operators cannot configure transit times');
reset role;

set local role anon;
select throws_ok($$ select * from public.checkpoint_transit_times $$, '42501', null,
  'anon cannot read transit times');
reset role;

select * from finish();
rollback;
