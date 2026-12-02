-- Row-Level Security, exercised as each real API role.
begin;
create extension if not exists pgtap with schema extensions;
\ir fixtures.psql
select plan(44);

-- Setup as postgres: one ledger entry by op, one open anomaly.
select pg_temp.append('item1', 'dev1', 'op', 1, pg_temp.head('item1'), '0a');
insert into public.anomalies (item_id, rule) values (pg_temp.fx('item1'), 'fixture_rule');

-- ---------------------------------------------------------------------------
-- anon: verification data only
-- ---------------------------------------------------------------------------

set local role anon;
set local request.jwt.claims to '';

select ok(exists(select 1 from public.items where id = pg_temp.fx('item1')), 'anon reads items');
select ok(exists(select 1 from public.ledger_entries where item_id = pg_temp.fx('item1')), 'anon reads ledger entries');
select ok(exists(select 1 from public.devices where id = pg_temp.fx('dev1')), 'anon reads device public keys');
select throws_ok($$ select * from public.profiles $$, '42501', null, 'anon cannot read profiles');
select throws_ok($$ select * from public.ledger_entry_operators $$, '42501', null,
  'anon cannot see who submitted entries');
select throws_ok($$ select * from public.anomalies $$, '42501', null, 'anon cannot read anomalies');
select throws_ok($$ select * from public.device_assignments $$, '42501', null, 'anon cannot read assignments');
select throws_ok($$ insert into public.items (tag_id, description) values ('ANON-1', 'x') $$, '42501', null,
  'anon cannot register items');
select throws_ok($$ select pg_temp.append('item1', 'dev2', 'op', 2, pg_temp.head('item1'), '0b') $$, '42501', null,
  'anon cannot call append_ledger_entry');

reset role;

-- ---------------------------------------------------------------------------
-- operator
-- ---------------------------------------------------------------------------

select pg_temp.login('op');

select is((select count(*) from public.profiles), 1::bigint, 'operator sees only their own profile');
select is((select count(*) from public.device_assignments), 4::bigint, 'operator sees only their own assignments');
select ok(exists(select 1 from public.ledger_entry_operators where operator_id = pg_temp.fx('op')),
  'operator sees their own submissions');
select is((select count(*) from public.anomalies), 0::bigint, 'operator sees no anomalies');
select throws_ok($$ insert into public.devices (name, location, sequence_order, public_key)
                    values ('Rogue', 'Nowhere', 1, decode(repeat('99', 32), 'hex')) $$,
  '42501', null, 'operator cannot register devices');
select throws_ok($$ insert into public.items (tag_id, description) values ('OP-1', 'x') $$,
  '42501', null, 'operator cannot register items');
select throws_ok($$ update public.profiles set role = 'admin' where id = pg_temp.fx('op') $$,
  'SC405', null, 'operator cannot promote themselves');
select lives_ok($$ update public.profiles set display_name = 'Op One' where id = pg_temp.fx('op') $$,
  'operator can set their own display name');
select lives_ok($$ update public.devices set name = 'Hijacked' where id = pg_temp.fx('dev1') $$,
  'operator device update runs but matches no rows');
select lives_ok($$ update public.anomalies set status = 'resolved' $$,
  'operator anomaly update runs but matches no rows');
select throws_ok($$ select pg_temp.append('item1', 'dev2', 'op', 2, pg_temp.head('item1'), '0b') $$,
  '42501', null, 'operator cannot call append_ledger_entry directly');
select throws_ok($$ insert into public.ledger_entries (item_id, seq, device_id, payload, signature, prev_hash,
                      entry_hash, created_at, scan_window)
                    values (pg_temp.fx('item1'), 2, pg_temp.fx('dev2'), '{}', decode(repeat('0c', 64), 'hex'),
                      decode(pg_temp.head('item1'), 'hex'), decode(repeat('0c', 32), 'hex'), now(),
                      tstzrange(now(), now() + interval '1 minute')) $$,
  '42501', null, 'operator cannot insert ledger rows directly');

reset role;

select is((select name from public.devices where id = pg_temp.fx('dev1')), 'Fixture dev1',
  'the operator''s device update changed nothing');
select is((select status from public.anomalies where rule = 'fixture_rule'), 'open'::public.anomaly_status,
  'the operator''s anomaly update changed nothing');

-- ---------------------------------------------------------------------------
-- a second operator sees nothing of the first operator's activity
-- ---------------------------------------------------------------------------

select pg_temp.login('op2');
select is((select count(*) from public.ledger_entry_operators), 0::bigint,
  'op2 cannot see op''s submissions');
select is((select count(*) from public.device_assignments), 1::bigint, 'op2 sees only their own assignment');
reset role;

-- ---------------------------------------------------------------------------
-- admin
-- ---------------------------------------------------------------------------

select pg_temp.login('admin');

select ok(exists(select 1 from public.profiles where id = pg_temp.fx('op')), 'admin reads other profiles');
select ok(exists(select 1 from public.ledger_entry_operators where operator_id = pg_temp.fx('op')),
  'admin sees who submitted entries');
select ok(exists(select 1 from public.anomalies where rule = 'fixture_rule'), 'admin reads anomalies');
select lives_ok($$ insert into public.devices (id, name, location, sequence_order, public_key)
                   values ('20000000-0000-4000-8000-0000000000aa', 'New dock', 'Dock 9', 5,
                           decode(repeat('aa', 32), 'hex')) $$,
  'admin registers a device');
select lives_ok($$ insert into public.items (id, tag_id, description)
                   values ('30000000-0000-4000-8000-0000000000aa', 'ADMIN-1', 'Admin item') $$,
  'admin registers an item');
select ok((select current_seq = 0 and current_head_hash = genesis_hash from public.items
           where id = '30000000-0000-4000-8000-0000000000aa'),
  'an admin-registered item starts at its genesis hash');
select lives_ok($$ insert into public.device_assignments (device_id, operator_id)
                   values ('20000000-0000-4000-8000-0000000000aa', pg_temp.fx('op2')) $$,
  'admin assigns a device to an operator');
select lives_ok($$ update public.devices set status = 'revoked' where id = '20000000-0000-4000-8000-0000000000aa' $$,
  'admin revokes a device');
select lives_ok($$ update public.anomalies set status = 'resolved', resolution_note = 'Checked'
                   where rule = 'fixture_rule' $$,
  'admin resolves an anomaly');
select is((select resolved_by from public.anomalies where rule = 'fixture_rule'), pg_temp.fx('admin'),
  'resolving records the admin');
select throws_ok($$ update public.anomalies set rule = 'renamed' $$, '42501', null,
  'admin cannot rewrite an anomaly''s rule');
select throws_ok($$ update public.profiles set role = 'operator' where id = pg_temp.fx('admin') $$,
  'SC405', null, 'admin cannot change their own role');
select lives_ok($$ update public.profiles set role = 'admin' where id = pg_temp.fx('op2') $$,
  'admin can change another user''s role');
select throws_ok($$ update public.items set current_head_hash = genesis_hash $$, '42501', null,
  'admin cannot move an item head');
select throws_ok($$ select pg_temp.append('item1', 'dev2', 'op', 2, pg_temp.head('item1'), '0b') $$,
  '42501', null, 'admin cannot call append_ledger_entry');

reset role;

-- ---------------------------------------------------------------------------
-- service_role (Edge Functions)
-- ---------------------------------------------------------------------------

set local role service_role;

select throws_ok($$ insert into public.ledger_entries (item_id, seq, device_id, payload, signature, prev_hash,
                      entry_hash, created_at, scan_window)
                    values (pg_temp.fx('item1'), 2, pg_temp.fx('dev2'), '{}', decode(repeat('0c', 64), 'hex'),
                      decode(pg_temp.head('item1'), 'hex'), decode(repeat('0c', 32), 'hex'), now(),
                      tstzrange(now(), now() + interval '1 minute')) $$,
  '42501', null, 'service_role cannot insert ledger rows directly');
select lives_ok($$ select pg_temp.append('item1', 'dev2', 'op', 2, pg_temp.head('item1'), '0b') $$,
  'service_role appends through append_ledger_entry');
select throws_ok($$ update public.items set current_head_hash = genesis_hash where id = pg_temp.fx('item1') $$,
  '42501', null, 'service_role cannot move an item head directly');
select throws_ok($$ update public.items set status = 'flagged' where id = pg_temp.fx('item1') $$,
  '42501', null, 'service_role cannot set items.status directly (only open anomalies flag an item)');

reset role;

select * from finish();
rollback;
