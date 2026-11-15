-- append_ledger_entry and the append-only / immutability guards.
begin;
create extension if not exists pgtap with schema extensions;
\ir fixtures.psql
select plan(49);

-- ---------------------------------------------------------------------------
-- Happy path: a chain of three scans along the route
-- ---------------------------------------------------------------------------

select is(pg_temp.head('item1'),
  (select encode(genesis_hash, 'hex') from public.items where id = pg_temp.fx('item1')),
  'a new item''s head is its genesis hash');

select lives_ok($$ select pg_temp.append('item1', 'dev1', 'op', 1, pg_temp.head('item1'), '01') $$,
  'operator appends seq 1 from an assigned device');
select is((select current_seq from public.items where id = pg_temp.fx('item1')), 1,
  'head seq advanced to 1');
select is((select encode(prev_hash, 'hex') from public.ledger_entries
           where item_id = pg_temp.fx('item1') and seq = 1),
  (select encode(genesis_hash, 'hex') from public.items where id = pg_temp.fx('item1')),
  'seq 1 links to the genesis hash');
select is(pg_temp.head('item1'), pg_temp.entry_hex('item1', 1), 'head moved to entry 1');
select ok((select entry_hash = private.entry_hash(
             private.signed_message(item_id, seq, prev_hash, device_id, payload), signature, created_at)
           from public.ledger_entries where item_id = pg_temp.fx('item1') and seq = 1),
  'stored entry_hash recomputes from the stored columns');
select is((select created_at from public.ledger_entries where item_id = pg_temp.fx('item1') and seq = 1),
  (select date_trunc('milliseconds', created_at) from public.ledger_entries
   where item_id = pg_temp.fx('item1') and seq = 1),
  'created_at is stored at millisecond precision');
select is((select o.operator_id from public.ledger_entry_operators o
           join public.ledger_entries e on e.id = o.entry_id
           where e.item_id = pg_temp.fx('item1') and e.seq = 1),
  pg_temp.fx('op'), 'the submitting operator is recorded privately');

select lives_ok($$ select pg_temp.append('item1', 'dev2', 'op', 2, pg_temp.head('item1'), '02') $$,
  'next checkpoint appends seq 2');
select is((select encode(prev_hash, 'hex') from public.ledger_entries
           where item_id = pg_temp.fx('item1') and seq = 2),
  pg_temp.entry_hex('item1', 1), 'seq 2 links to entry 1');

-- ---------------------------------------------------------------------------
-- Forks and stale heads
-- ---------------------------------------------------------------------------

select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 2, pg_temp.entry_hex('item1', 1), '03') $$,
  'SC409', null, 'a second seq 2 off entry 1 (a fork) is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3,
                     (select encode(genesis_hash, 'hex') from public.items where id = pg_temp.fx('item1')), '03') $$,
  'SC409', null, 'a correct seq with the wrong prev_hash is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 4, pg_temp.head('item1'), '03') $$,
  'SC409', null, 'skipping a seq is rejected');
select throws_ok($$
    insert into public.ledger_entries
      (item_id, seq, device_id, payload, signature, prev_hash, entry_hash, created_at, scan_window)
    select item_id, seq, pg_temp.fx('dev3'), payload, decode(repeat('ee', 64), 'hex'), prev_hash,
           decode(repeat('ee', 32), 'hex'), created_at + interval '1 hour',
           tstzrange(created_at + interval '1 hour', created_at + interval '61 minutes')
    from public.ledger_entries where item_id = pg_temp.fx('item1') and seq = 2
  $$, '23505', null, 'the schema itself rejects a fork when the function is bypassed');

-- ---------------------------------------------------------------------------
-- Duplicate scans (same item + device within 60 s of server time)
-- ---------------------------------------------------------------------------

select throws_ok($$ select pg_temp.append('item1', 'dev1', 'op', 3, pg_temp.head('item1'), '03') $$,
  'SCDUP', null, 'the same device scanning the same item within 60 s is rejected');
select lives_ok($$ select pg_temp.append('item2', 'dev1', 'op', 1, pg_temp.head('item2'), '21',
                    pg_temp.payload('item2', 'dev1') || '{"nonce":"0123456789abcdef0123456789abcdef"}') $$,
  'a scan with a given nonce appends');
select throws_ok($$ select pg_temp.append('item2', 'dev2', 'op', 2, pg_temp.head('item2'), '22',
                     pg_temp.payload('item2', 'dev2') || '{"nonce":"0123456789abcdef0123456789abcdef"}') $$,
  'SCDUP', null, 'reusing a nonce is rejected');

-- ---------------------------------------------------------------------------
-- Authorization
-- ---------------------------------------------------------------------------

select throws_ok($$ select pg_temp.append('item1', 'dev_op2', 'op', 3, pg_temp.head('item1'), '03') $$,
  'SC403', null, 'an operator cannot scan from a device they are not assigned to');
select throws_ok($$ select pg_temp.append('item1', 'dev_revoked', 'op', 3, pg_temp.head('item1'), '03') $$,
  'SC403', null, 'a revoked device cannot scan');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'admin', 3, pg_temp.head('item1'), '03') $$,
  'SC403', null, 'an admin cannot submit scans');
select throws_ok($$ select public.append_ledger_entry(gen_random_uuid(), pg_temp.fx('dev3'), pg_temp.fx('op'),
                     1, repeat('00', 32), pg_temp.payload('item1', 'dev3'), repeat('03', 64)) $$,
  'SC404', null, 'an unknown item is rejected');
select throws_ok($$ select public.append_ledger_entry(pg_temp.fx('item1'), d.id, pg_temp.fx('op'),
                     3, pg_temp.head('item1'),
                     pg_temp.payload('item1', 'dev3') || jsonb_build_object('device_id', d.id::text),
                     repeat('03', 64))
                   from (select gen_random_uuid() as id) d $$,
  'SC404', null, 'an unknown device is rejected');

-- ---------------------------------------------------------------------------
-- Input validation
-- ---------------------------------------------------------------------------

select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, upper(pg_temp.head('item1')), '03') $$,
  'SC400', null, 'uppercase hex is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '3') $$,
  'SC400', null, 'a short signature is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 0, pg_temp.head('item1'), '03') $$,
  'SC400', null, 'seq 0 is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '03',
                     pg_temp.payload('item1', 'dev3') - 'nonce') $$,
  'SC400', null, 'a payload missing a field is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '03',
                     pg_temp.payload('item1', 'dev3') || '{"note":"extra"}') $$,
  'SC400', null, 'a payload with an extra field is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '03',
                     pg_temp.payload('item1', 'dev3') || '{"tag_id":"FIXTURE-ITEM2"}') $$,
  'SC400', null, 'a payload naming another item''s tag is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '03',
                     pg_temp.payload('item1', 'dev3') || jsonb_build_object('device_id', pg_temp.fx('dev1')::text)) $$,
  'SC400', null, 'a payload naming a different device is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '03',
                     pg_temp.payload('item1', 'dev3') || '{"timestamp":"2026-02-30T00:00:00.000Z"}') $$,
  'SC400', null, 'an impossible timestamp is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '03',
                     pg_temp.payload('item1', 'dev3') || '{"timestamp":"2026-11-16T10:00:00Z"}') $$,
  'SC400', null, 'a timestamp without milliseconds is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '03',
                     pg_temp.payload('item1', 'dev3') || '{"timestamp":1794830400000}') $$,
  'SC400', null, 'a numeric timestamp is rejected');
select throws_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '03',
                     pg_temp.payload('item1', 'dev3') || '{"nonce":"ABCDEF0123456789ABCDEF0123456789"}') $$,
  'SC400', null, 'an uppercase nonce is rejected');

-- ---------------------------------------------------------------------------
-- Rejections never move the head; the chain stays gapless
-- ---------------------------------------------------------------------------

select is((select current_seq from public.items where id = pg_temp.fx('item1')), 2,
  'rejected scans did not move the head');
select lives_ok($$ select pg_temp.append('item1', 'dev3', 'op', 3, pg_temp.head('item1'), '03') $$,
  'a valid seq 3 still appends after all the rejections');
select is((select array_agg(seq order by seq) from public.ledger_entries where item_id = pg_temp.fx('item1')),
  array[1, 2, 3], 'seqs are gapless');

-- ---------------------------------------------------------------------------
-- Append-only
-- ---------------------------------------------------------------------------

select throws_ok($$ update public.ledger_entries set payload = '{}' where item_id = pg_temp.fx('item1') $$,
  'SC405', null, 'UPDATE on ledger_entries is rejected');
select throws_ok($$ delete from public.ledger_entries where item_id = pg_temp.fx('item1') $$,
  'SC405', null, 'DELETE on ledger_entries is rejected');
select throws_ok($$ truncate public.ledger_entries cascade $$,
  'SC405', null, 'TRUNCATE on ledger_entries is rejected');
select throws_ok($$ update public.ledger_entry_operators set operator_id = pg_temp.fx('op2') $$,
  'SC405', null, 'UPDATE on ledger_entry_operators is rejected');

-- ---------------------------------------------------------------------------
-- Items, devices, anomalies, profiles guards
-- ---------------------------------------------------------------------------

select throws_ok($$ update public.items set current_head_hash = genesis_hash where id = pg_temp.fx('item1') $$,
  'SC405', null, 'an item head cannot be moved outside append_ledger_entry');
select throws_ok($$ update public.items set tag_id = 'SWAPPED' where id = pg_temp.fx('item1') $$,
  'SC405', null, 'tag_id is immutable');
select lives_ok($$ update public.items set description = 'Renamed' where id = pg_temp.fx('item2') $$,
  'description can change');
select ok((select genesis_hash = private.genesis_hash(id, tag_id)
           from public.items where id = pg_temp.fx('item2')),
  'insert computes genesis_hash from id and tag_id');

select throws_ok($$ update public.devices set public_key = decode(repeat('00', 32), 'hex')
                    where id = pg_temp.fx('dev1') $$,
  'SC405', null, 'a device public key is immutable');
select ok((select revoked_at is not null from public.devices where id = pg_temp.fx('dev_revoked')),
  'revoking a device stamps revoked_at');
select throws_ok($$ update public.devices set status = 'active' where id = pg_temp.fx('dev_revoked') $$,
  'SC405', null, 'revocation is permanent');

insert into public.anomalies (item_id, rule, details)
values (pg_temp.fx('item1'), 'fixture_rule', '{"why":"test"}');
update public.anomalies set status = 'resolved' where rule = 'fixture_rule';
select throws_ok($$ update public.anomalies set status = 'open' where rule = 'fixture_rule' $$,
  'SC405', null, 'a resolved anomaly cannot be reopened');

select is((select role from public.profiles where id = pg_temp.fx('op2')), 'operator'::public.app_role,
  'the signup trigger creates profiles with the operator role');

select * from finish();
rollback;
