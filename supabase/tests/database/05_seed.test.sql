-- The local seed: 1 admin, 1 operator, 4 checkpoints in route order, 2 items.
begin;
create extension if not exists pgtap with schema extensions;
select plan(6);

select is(
  (select array_agg(p.role::text order by u.email) from auth.users u join public.profiles p on p.id = u.id
   where u.email in ('admin@example.com', 'operator@example.com')),
  array['admin', 'operator'],
  'seed has one admin and one operator'
);

select is(
  (select array_agg(sequence_order order by sequence_order) from public.devices
   where id::text like 'd0000000-%'),
  array[1, 2, 3, 4],
  'seed has four checkpoints in route order'
);

select ok(
  (select bool_and(status = 'active' and octet_length(public_key) = 32) from public.devices
   where id::text like 'd0000000-%'),
  'seed checkpoints are active with 32-byte public keys'
);

select is(
  -- Only the seed devices: other suites register and assign devices of their own.
  (select count(*) from public.device_assignments
   where operator_id = 'a0000000-0000-4000-8000-000000000002'
     and device_id::text like 'd0000000-%'),
  4::bigint,
  'the seed operator is assigned to all four checkpoints'
);

select is(
  (select array_agg(tag_id order by tag_id) from public.items where id::text like 'e0000000-%'),
  array['TAG-0001', 'TAG-0002'],
  'seed has two items'
);

select ok(
  (select bool_and(current_seq = 0 and current_head_hash = genesis_hash
                   and genesis_hash = private.genesis_hash(id, tag_id))
   from public.items where id::text like 'e0000000-%'),
  'seed items start with empty chains at their genesis hash'
);

select * from finish();
rollback;
