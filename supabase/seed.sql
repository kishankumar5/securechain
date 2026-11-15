-- Local development seed. Applied by `supabase db reset` on the local stack
-- only; never push it to a hosted project.
--
-- Sign-in (local stack only):
--   admin@example.com     / local-dev-admin
--   operator@example.com  / local-dev-operator
--
-- Device public keys below belong to keypairs whose private keys live only in
-- the gitignored simulator keystore (tools/simulator/.keys/) on the machine
-- that generated them. On a fresh clone, register new devices instead.

-- ---------------------------------------------------------------------------
-- Users (profiles are created by the signup trigger, defaulting to operator)
-- ---------------------------------------------------------------------------

insert into auth.users (
  instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
  raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
  confirmation_token, email_change, email_change_token_new, recovery_token
) values
  (
    '00000000-0000-0000-0000-000000000000', 'a0000000-0000-4000-8000-000000000001',
    'authenticated', 'authenticated', 'admin@example.com',
    extensions.crypt('local-dev-admin', extensions.gen_salt('bf')), now(),
    '{"provider":"email","providers":["email"]}', '{}', now(), now(), '', '', '', ''
  ),
  (
    '00000000-0000-0000-0000-000000000000', 'a0000000-0000-4000-8000-000000000002',
    'authenticated', 'authenticated', 'operator@example.com',
    extensions.crypt('local-dev-operator', extensions.gen_salt('bf')), now(),
    '{"provider":"email","providers":["email"]}', '{}', now(), now(), '', '', '', ''
  );

insert into auth.identities (
  id, user_id, provider_id, provider, identity_data, last_sign_in_at, created_at, updated_at
) values
  (
    gen_random_uuid(), 'a0000000-0000-4000-8000-000000000001', 'a0000000-0000-4000-8000-000000000001',
    'email',
    '{"sub":"a0000000-0000-4000-8000-000000000001","email":"admin@example.com","email_verified":true}',
    now(), now(), now()
  ),
  (
    gen_random_uuid(), 'a0000000-0000-4000-8000-000000000002', 'a0000000-0000-4000-8000-000000000002',
    'email',
    '{"sub":"a0000000-0000-4000-8000-000000000002","email":"operator@example.com","email_verified":true}',
    now(), now(), now()
  );

update public.profiles set role = 'admin', display_name = 'Local Admin'
  where id = 'a0000000-0000-4000-8000-000000000001';
update public.profiles set display_name = 'Local Operator'
  where id = 'a0000000-0000-4000-8000-000000000002';

-- ---------------------------------------------------------------------------
-- Checkpoints, in route order
-- ---------------------------------------------------------------------------

insert into public.devices (id, name, location, lat_e6, lon_e6, sequence_order, public_key) values
  (
    'd0000000-0000-4000-8000-000000000001', 'Factory outbound scanner', 'Shenzhen, CN',
    22543096, 114057865, 1,
    '\x0bd470d8b4d672d4c8c9253e5c389a7da21e604b95cde02081846e2d624c6f03'
  ),
  (
    'd0000000-0000-4000-8000-000000000002', 'Port intake scanner', 'Port of Long Beach, CA, US',
    33754185, -118216458, 2,
    '\x785f5c582e9da6758f1ebd93aa11eb380249cda27c0977d09b4a0f47083ad129'
  ),
  (
    'd0000000-0000-4000-8000-000000000003', 'Distribution center scanner', 'Reno, NV, US',
    39529633, -119813803, 3,
    '\xdb593ff47eeac6290d31ab15bee99ee5a63b2ed340d56c1615660c6950d2c1eb'
  ),
  (
    'd0000000-0000-4000-8000-000000000004', 'Retail receiving scanner', 'Boston, MA, US',
    42360082, -71058880, 4,
    '\xcb8465cbe3d870cb1837ac666a6183c65781b8aac6f7987e28f6336760fc9d16'
  );

-- The operator may scan at every checkpoint.
insert into public.device_assignments (device_id, operator_id)
select id, 'a0000000-0000-4000-8000-000000000002' from public.devices;

-- ---------------------------------------------------------------------------
-- Items (genesis_hash and current_head_hash are computed by trigger)
-- ---------------------------------------------------------------------------

insert into public.items (id, tag_id, description) values
  ('e0000000-0000-4000-8000-000000000001', 'TAG-0001', 'Wireless earbuds, batch A'),
  ('e0000000-0000-4000-8000-000000000002', 'TAG-0002', 'Smartwatch, batch B');
