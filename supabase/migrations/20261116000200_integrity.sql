-- Integrity layer: canonical encoding, hash functions, and triggers that make
-- the ledger append-only and protect immutable columns.
--
-- These SQL functions mirror packages/core byte for byte. Both are checked
-- against the same test vectors (docs/FORMATS.md).
--
-- Error codes raised here and in append_ledger_entry:
--   SC400 invalid input            SC403 not permitted
--   SC404 unknown item/device      SC405 forbidden modification
--   SC409 stale chain head         SCDUP duplicate scan within the window

-- ---------------------------------------------------------------------------
-- Canonical JSON (RFC 8785 / JCS) for the allowed subset:
--   * object keys are lower_snake_case ASCII (so byte order = UTF-16 order)
--   * numbers are safe integers only (no floats, no exponents)
--   * strings, booleans, null, arrays, and nested objects
-- Anything outside the subset raises SC400 instead of producing bytes that a
-- JavaScript JCS implementation might encode differently.
-- ---------------------------------------------------------------------------

-- STABLE rather than IMMUTABLE because to_json() is declared STABLE.
create function private.canonical_json(p_value jsonb)
returns text
language plpgsql
stable
strict
set search_path = ''
as $$
declare
  v_type text := jsonb_typeof(p_value);
  v_out text;
  v_key text;
  v_number text;
begin
  if v_type = 'object' then
    v_out := '';
    for v_key in
      select k from jsonb_object_keys(p_value) as k order by k collate "C"
    loop
      if v_key !~ '^[a-z][a-z0-9_]{0,63}$' then
        raise exception 'canonical JSON: key % is not lower_snake_case ASCII', to_json(v_key)::text
          using errcode = 'SC400';
      end if;
      v_out := v_out
        || case when v_out = '' then '' else ',' end
        || to_json(v_key)::text || ':' || private.canonical_json(p_value -> v_key);
    end loop;
    return '{' || v_out || '}';

  elsif v_type = 'array' then
    select coalesce(string_agg(private.canonical_json(e.value), ',' order by e.ord), '')
      into v_out
      from jsonb_array_elements(p_value) with ordinality as e(value, ord);
    return '[' || v_out || ']';

  elsif v_type = 'string' then
    -- Postgres escapes exactly what JCS escapes: quote, backslash, and
    -- control characters below U+0020 (short forms where they exist,
    -- otherwise lowercase \u00XX). Everything else is emitted as UTF-8.
    return to_json(p_value #>> '{}')::text;

  elsif v_type = 'number' then
    v_number := p_value::text;
    if v_number !~ '^(0|-?[1-9][0-9]{0,15})$' or abs(v_number::numeric) > 9007199254740991 then
      raise exception 'canonical JSON: only safe integers are allowed, got %', v_number
        using errcode = 'SC400';
    end if;
    return v_number;

  elsif v_type = 'boolean' then
    return p_value::text;

  else
    return 'null';
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- Hashes (see docs/FORMATS.md). Every input starts with a versioned
-- domain-separation tag followed by a 0x00 byte.
-- ---------------------------------------------------------------------------

-- genesis_hash = SHA-256("securechain/v1/genesis" || 0x00 || item_id[16] || SHA-256(tag_id))
create function private.genesis_hash(p_item_id uuid, p_tag_id text)
returns bytea
language sql
immutable
strict
set search_path = ''
as $$
  select sha256(
    convert_to('securechain/v1/genesis', 'UTF8') || '\x00'::bytea
    || uuid_send(p_item_id)
    || sha256(convert_to(p_tag_id, 'UTF8'))
  );
$$;

-- The exact bytes a device signs: canonical JSON of the entry's position and payload.
create function private.signed_message(
  p_item_id uuid,
  p_seq integer,
  p_prev_hash bytea,
  p_device_id uuid,
  p_payload jsonb
)
returns text
language sql
stable
strict
set search_path = ''
as $$
  select private.canonical_json(jsonb_build_object(
    'v', 1,
    'item_id', p_item_id,
    'seq', p_seq,
    'prev_hash', encode(p_prev_hash, 'hex'),
    'device_id', p_device_id,
    'payload', p_payload
  ));
$$;

-- entry_hash = SHA-256("securechain/v1/entry" || 0x00 || SHA-256(signed_message)
--                      || signature[64] || int64_be(created_at in Unix ms))
create function private.entry_hash(p_signed_message text, p_signature bytea, p_created_at timestamptz)
returns bytea
language sql
immutable
strict
set search_path = ''
as $$
  select sha256(
    convert_to('securechain/v1/entry', 'UTF8') || '\x00'::bytea
    || sha256(convert_to(p_signed_message, 'UTF8'))
    || p_signature
    || int8send((extract(epoch from p_created_at) * 1000)::bigint)
  );
$$;

-- ---------------------------------------------------------------------------
-- Role helpers for RLS policies. SECURITY DEFINER so a policy on profiles
-- can read profiles without recursing into its own policy.
-- ---------------------------------------------------------------------------

create function private.my_role()
returns public.app_role
language sql
stable
security definer
set search_path = ''
as $$
  select role from public.profiles where id = (select auth.uid());
$$;

create function private.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(private.my_role() = 'admin', false);
$$;

-- ---------------------------------------------------------------------------
-- Profiles: created on signup (default operator); nobody changes their own role.
-- ---------------------------------------------------------------------------

create function private.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id) values (new.id);
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function private.handle_new_user();

create function private.profiles_guard()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.id is distinct from old.id or new.created_at is distinct from old.created_at then
    raise exception 'profiles.id and profiles.created_at are immutable' using errcode = 'SC405';
  end if;
  if new.role is distinct from old.role and old.id = (select auth.uid()) then
    raise exception 'users cannot change their own role' using errcode = 'SC405';
  end if;
  return new;
end;
$$;

create trigger profiles_guard
  before update on public.profiles
  for each row execute function private.profiles_guard();

-- ---------------------------------------------------------------------------
-- Devices: public key and identity are immutable; revocation is one-way.
-- ---------------------------------------------------------------------------

create function private.devices_guard()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    new.status := 'active';
    new.revoked_at := null;
    new.created_at := now();
    return new;
  end if;

  if new.id is distinct from old.id
     or new.public_key is distinct from old.public_key
     or new.created_at is distinct from old.created_at then
    raise exception 'devices.id, public_key and created_at are immutable' using errcode = 'SC405';
  end if;

  if old.status = 'revoked' and new.status <> 'revoked' then
    raise exception 'device revocation is permanent' using errcode = 'SC405';
  end if;

  if old.status = 'active' and new.status = 'revoked' then
    new.revoked_at := now();
  else
    new.revoked_at := old.revoked_at;
  end if;
  return new;
end;
$$;

create trigger devices_guard
  before insert or update on public.devices
  for each row execute function private.devices_guard();

-- ---------------------------------------------------------------------------
-- Items: genesis is computed here; identity is immutable; the head moves only
-- inside append_ledger_entry (which sets securechain.appending for its own
-- transaction).
-- ---------------------------------------------------------------------------

create function private.items_guard()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    new.genesis_hash := private.genesis_hash(new.id, new.tag_id);
    new.current_head_hash := new.genesis_hash;
    new.current_seq := 0;
    new.status := 'ok';
    new.created_at := now();
    return new;
  end if;

  if new.id is distinct from old.id
     or new.tag_id is distinct from old.tag_id
     or new.genesis_hash is distinct from old.genesis_hash
     or new.created_at is distinct from old.created_at then
    raise exception 'items.id, tag_id, genesis_hash and created_at are immutable'
      using errcode = 'SC405';
  end if;

  if (new.current_head_hash is distinct from old.current_head_hash
      or new.current_seq is distinct from old.current_seq)
     and coalesce(current_setting('securechain.appending', true), '') <> 'on' then
    raise exception 'item heads only move through append_ledger_entry' using errcode = 'SC405';
  end if;
  return new;
end;
$$;

create trigger items_guard
  before insert or update on public.items
  for each row execute function private.items_guard();

-- ---------------------------------------------------------------------------
-- Ledger: append-only. UPDATE, DELETE and TRUNCATE are rejected for every role.
-- ---------------------------------------------------------------------------

create function private.reject_modification()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception '% is append-only: % is not allowed', tg_table_name, tg_op
    using errcode = 'SC405';
end;
$$;

create trigger ledger_entries_append_only
  before update or delete on public.ledger_entries
  for each row execute function private.reject_modification();

create trigger ledger_entries_no_truncate
  before truncate on public.ledger_entries
  for each statement execute function private.reject_modification();

create trigger ledger_entry_operators_append_only
  before update or delete on public.ledger_entry_operators
  for each row execute function private.reject_modification();

create trigger ledger_entry_operators_no_truncate
  before truncate on public.ledger_entry_operators
  for each statement execute function private.reject_modification();

-- ---------------------------------------------------------------------------
-- Anomalies: findings start open; resolving stamps who and when; resolved is final.
-- ---------------------------------------------------------------------------

create function private.anomalies_guard()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    new.status := 'open';
    new.resolved_by := null;
    new.resolved_at := null;
    new.created_at := now();
    return new;
  end if;

  if new.id is distinct from old.id
     or new.item_id is distinct from old.item_id
     or new.ledger_entry_id is distinct from old.ledger_entry_id
     or new.rule is distinct from old.rule
     or new.created_at is distinct from old.created_at then
    raise exception 'anomalies.id, item_id, ledger_entry_id, rule and created_at are immutable'
      using errcode = 'SC405';
  end if;

  if old.status = 'resolved' then
    raise exception 'resolved anomalies are final' using errcode = 'SC405';
  end if;

  if new.status = 'resolved' then
    new.resolved_at := now();
    new.resolved_by := (select auth.uid());
  else
    new.resolved_at := null;
    new.resolved_by := null;
  end if;
  return new;
end;
$$;

create trigger anomalies_guard
  before insert or update on public.anomalies
  for each row execute function private.anomalies_guard();
