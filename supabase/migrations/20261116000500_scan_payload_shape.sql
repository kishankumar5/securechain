-- Phase 2: the scan payload is exactly { tag_id, device_id, timestamp, nonce }.
--
--   tag_id     must equal the item's tag_id
--   device_id  must equal the signing device
--   timestamp  device clock, UTC with milliseconds (2026-11-16T10:00:00.000Z)
--   nonce      16 random bytes as 32 lowercase hex chars, never reused
--
-- Mirrors validateScanPayload in packages/core. Replaces the Phase 1
-- placeholder rule (a required scanned_at field). Everything else about
-- append_ledger_entry is unchanged.

-- A reused nonce means a replayed or buggy device.
create unique index ledger_entries_nonce_key on public.ledger_entries ((payload ->> 'nonce'));

create or replace function public.append_ledger_entry(
  p_item_id uuid,
  p_device_id uuid,
  p_operator_id uuid,
  p_seq integer,
  p_prev_hash text,   -- 64 lowercase hex chars
  p_payload jsonb,
  p_signature text    -- 128 lowercase hex chars (Ed25519 signature)
)
returns public.ledger_entries
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_prev_hash bytea;
  v_signature bytea;
  v_message text;
  v_role public.app_role;
  v_device_status public.device_status;
  v_head_hash bytea;
  v_head_seq integer;
  v_tag_id text;
  v_created_at timestamptz;
  v_constraint text;
  v_entry public.ledger_entries;
begin
  -- 1. Input validation ------------------------------------------------------
  if p_item_id is null or p_device_id is null or p_operator_id is null or p_seq is null
     or p_prev_hash is null or p_payload is null or p_signature is null then
    raise exception 'append_ledger_entry: all arguments are required' using errcode = 'SC400';
  end if;
  if p_seq < 1 then
    raise exception 'seq must be >= 1' using errcode = 'SC400';
  end if;
  if p_prev_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'prev_hash must be 64 lowercase hex characters' using errcode = 'SC400';
  end if;
  if p_signature !~ '^[0-9a-f]{128}$' then
    raise exception 'signature must be 128 lowercase hex characters' using errcode = 'SC400';
  end if;

  -- Payload shape: exactly four string fields.
  if jsonb_typeof(p_payload) <> 'object'
     or (select array_agg(k collate "C" order by k collate "C") from jsonb_object_keys(p_payload) as k)
        is distinct from array['device_id', 'nonce', 'tag_id', 'timestamp'] then
    raise exception 'payload keys must be exactly device_id, nonce, tag_id, timestamp'
      using errcode = 'SC400';
  end if;
  if jsonb_typeof(p_payload -> 'tag_id') <> 'string'
     or jsonb_typeof(p_payload -> 'device_id') <> 'string'
     or jsonb_typeof(p_payload -> 'timestamp') <> 'string'
     or jsonb_typeof(p_payload -> 'nonce') <> 'string' then
    raise exception 'payload fields must be strings' using errcode = 'SC400';
  end if;
  if (p_payload ->> 'device_id') <> p_device_id::text then
    raise exception 'payload.device_id does not match the signing device' using errcode = 'SC400';
  end if;
  if (p_payload ->> 'timestamp') !~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$' then
    raise exception 'payload.timestamp must be a UTC timestamp like 2026-01-31T23:59:59.000Z'
      using errcode = 'SC400';
  end if;
  begin
    perform (p_payload ->> 'timestamp')::timestamptz;
  exception when datetime_field_overflow or invalid_datetime_format then
    raise exception 'payload.timestamp is not a valid timestamp' using errcode = 'SC400';
  end;
  if (p_payload ->> 'nonce') !~ '^[0-9a-f]{32}$' then
    raise exception 'payload.nonce must be 32 lowercase hex characters' using errcode = 'SC400';
  end if;

  v_prev_hash := decode(p_prev_hash, 'hex');
  v_signature := decode(p_signature, 'hex');
  -- Raises SC400 if the payload is outside the canonical subset.
  v_message := private.signed_message(p_item_id, p_seq, v_prev_hash, p_device_id, p_payload);
  if octet_length(v_message) > 4096 then
    raise exception 'signed message exceeds 4096 bytes' using errcode = 'SC400';
  end if;

  -- 2. Operator --------------------------------------------------------------
  select role into v_role from public.profiles where id = p_operator_id;
  if v_role is distinct from 'operator' then
    raise exception 'user % is not an operator', p_operator_id using errcode = 'SC403';
  end if;

  -- 3. Device and assignment -------------------------------------------------
  select status into v_device_status from public.devices where id = p_device_id for share;
  if not found then
    raise exception 'unknown device %', p_device_id using errcode = 'SC404';
  end if;
  if v_device_status <> 'active' then
    raise exception 'device % is revoked', p_device_id using errcode = 'SC403';
  end if;
  if not exists (
    select 1 from public.device_assignments
    where device_id = p_device_id and operator_id = p_operator_id
  ) then
    raise exception 'operator % is not assigned to device %', p_operator_id, p_device_id
      using errcode = 'SC403';
  end if;

  -- 4 + 5. Lock the item and check the head ----------------------------------
  select current_head_hash, current_seq, tag_id
    into v_head_hash, v_head_seq, v_tag_id
    from public.items
    where id = p_item_id
    for update;
  if not found then
    raise exception 'unknown item %', p_item_id using errcode = 'SC404';
  end if;
  if (p_payload ->> 'tag_id') <> v_tag_id then
    raise exception 'payload.tag_id does not match item %', p_item_id using errcode = 'SC400';
  end if;
  if p_seq <> v_head_seq + 1 or v_prev_hash <> v_head_hash then
    raise exception 'stale chain head for item %', p_item_id
      using errcode = 'SC409',
            detail = format('current_seq=%s current_head_hash=%s', v_head_seq, encode(v_head_hash, 'hex'));
  end if;

  -- 6. Insert ----------------------------------------------------------------
  v_created_at := date_trunc('milliseconds', clock_timestamp());
  begin
    insert into public.ledger_entries
      (item_id, seq, device_id, payload, signature, prev_hash, entry_hash, created_at, scan_window)
    values (
      p_item_id, p_seq, p_device_id, p_payload, v_signature, v_prev_hash,
      private.entry_hash(v_message, v_signature, v_created_at),
      v_created_at,
      tstzrange(v_created_at, v_created_at + interval '60 seconds', '[)')
    )
    returning * into v_entry;
  exception
    when exclusion_violation then
      raise exception 'duplicate scan: device % already scanned item % within 60 seconds',
        p_device_id, p_item_id
        using errcode = 'SCDUP';
    when unique_violation then
      get stacked diagnostics v_constraint = constraint_name;
      if v_constraint = 'ledger_entries_nonce_key' then
        raise exception 'duplicate scan: nonce has already been used' using errcode = 'SCDUP';
      elsif v_constraint = 'ledger_entries_signature_key' then
        raise exception 'duplicate scan: signature has already been used' using errcode = 'SCDUP';
      end if;
      raise;
  end;

  insert into public.ledger_entry_operators (entry_id, operator_id)
    values (v_entry.id, p_operator_id);

  -- 7. Move the head ---------------------------------------------------------
  perform set_config('securechain.appending', 'on', true);
  update public.items
    set current_head_hash = v_entry.entry_hash,
        current_seq = v_entry.seq
    where id = p_item_id;
  perform set_config('securechain.appending', 'off', true);

  return v_entry;
end;
$$;
