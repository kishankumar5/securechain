-- Hardening from the Phase 7 security review.

-- ---------------------------------------------------------------------------
-- items.status is derived from open anomalies, never set by hand
-- ---------------------------------------------------------------------------
-- The status triggers (below) are its only writer. Before this, an admin could
-- set a flagged item back to 'ok' while its anomalies were still open.

revoke update (status) on public.items from authenticated;

-- ---------------------------------------------------------------------------
-- service_role writes nothing directly
-- ---------------------------------------------------------------------------
-- Edge Functions write as the calling user (so RLS applies) or through
-- SECURITY DEFINER functions (append_ledger_entry, record_anomalies). These
-- grants were never used; a leaked secret key should not get them for free.

revoke insert, update, delete on public.profiles, public.devices, public.device_assignments
  from service_role;
revoke insert, update on public.items from service_role;
revoke insert, update on public.anomalies from service_role;

-- ---------------------------------------------------------------------------
-- New functions start with no EXECUTE for PUBLIC
-- ---------------------------------------------------------------------------
-- The per-schema default in 0400 only removes the API roles' own grants. The
-- built-in default still grants EXECUTE to PUBLIC (which includes anon), so
-- remove that too, for every schema.

alter default privileges for role postgres revoke execute on functions from public;

-- ---------------------------------------------------------------------------
-- Status sync serializes on the item row
-- ---------------------------------------------------------------------------
-- An anomaly inserted while another transaction resolves the item's last
-- open anomaly could leave the item 'ok' with an open anomaly: neither saw
-- the other's uncommitted row. Locking the item first makes them take turns,
-- and the status is recomputed from what's committed at that point.

create or replace function private.sync_item_status()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_status public.item_status;
begin
  if tg_op = 'UPDATE' and not (old.status = 'open' and new.status = 'resolved') then
    return null;
  end if;

  perform 1 from public.items where id = new.item_id for update;
  v_status := case
    when exists (select 1 from public.anomalies where item_id = new.item_id and status = 'open')
      then 'flagged'
    else 'ok'
  end;
  update public.items set status = v_status where id = new.item_id and status <> v_status;
  return null;
end;
$$;

-- ---------------------------------------------------------------------------
-- A device's provenance fields are fixed once it has recorded scans
-- ---------------------------------------------------------------------------
-- location, coordinates and route position aren't signed, but they're what
-- the public record shows for every entry the device signed, and the anomaly
-- rules read them. Changing them afterwards would rewrite where past scans
-- happened without breaking the chain. A device that moves is a new
-- checkpoint: register a new device. The display name stays editable.
--
-- Revocation is also stamped differently. It used now(), the revoke
-- transaction's start: a revoke that waited for a scan's FOR SHARE lock got a
-- revoked_at earlier than that scan's created_at, so a legitimate entry looked
-- "accepted after revocation" and the chain read as broken forever. Now it's
-- the clock after the row lock is held, in the same millisecond precision as
-- created_at, plus 1 ms, so every scan that committed first sorts before it.

create or replace function private.devices_guard()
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

  if (new.location is distinct from old.location
      or new.lat_e6 is distinct from old.lat_e6
      or new.lon_e6 is distinct from old.lon_e6
      or new.sequence_order is distinct from old.sequence_order)
     and exists (select 1 from public.ledger_entries where device_id = old.id) then
    raise exception
      'a device''s location, coordinates and route position are fixed once it has recorded scans; register a new device instead'
      using errcode = 'SC405';
  end if;

  if old.status = 'revoked' and new.status <> 'revoked' then
    raise exception 'device revocation is permanent' using errcode = 'SC405';
  end if;

  if old.status = 'active' and new.status = 'revoked' then
    new.revoked_at := date_trunc('milliseconds', clock_timestamp()) + interval '1 millisecond';
  else
    new.revoked_at := old.revoked_at;
  end if;
  return new;
end;
$$;
