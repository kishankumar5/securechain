-- Phase 4: storage for the anomaly engine.
--
--   * checkpoint_transit_times: admin-configured minimum transit time between
--     checkpoint pairs (the impossible-travel rule falls back to a
--     distance-based default when a pair isn't configured)
--   * anomalies: dedupe key + occurrence count, so repeated findings (another
--     forged-signature attempt, another scan on a broken chain) bump one open
--     anomaly instead of piling up rows
--   * record_anomalies(): the scan function's single write path for findings
--   * items.status follows anomalies: any new anomaly flags the item; it
--     returns to 'ok' when its last open anomaly is resolved. Flagged items
--     still accept scans.

-- ---------------------------------------------------------------------------
-- checkpoint_transit_times
-- ---------------------------------------------------------------------------

create table public.checkpoint_transit_times (
  from_device_id uuid not null references public.devices (id) on delete cascade,
  to_device_id uuid not null references public.devices (id) on delete cascade,
  min_transit_seconds integer not null check (min_transit_seconds between 0 and 31536000),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (from_device_id, to_device_id),
  constraint checkpoint_transit_times_distinct check (from_device_id <> to_device_id)
);

comment on table public.checkpoint_transit_times is
  'Minimum plausible transit time between two checkpoints (directional; the reverse pair is used if only it is configured). Overrides the distance-based default, including lowering it.';

create function private.touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

create trigger checkpoint_transit_times_touch
  before update on public.checkpoint_transit_times
  for each row execute function private.touch_updated_at();

alter table public.checkpoint_transit_times enable row level security;

grant select, insert, update, delete on public.checkpoint_transit_times to authenticated;
grant select on public.checkpoint_transit_times to service_role;

create policy "checkpoint_transit_times: admins read"
  on public.checkpoint_transit_times for select to authenticated
  using ((select private.is_admin()));
create policy "checkpoint_transit_times: admins insert"
  on public.checkpoint_transit_times for insert to authenticated
  with check ((select private.is_admin()));
create policy "checkpoint_transit_times: admins update"
  on public.checkpoint_transit_times for update to authenticated
  using ((select private.is_admin()))
  with check ((select private.is_admin()));
create policy "checkpoint_transit_times: admins delete"
  on public.checkpoint_transit_times for delete to authenticated
  using ((select private.is_admin()));

-- ---------------------------------------------------------------------------
-- anomalies: dedupe and occurrence counting
-- ---------------------------------------------------------------------------

alter table public.anomalies
  add column dedupe_key text check (dedupe_key is null or char_length(dedupe_key) <= 200),
  add column occurrences integer not null default 1 check (occurrences >= 1),
  add column last_seen_at timestamptz not null default now();

-- At most one open anomaly per (item, rule, dedupe_key).
create unique index anomalies_open_dedupe_key
  on public.anomalies (item_id, rule, dedupe_key)
  where status = 'open' and dedupe_key is not null;

create or replace function private.anomalies_guard()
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
    new.last_seen_at := new.created_at;
    new.occurrences := 1;
    return new;
  end if;

  if new.id is distinct from old.id
     or new.item_id is distinct from old.item_id
     or new.ledger_entry_id is distinct from old.ledger_entry_id
     or new.rule is distinct from old.rule
     or new.dedupe_key is distinct from old.dedupe_key
     or new.created_at is distinct from old.created_at then
    raise exception 'anomalies.id, item_id, ledger_entry_id, rule, dedupe_key and created_at are immutable'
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

-- ---------------------------------------------------------------------------
-- items.status follows open anomalies
-- ---------------------------------------------------------------------------

create function private.sync_item_status()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    update public.items set status = 'flagged' where id = new.item_id and status <> 'flagged';
  elsif old.status = 'open' and new.status = 'resolved' then
    update public.items set status = 'ok'
      where id = new.item_id
        and status <> 'ok'
        and not exists (
          select 1 from public.anomalies where item_id = new.item_id and status = 'open'
        );
  end if;
  return null;
end;
$$;

create trigger anomalies_flag_item
  after insert on public.anomalies
  for each row execute function private.sync_item_status();

create trigger anomalies_unflag_item
  after update of status on public.anomalies
  for each row execute function private.sync_item_status();

-- ---------------------------------------------------------------------------
-- record_anomalies: insert findings, collapsing repeats of deduped ones
-- ---------------------------------------------------------------------------
--
-- p_findings: [{ item_id, ledger_entry_id?, rule, severity, details, dedupe_key? }]

create function public.record_anomalies(p_findings jsonb)
returns setof public.anomalies
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_finding jsonb;
  v_row public.anomalies;
begin
  if jsonb_typeof(p_findings) is distinct from 'array' then
    raise exception 'p_findings must be a JSON array' using errcode = 'SC400';
  end if;

  for v_finding in select value from jsonb_array_elements(p_findings) loop
    if jsonb_typeof(v_finding -> 'details') is distinct from 'object' then
      raise exception 'each finding needs a details object' using errcode = 'SC400';
    end if;

    insert into public.anomalies (item_id, ledger_entry_id, rule, severity, details, dedupe_key)
    values (
      (v_finding ->> 'item_id')::uuid,
      (v_finding ->> 'ledger_entry_id')::uuid,
      v_finding ->> 'rule',
      (v_finding ->> 'severity')::public.anomaly_severity,
      v_finding -> 'details',
      v_finding ->> 'dedupe_key'
    )
    on conflict (item_id, rule, dedupe_key) where status = 'open' and dedupe_key is not null
    do update set
      occurrences = public.anomalies.occurrences + 1,
      last_seen_at = now(),
      severity = excluded.severity,
      details = excluded.details
    returning * into v_row;

    -- A repeat of an open finding also re-flags the item, in case it was
    -- cleared some other way.
    update public.items set status = 'flagged' where id = v_row.item_id and status <> 'flagged';
    return next v_row;
  end loop;
end;
$$;

comment on function public.record_anomalies(jsonb) is
  'Records anomaly findings and flags their items. Service role only (the scan Edge Function).';

revoke all on function public.record_anomalies(jsonb) from public, anon, authenticated;
grant execute on function public.record_anomalies(jsonb) to service_role;
revoke all on function private.sync_item_status(), private.touch_updated_at() from public;
