-- Grants and Row-Level Security.
--
-- Access model:
--   public (anon)   read items, ledger_entries, devices (everything needed to
--                   verify a chain); nothing else
--   operator        the above, plus own profile, own device assignments, and
--                   own ledger_entry_operators rows
--   admin           read everything; write devices, items, device assignments,
--                   profiles; resolve anomalies
--   service_role    used by Edge Functions; writes the ledger ONLY through
--                   append_ledger_entry, never directly
--
-- Supabase grants broad table privileges by default, so we revoke them and
-- grant back exactly what each role needs. RLS then filters rows. Column-level
-- grants limit which columns each role may write; the guard triggers enforce
-- the remaining invariants for every role.

-- New tables and functions in public start with no privileges for API roles;
-- each migration must grant explicitly.
alter default privileges for role postgres in schema public
  revoke all on tables from anon, authenticated, service_role;
alter default privileges for role postgres in schema public
  revoke all on functions from anon, authenticated, service_role;

-- ---------------------------------------------------------------------------
-- Table privileges
-- ---------------------------------------------------------------------------

revoke all on all tables in schema public from anon, authenticated, service_role;

-- anon: verification data only
grant select on public.items, public.ledger_entries, public.devices to anon;

-- authenticated: reads are filtered by RLS; writes are admin-only via RLS
grant select on all tables in schema public to authenticated;
grant update (role, display_name) on public.profiles to authenticated;
grant insert (id, name, location, lat_e6, lon_e6, sequence_order, public_key)
  on public.devices to authenticated;
grant update (name, location, lat_e6, lon_e6, sequence_order, status)
  on public.devices to authenticated;
grant insert, delete on public.device_assignments to authenticated;
grant insert (id, tag_id, description) on public.items to authenticated;
grant update (description, status) on public.items to authenticated;
grant update (status, resolution_note) on public.anomalies to authenticated;

-- service_role: bypasses RLS but not grants. No direct ledger writes.
grant select on all tables in schema public to service_role;
grant insert, update, delete on public.profiles, public.devices, public.device_assignments
  to service_role;
grant insert on public.items to service_role;
grant update (description, status) on public.items to service_role;
grant insert, update on public.anomalies to service_role;

-- ---------------------------------------------------------------------------
-- Function privileges
-- ---------------------------------------------------------------------------

revoke all on function public.append_ledger_entry(uuid, uuid, uuid, integer, text, jsonb, text)
  from public, anon, authenticated;
grant execute on function public.append_ledger_entry(uuid, uuid, uuid, integer, text, jsonb, text)
  to service_role;

revoke all on schema private from public;
grant usage on schema private to authenticated, service_role;
revoke all on all functions in schema private from public, anon, authenticated, service_role;
grant execute on function private.my_role(), private.is_admin() to authenticated, service_role;

-- ---------------------------------------------------------------------------
-- Row-Level Security
-- ---------------------------------------------------------------------------

alter table public.profiles enable row level security;
alter table public.devices enable row level security;
alter table public.device_assignments enable row level security;
alter table public.items enable row level security;
alter table public.ledger_entries enable row level security;
alter table public.ledger_entry_operators enable row level security;
alter table public.anomalies enable row level security;

-- profiles
create policy "profiles: users read own"
  on public.profiles for select to authenticated
  using (id = (select auth.uid()));
create policy "profiles: admins read all"
  on public.profiles for select to authenticated
  using ((select private.is_admin()));
create policy "profiles: users update own"
  on public.profiles for update to authenticated
  using (id = (select auth.uid()))
  with check (id = (select auth.uid()));
create policy "profiles: admins update all"
  on public.profiles for update to authenticated
  using ((select private.is_admin()))
  with check ((select private.is_admin()));

-- devices
create policy "devices: public read"
  on public.devices for select to anon, authenticated
  using (true);
create policy "devices: admins insert"
  on public.devices for insert to authenticated
  with check ((select private.is_admin()));
create policy "devices: admins update"
  on public.devices for update to authenticated
  using ((select private.is_admin()))
  with check ((select private.is_admin()));

-- device_assignments
create policy "device_assignments: operators read own, admins read all"
  on public.device_assignments for select to authenticated
  using (operator_id = (select auth.uid()) or (select private.is_admin()));
create policy "device_assignments: admins insert"
  on public.device_assignments for insert to authenticated
  with check ((select private.is_admin()));
create policy "device_assignments: admins delete"
  on public.device_assignments for delete to authenticated
  using ((select private.is_admin()));

-- items
create policy "items: public read"
  on public.items for select to anon, authenticated
  using (true);
create policy "items: admins insert"
  on public.items for insert to authenticated
  with check ((select private.is_admin()));
create policy "items: admins update"
  on public.items for update to authenticated
  using ((select private.is_admin()))
  with check ((select private.is_admin()));

-- ledger_entries: read-only for everyone; writes only via append_ledger_entry
create policy "ledger_entries: public read"
  on public.ledger_entries for select to anon, authenticated
  using (true);

-- ledger_entry_operators
create policy "ledger_entry_operators: operators read own, admins read all"
  on public.ledger_entry_operators for select to authenticated
  using (operator_id = (select auth.uid()) or (select private.is_admin()));

-- anomalies
create policy "anomalies: admins read"
  on public.anomalies for select to authenticated
  using ((select private.is_admin()));
create policy "anomalies: admins resolve"
  on public.anomalies for update to authenticated
  using ((select private.is_admin()))
  with check ((select private.is_admin()));
