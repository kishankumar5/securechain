-- Core schema for the SecureChain hash-chained custody ledger.
--
-- Byte formats for hashes and signatures are specified in docs/FORMATS.md.
-- Integrity rules (append-only, immutable columns, chain linkage) live in the
-- next migration; grants and RLS live in the last one.

create extension if not exists btree_gist with schema extensions;

-- Internal helpers live in a schema that is not exposed through the Data API.
create schema if not exists private;

-- ---------------------------------------------------------------------------
-- Enums
-- ---------------------------------------------------------------------------

create type public.app_role as enum ('operator', 'admin');
create type public.device_status as enum ('active', 'revoked');
create type public.item_status as enum ('ok', 'flagged');
create type public.anomaly_status as enum ('open', 'resolved');
create type public.anomaly_severity as enum ('low', 'medium', 'high', 'critical');

-- ---------------------------------------------------------------------------
-- profiles: one row per auth user, created by a trigger on signup.
-- ---------------------------------------------------------------------------

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  role public.app_role not null default 'operator',
  display_name text check (display_name is null or char_length(display_name) between 1 and 100),
  created_at timestamptz not null default now()
);

comment on table public.profiles is
  'App role per auth user. New signups default to operator; operators can only scan from devices an admin assigns to them.';

-- ---------------------------------------------------------------------------
-- devices: registered checkpoint devices. Only the Ed25519 PUBLIC key is
-- stored; private keys never leave the device.
-- ---------------------------------------------------------------------------

create table public.devices (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 100),
  location text not null check (char_length(location) between 1 and 200),
  -- Optional coordinates in integer micro-degrees (no floats), used by the
  -- impossible-travel anomaly rule.
  lat_e6 integer check (lat_e6 between -90000000 and 90000000),
  lon_e6 integer check (lon_e6 between -180000000 and 180000000),
  -- Expected position of this checkpoint along the route (1 = first).
  sequence_order integer not null check (sequence_order >= 1),
  public_key bytea not null unique check (octet_length(public_key) = 32),
  status public.device_status not null default 'active',
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  constraint devices_coordinates_paired check ((lat_e6 is null) = (lon_e6 is null)),
  constraint devices_revocation_consistent check ((status = 'revoked') = (revoked_at is not null))
);

comment on column public.devices.public_key is
  'Raw 32-byte Ed25519 public key. Never store a private key here.';

create index devices_sequence_order_idx on public.devices (sequence_order);

-- ---------------------------------------------------------------------------
-- device_assignments: which operators may scan with which devices.
-- ---------------------------------------------------------------------------

create table public.device_assignments (
  device_id uuid not null references public.devices (id) on delete cascade,
  operator_id uuid not null references public.profiles (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (device_id, operator_id)
);

create index device_assignments_operator_id_idx on public.device_assignments (operator_id);

-- ---------------------------------------------------------------------------
-- items: tracked physical items. Each item owns one custody chain whose
-- genesis hash binds the chain to (id, tag_id).
-- ---------------------------------------------------------------------------

create table public.items (
  id uuid primary key default gen_random_uuid(),
  tag_id text not null unique check (tag_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  description text not null check (char_length(description) between 1 and 500),
  genesis_hash bytea not null unique check (octet_length(genesis_hash) = 32),
  current_head_hash bytea not null check (octet_length(current_head_hash) = 32),
  current_seq integer not null default 0 check (current_seq >= 0),
  status public.item_status not null default 'ok',
  created_at timestamptz not null default now()
);

comment on column public.items.current_head_hash is
  'entry_hash of the latest ledger entry, or genesis_hash when the chain is empty. Moved only by append_ledger_entry.';

-- ---------------------------------------------------------------------------
-- ledger_entries: the append-only, per-item hash chain. Every column here is
-- public; operator identity is kept in ledger_entry_operators instead.
-- ---------------------------------------------------------------------------

create table public.ledger_entries (
  id uuid primary key default gen_random_uuid(),
  item_id uuid not null references public.items (id) on delete restrict,
  seq integer not null check (seq >= 1),
  device_id uuid not null references public.devices (id) on delete restrict,
  payload jsonb not null check (jsonb_typeof(payload) = 'object'),
  signature bytea not null unique check (octet_length(signature) = 64),
  prev_hash bytea not null check (octet_length(prev_hash) = 32),
  entry_hash bytea not null unique check (octet_length(entry_hash) = 32),
  created_at timestamptz not null,
  -- [created_at, created_at + 60 s): two scans of the same item by the same
  -- device whose windows overlap are duplicates.
  scan_window tstzrange not null,
  -- Gapless, single-successor chain: one entry per position and one successor
  -- per hash, so the chain cannot fork even if application logic is bypassed.
  constraint ledger_entries_item_seq_key unique (item_id, seq),
  constraint ledger_entries_item_prev_hash_key unique (item_id, prev_hash),
  constraint ledger_entries_no_duplicate_scan
    exclude using gist (item_id with =, device_id with =, scan_window with &&)
);

create index ledger_entries_device_id_idx on public.ledger_entries (device_id, created_at);

-- ---------------------------------------------------------------------------
-- ledger_entry_operators: who submitted each entry. Admin-only; not part of
-- any hash, so the public chain stays verifiable without it.
-- ---------------------------------------------------------------------------

create table public.ledger_entry_operators (
  entry_id uuid primary key references public.ledger_entries (id) on delete restrict,
  operator_id uuid not null references public.profiles (id) on delete restrict
);

create index ledger_entry_operators_operator_id_idx on public.ledger_entry_operators (operator_id);

-- ---------------------------------------------------------------------------
-- anomalies: findings from the anomaly engine, reviewed by admins.
-- ---------------------------------------------------------------------------

create table public.anomalies (
  id uuid primary key default gen_random_uuid(),
  item_id uuid not null references public.items (id) on delete restrict,
  ledger_entry_id uuid references public.ledger_entries (id) on delete restrict,
  rule text not null check (rule ~ '^[a-z][a-z0-9_]{0,63}$'),
  severity public.anomaly_severity not null default 'medium',
  details jsonb not null default '{}'::jsonb check (jsonb_typeof(details) = 'object'),
  status public.anomaly_status not null default 'open',
  created_at timestamptz not null default now(),
  resolved_by uuid references public.profiles (id) on delete restrict,
  resolved_at timestamptz,
  resolution_note text check (resolution_note is null or char_length(resolution_note) <= 1000),
  constraint anomalies_resolution_consistent check ((status = 'resolved') = (resolved_at is not null))
);

create index anomalies_status_created_at_idx on public.anomalies (status, created_at desc);
create index anomalies_item_id_idx on public.anomalies (item_id);
create index anomalies_ledger_entry_id_idx on public.anomalies (ledger_entry_id);
