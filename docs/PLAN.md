# SecureChain build plan

Starting point: the repo was empty (no code, schema, or migrations), so this plan starts from scratch.

## Core model

Each item has its own custody chain. Entry `n` stores `prev_hash` = `entry_hash` of entry `n-1`. Entry 1 links to a genesis hash derived from the item's id and tag.

```
signed_message = JCS({ v, item_id, seq, prev_hash, device_id, payload })
signature      = Ed25519.sign(device_sk, "securechain/v1/scan" || 0x00 || signed_message)
entry_hash     = SHA-256("securechain/v1/entry" || 0x00 || SHA-256(signed_message) || signature || created_at_ms)
```

The exact bytes, test vectors, and verification steps are in `docs/FORMATS.md`.

## Phases

Every phase ends with passing tests and a conventional commit.

### 1. Schema ✅

- Scaffold: npm-workspaces monorepo, TypeScript, Vitest, ESLint/Prettier, `.env.example`, Supabase CLI (as a dev dependency).
- Tables: `profiles` (created on signup, default operator), `devices` (checkpoints with `sequence_order` and an Ed25519 public key), `device_assignments`, `items` (`tag_id`, `current_head_hash`, `current_seq`, `status`), `ledger_entries`, `ledger_entry_operators` (private), `anomalies`.
- `append_ledger_entry()`: locks the item `FOR UPDATE`, checks seq and prev_hash against the head, computes `entry_hash` in Postgres, inserts, and moves the head, all in one transaction.
- Append-only triggers (UPDATE, DELETE, TRUNCATE), immutability guards, a 60-second duplicate-scan exclusion constraint, and `unique (item_id, seq)` plus `unique (item_id, prev_hash)` so a fork is impossible even if the function is bypassed.
- RLS: public read of `items`, `ledger_entries`, `devices`. Admin-only writes. Ledger writes only through `append_ledger_entry` (service role).
- Seed: 1 admin, 1 operator, 4 checkpoints in route order, 2 items.
- Tests: 130 pgTAP assertions (`npm run test:db`) covering vectors, ledger rules, privileges, per-role RLS, and the seed.

### 2. Crypto library (`packages/core`)

- RFC 8785 canonical JSON (same subset as Postgres), domain-separated SHA-256 and Ed25519 helpers, genesis hash, signed-message builder, `verifyChain()`.
- Shared JSON test vectors (starting with the ones in `docs/FORMATS.md`) that run in Node, Deno, and the browser, and match the Postgres output.
- Done when: unit tests plus property tests (fast-check) show that any single-field change, reorder, insertion, or deletion inside a chain is detected.

### 3. Edge Functions

- `submit-scan`: authenticate the operator from the JWT, verify the Ed25519 signature over the signed message, call `append_ledger_entry` as the service role, run synchronous anomaly rules. Map `SC4xx`/`SCDUP` to HTTP status codes; a stale head returns 409 so the device re-fetches the head and signs again.
- No chain-head, admin, or verify functions are needed. Devices read the head from the public `items` row, admins write through RLS, and verifiers read the public tables.
- Possibly `admin-invite-user`, if admins should create operator accounts from the UI.
- Done when: integration tests against local Supabase cover the happy path and every rejection path.

### 4. Anomaly engine

- Rules are pure functions in `packages/core`: impossible travel (device coordinates), timestamp regression or clock skew (`payload.scanned_at` vs `created_at`), out-of-route order (`devices.sequence_order`), excessive dwell time.
- Findings go to `anomalies` and set `items.status = 'flagged'`.
- Synchronous rules run inside `submit-scan`. A scheduled sweep (pg_cron calling a function) re-verifies every chain and flags integrity failures and dwell.
- Done when: every rule has positive and negative tests, and anomalies reach the admin review queue with a severity.

### 5. Frontend (`apps/web`)

- Public: `/verify/:itemId` (QR-friendly) with a timeline and per-entry status. Verification runs in the browser.
- Operator: login, assigned devices, submit scan. The browser can act as a device by keeping a non-extractable key in IndexedDB.
- Admin: register devices and items (with QR generation), revoke devices, review anomalies.
- Done when: all three flows work against local Supabase, and the verification-result components have tests.

### 6. Device simulator (`tools/simulator`)

- CLI with `keygen`, `scan`, and scripted scenarios: a normal multi-checkpoint journey plus attacks (forged signature, replay, impossible travel, revoked device, two devices racing for the same head).
- Done when: the scenario suite produces the expected accepted, rejected, and flagged outcomes.

### 7. Testing and hardening

- Playwright end-to-end tests for the verifier and admin flows.
- RLS and privilege-escalation tests.
- Database-tamper test: edit a row directly and confirm both the verifier and the sweep catch it.
- Concurrent-scan test.
- GitHub Actions CI.
- Security review pass, then write the threat model and known limits in `docs/SECURITY.md`.

### 8. Deploy

- Supabase cloud: push migrations (never the local seed), deploy functions, set secrets. Decide whether to turn off open signups so admins invite operators.
- Vercel: deploy `apps/web` with its env vars.
- Seed demo data with the simulator.
- This phase needs your Supabase and Vercel accounts, so I'll ask before starting it.
- Optional: regularly publish a digest of all chain heads somewhere outside the database. This makes a full chain rewrite or a truncated tail detectable even by someone with direct database access.

## Settled design choices

These shape the data model and security design. Rationale is in `docs/DECISIONS.md`.

1. **The device fixes an entry's position.** It signs `prev_hash` and `seq`, so the server can't reorder or insert entries without device keys. Devices must be online and fetch the chain head before each scan. Offline scanning is out of scope.
2. **The public verifier sees** checkpoint/device name, checkpoint-level location, timestamps, hashes, and signatures. Operator identity is stored but never exposed publicly.
3. **Operators are bound to devices.** An operator can only submit scans from devices an admin has assigned to them.

## Prerequisites

- Node 24, npm, Docker Desktop (running), and Deno 2 (Homebrew).
- The Supabase CLI is a project dev dependency, so `npx supabase …` and the npm scripts use the pinned version.
