# SecureChain build plan

Starting point: the repo was empty (no code, schema, or migrations), so this plan starts from scratch.

## Core model

Each item has its own custody chain. Entry `n` stores `prev_hash` = `entry_hash` of entry `n-1`. Entry 1 links to a genesis hash derived from the item's registration record.

```
scan_message = canonical({ v, item_id, seq, prev_hash, device_id, event_type, payload, device_ts, nonce })
signature    = Ed25519.sign(device_sk, "securechain/v1/scan" || scan_message)
entry_hash   = SHA-256("securechain/v1/entry" || canonical({ ...scan_message, signature, received_at }))
```

To verify an item: recompute every hash, check every link back to genesis, and check every signature against the registered device's public key. Also confirm the device was not revoked at scan time.

## Phases

Every phase ends with passing tests and a conventional commit.

### 1. Schema
- Scaffold: npm-workspaces monorepo, TypeScript, Vitest, ESLint/Prettier, `.env.example`, Supabase CLI project.
- Migrations: `profiles` (role), `devices` (public key, status, checkpoint location, revoked_at), `device_assignments`, `items` (head_seq, head_hash), `ledger_entries` (unique `(item_id, seq)`), `anomalies`, `scan_rejections`.
- RLS: public read of verification data through a `public_ledger` view. Operator and admin reads are scoped by role. Clients get no writes on ledger tables.
- Triggers: block UPDATE and DELETE on `ledger_entries`. Under a row lock, enforce `seq = head_seq + 1` and `prev_hash = head_hash`.
- Done when: migrations apply cleanly to local Supabase and RLS tests pass for anon, operator, and admin.

### 2. Crypto library (`packages/core`)
- RFC 8785 canonical JSON, domain-separated SHA-256 and Ed25519 helpers, genesis hash, entry builder, `verifyChain()`.
- Shared JSON test vectors that run in Node, Deno, and the browser, so all three runtimes produce the same bytes.
- Done when: unit tests plus property tests (fast-check) show that any single-field change, reorder, insertion, or deletion inside a chain is detected.

### 3. Edge Functions
- `submit-scan`: authenticate the operator, check the device's status and assignment, verify the signature, check seq/head, append the entry, run synchronous anomaly rules. Returns 409 on a stale head so the device fetches the new head and signs again.
- `chain-head`: current `seq` and `head_hash` for an item. Devices call it before signing.
- `admin-register-device`, `admin-register-item`, `admin-revoke-device`, `verify-item` (public data bundle).
- Done when: integration tests against local Supabase cover the happy path and every rejection path.

### 4. Anomaly engine
- Rules are pure functions in `packages/core`: impossible travel, timestamp regression or clock skew, replayed nonce or signature, revoked or unassigned device, unexpected checkpoint order, excessive dwell time.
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
- Supabase cloud: push migrations, deploy functions, set secrets.
- Vercel: deploy `apps/web` with its env vars.
- Seed demo data with the simulator.
- This phase needs your Supabase and Vercel accounts, so I'll ask before starting it.
- Optional: regularly publish a digest of all chain heads somewhere outside the database. This makes a full chain rewrite or a truncated tail detectable even by someone with direct database access.

## Open questions (need your call before Phase 1)

Each of these changes the data model or security design. Unless you say otherwise, I'll use the **bold** default.

1. **Who fixes an entry's position in the chain?**
   - **Default: the device signs `prev_hash` and `seq`.** This is the strongest option: the server can't reorder or insert entries without device keys. The cost is that devices must be online and fetch the chain head before each scan, so offline scanning isn't possible.
   - Alternative: the server assigns the position. Devices can queue scans offline, but only the hash chain protects an entry's position, not a device signature.
2. **What does the public verifier see?**
   - **Default: checkpoint/device name, checkpoint-level location, timestamps, hashes, and signatures, with operator identity hidden.**
   - Alternative: also show operator names, or hide locations.
3. **Are operators bound to specific devices?**
   - **Default: yes. An operator can only submit scans from devices an admin has assigned to them.**
   - Alternative: any operator can use any active device.

## Prerequisites

- Installed: Node 24, npm, Docker, Homebrew.
- Missing: Supabase CLI (local stack, migrations, function deploys) and Deno (Edge Function tests). I'll install both with Homebrew at the start of Phase 1.
