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
- Tests: pgTAP assertions (`npm run test:db`) covering vectors, ledger rules, privileges, per-role RLS, and the seed.

### 2. Crypto library (`packages/core`) ✅

- `canonicalize`, `sha256Hex`, `genesisHash`, `buildSignedMessage`, `computeEntryHash`, `generateKeyPair` / `signScan` / `verifyScan` (`@noble/curves`, strict RFC 8032), `createSignedScan`, `validateScanPayload`, `verifyChain` (returns `firstBrokenIndex` plus coded issues), and PostgREST row adapters.
- Scan payload is exactly `{ tag_id, device_id, timestamp, nonce }`. Migration `…0500` makes Postgres enforce the same shape and adds a unique nonce index.
- Shipped as TypeScript source with no build step. The same code runs in Vite, Deno (Edge Functions), and Node 24.
- Tests:
  - shared vectors from a `node:crypto`-only generator, checked in Node, headless Chrome, Deno, and Postgres;
  - unit tests, plus fast-check properties for honest chains, any single-field change, swaps, deletions, and insertions;
  - an OpenSSL cross-check;
  - an integration test that appends library-signed scans through the real RPC and verifies them from anonymous reads.

### 3. Edge Functions ✅

- Five functions, per the owner's spec (reference in `docs/API.md`):
  - `scan`: operator only. Checks the device is known and active, verifies the Ed25519 signature, returns the original entry for duplicates, checks the clock window, calls `append_ledger_entry`, then runs the anomaly hook.
  - `verify`: public. Returns the item, its ledger, devices, a recomputed integrity result, and open anomalies.
  - `register-device` / `register-item`: admin only. They write as the caller, so RLS still enforces access.
  - `anomalies`: admin only. Lists and resolves anomalies.
- One JSON error shape with stable `code`s. Auth is checked inside each function (`verify_jwt = false`).
- Functions import `packages/core` directly, and one import map pins `@noble/*` and `supabase-js`.
- Tests:
  - Deno unit tests for every request rule and the error mapping;
  - a 20-step integration suite against the local stack: happy path, bad signature, revoked device, duplicate scan, unknown tag, plus every other error path;
  - a scan round-trip check, measured locally at about 10 ms median and 40 ms max against the 2 s target.

### 4. Anomaly engine ✅

- The owner's five rules are pure functions in `packages/core/src/rules.ts`, run on every scan by the `scan` function:
  - impossible travel (configurable per-pair minimum transit, defaulting to distance at 900 km/h);
  - skipped checkpoint;
  - out of order;
  - broken chain (`verifyChain`);
  - signature-mismatch attempts (logged even though the scan is rejected).
- `checkpoint_transit_times` (admin-managed) holds the per-pair minimums.
- `record_anomalies()` records findings, and repeats (signature attempts, a broken chain) bump an `occurrences` count instead of adding rows.
- A trigger flags the item on any new anomaly and clears the flag when its last open anomaly is resolved. Flagged items still accept scans.
- Tests: unit tests for every rule both ways; pgTAP for storage, dedupe, flagging, and RLS; one integration test per rule through the `scan` function.
- Not built, because the owner's Phase 4 spec didn't include them: clock-skew and dwell-time rules, and a scheduled whole-ledger re-verification sweep. They can be added as rules or a cron job later.

### 5. Frontend (`apps/web`) ✅

- React + TypeScript + Vite, with Supabase Auth and role-based route guards. Responsive down to phone width, light and dark.
- Public verifier (the landing page): enter or scan a tag, get a verdict (Verified, Flagged, or Chain broken) computed in the browser, then a custody timeline. Each entry shows its checkpoint, time, device, short hash, and a link to the entry its `prev_hash` points at. Open anomalies show inline.
- Operator: pick an assigned device, enter or scan a tag, and submit a scan signed with the device key held in this browser (non-extractable Web Crypto key in IndexedDB). Shows the result and any anomaly raised.
- Admin: register devices (key pair generated in the browser, public key uploaded, operators assigned), change assignments, revoke devices, register items with a printable QR label, and work the anomaly review queue.
- Tests: browser verification logic (honest, tampered, relinked, truncated, wrong tag, swapped key, revoked device, flagged), Web Crypto keys in Chrome (non-extractable, IndexedDB round trip, byte-identical signatures, a full chain that verifies), anomaly wording, tag parsing, and the record view and scanner components.
- Checked by hand against local Supabase: every flow above, on desktop and at phone width.
- Left for later: CSP headers (Phase 8), bundle splitting, and a live-camera scan on a real phone (needs HTTPS).

### 6. Device simulator (`tools/simulator`) ✅

- A Node/TypeScript CLI (`npm run sim -- <command>`), per the owner's spec. It's a plain API client: it uses the publishable key and the admin and operator accounts, never the secret key.
  - `setup`: registers N checkpoint devices (default 4) through the API. Their keys are generated locally and stored as PEM files in the gitignored `tools/simulator/.keys/`. The devices are assigned to the operator, and time-compressed transit times (2 s per leg) are configured between them.
  - `journey <tag>`: a legitimate trip through every checkpoint in order, a few seconds apart. It expects no anomalies.
  - `attack <tag> <type>`: `skip-checkpoint`, `impossible-travel`, `forged-signature`, `replay`, or `tamper-db`. Each one checks its own expected outcome and exits non-zero if the attack isn't caught. `tamper-db` edits a ledger row directly in the local Postgres and shows `verifyChain` catching it.
  - `load`: 50 devices scanning 5 items at once. It reports p50 and p95 latency and checks every chain for forks.
- The README has a "Demo script" section that runs all of it end to end, including the web app.
- Tests: unit tests (PEM keys, config, route plan, statistics, fork detection), and an integration test that runs every command against the local stack.
- Measured locally: 250 of 250 scans accepted, zero forks, and a p95 scan round trip of 80–310 ms (target: 2 s). End to end, including waiting for a turn on a chain about 10 devices are racing for, p95 is 2–3 s.
- The draft plan's revoked-device and racing-devices scenarios: a revoked device is covered by the Phase 3 integration tests, and racing is what `load` does.

### 7. Testing and hardening ✅

- A strict review of the whole codebase, run as the owner's spec asked. Two independent reviewers covered the database and Edge Functions, and the web app, core library, and simulator. Every finding was checked against the code before anything changed.
- 24 findings fixed (3 high, 6 medium, 15 low), each with a test where one is possible. The highest:
  - an unassigned operator could flag any item;
  - device locations could be edited after scans, rewriting public provenance;
  - a revocation race could mark a legitimate chain broken for good.
- Non-functional requirements measured with `npm run sim -- nfr`: scan under 2 s, 50 concurrent devices, 100% duplicate rejection in the 60 s window, and public verify with no sign-in. All pass.
- Dead code removed. No TODOs. Lint and typecheck pass. Attribution audited across every file and commit.
- Everything is in `docs/TEST_REPORT.md`, including what wasn't fixed and why.
- Not done: Playwright end-to-end tests, and a live phone-camera scan (that needs HTTPS, so it fits with Phase 8).
- GitHub Actions CI was added after Phase 8 (`.github/workflows/ci.yml`). It runs every check and the full suite on each push and pull request.

### 8. Deploy ✅

- Live at https://securechain-ochre.vercel.app, backed by the hosted Supabase project `plamovprrpwfrmrvebwe`. The README's "Deployment" section has the repeatable steps.
- **Supabase:**
  - The 7 migrations and 5 Edge Functions are pushed. The local seed never went up.
  - Auth: self-signup is off, passwords need 12 characters, and the site URL is the web app. All of this is managed from `[remotes.production]` in `config.toml`, so the live settings show zero drift from the repo.
- **Vercel:** builds from the repo root. `vercel.json` carries the build settings, SPA routing, and the security headers (CSP, HSTS, deny-framing, nosniff, camera for this site only). The production domain is public; previews stay behind Vercel sign-in.
- **Verified on the live project:**
  - every function answers in the API's error format;
  - public verify works without signing in;
  - anonymous callers get `permission denied` on private tables and on the ledger functions;
  - the bundle carries only the publishable key;
  - the owner's admin account signs in.
- **Not done:**
  - **Demo data on production:** it's the owner's call, since the simulator writes real records.
  - **Published head digest:** the optional external digest of chain heads.
  - **Phase 7 recommendations:** limiting CORS to the site's origin, rate limiting, and requiring two-step login for admins.
- Now that the site is on HTTPS, a printed QR label can finally be scanned with a real phone camera.

## Settled design choices

These shape the data model and security design. Rationale is in `docs/DECISIONS.md`.

1. **The device fixes an entry's position.** It signs `prev_hash` and `seq`, so the server can't reorder or insert entries without device keys. Devices must be online and fetch the chain head before each scan. Offline scanning is out of scope.
2. **The public verifier sees** checkpoint/device name, checkpoint-level location, timestamps, hashes, and signatures. Operator identity is stored but never exposed publicly.
3. **Operators are bound to devices.** An operator can only submit scans from devices an admin has assigned to them.

## Prerequisites

- Node 24, npm, Docker Desktop (running), and Deno 2 (Homebrew).
- The Supabase CLI is a project dev dependency, so `npx supabase …` and the npm scripts use the pinned version.
