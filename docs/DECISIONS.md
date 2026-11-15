# Decisions

A short log of engineering decisions, newest at the bottom.

## 2026-11-15

**Start from scratch on `main`.** The GitHub repo had no commits, so there was nothing to keep. The initial setup goes straight onto `main`.

**Monorepo with npm workspaces** (`apps/web`, `packages/core`, `tools/simulator`, `supabase/`). The web app, Edge Functions, and simulator all share one crypto/ledger library. npm is already installed, so no extra tooling is needed.

**One shared library, `packages/core`, written in pure TypeScript with no runtime-specific APIs.** The verifier, the server, and devices must produce identical bytes, and a single implementation prevents drift. If the Supabase bundler can't import from outside `supabase/functions`, a generated copy goes into `supabase/functions/_shared/`, with a CI check that it matches.

**`@noble/curves` for Ed25519 and `@noble/hashes` for SHA-256.** Both are audited, have no dependencies, and behave the same in Node, Deno, and browsers. Their sync APIs make deterministic test vectors easy. One exception: browser-as-device signing may use a non-extractable WebCrypto key so the private key can't be read out. Its signatures are still verified with `noble`.

**RFC 8785 (JCS) canonical JSON for everything signed or hashed.** It's deterministic, language-independent, and readable, and it avoids `JSON.stringify`'s key-order and number-format pitfalls. Signed payloads contain only strings, integers, and booleans, with no floats. Coordinates are stored as integer micro-degrees.

**Versioned domain-separation tags on every hash and signature input** (e.g. `securechain/v1/scan`, `securechain/v1/entry`). A signature or hash made for one purpose can't be passed off as another, and the format can be upgraded later.

**Ledger writes only go through an Edge Function, and the database enforces the rules.** RLS denies client writes. Triggers reject UPDATE and DELETE and refuse inserts whose `seq` or `prev_hash` don't match the item's head. This is defense in depth: a bug in the function or a leaked operator token still can't rewrite history.

**The genesis hash is derived from the item's registration record and isn't signed.** Anyone can recompute it from public item data, and it binds the chain to one item, so the chain can't be moved onto a different item.

**Public verification runs in the browser.** The server only supplies data. The verifier never relies on the server's verdict.

**Vitest for TypeScript tests, plus shared JSON test vectors that also run under Deno.** Vitest is fast and built for Vite. The shared vectors catch cases where runtimes encode the same data differently.

**Devices sign the chain position (`prev_hash` and `seq`), and offline scanning is out of scope.** Chosen by the owner. Because the device signs where its entry sits, the server can't reorder or insert entries without device keys. The cost: a device must fetch the chain head before each scan, and `submit-scan` returns 409 if another scan landed first, so the device fetches the new head and signs again.

**The public verifier never sees operator identity.** Chosen by the owner. `ledger_entries` stores `operator_id` for admins and audits, but the public view and `verify-item` leave it out. The public sees the checkpoint/device name, checkpoint-level location, timestamps, hashes, and signatures. `operator_id` stays outside the signed scan message and the entry hash, so the public can still recompute every hash. The trade-off is that the chain doesn't protect which operator was recorded. That goes on the known-limits list for `docs/SECURITY.md` in Phase 7.

**Operators are bound to devices.** Chosen by the owner. A `device_assignments` table links operators to devices. `submit-scan` rejects a scan unless the logged-in operator is assigned to the signing device and that device is active.

## 2026-11-16 (Phase 1)

**The Supabase CLI is an npm dev dependency.** Homebrew refused to install it because the Xcode Command Line Tools on this machine are out of date. Fixing that needs a system update. The npm package is officially supported and pins the CLI version per repo. Deno comes from Homebrew.

**The signed message is `JCS({v, item_id, seq, prev_hash, device_id, payload})`.** Scan details (`scanned_at`, notes, coordinates) live inside `payload`, which is stored as `jsonb` per the owner's spec. This replaces the field list in the first plan. The bytes are specified in `docs/FORMATS.md`.

**Postgres computes `entry_hash` itself.** A small SQL mirror of the canonical encoder (`private.canonical_json`) rebuilds the signed message from the row, so the database never trusts a hash supplied by the caller. It only accepts a subset that round-trips exactly through `jsonb` and JavaScript: snake_case ASCII keys, safe integers, no floats. Anything else gets `SC400`. SQL and TypeScript are held together by shared test vectors computed independently.

**The entry hash uses binary framing, not JSON:** `SHA-256(tag || 0x00 || SHA-256(msg) || sig || int64_be(created_at_ms))`. Every field has a fixed length, so there's no ambiguity, and Postgres can compute it with the built-in `sha256()`. `created_at` is server time at millisecond precision, so it's committed by the chain too.

**Genesis is `SHA-256(tag || 0x00 || item_id || SHA-256(tag_id))`.** This replaces the "registration record" idea. It binds the chain to the item and its physical tag while leaving `description` editable.

**The item head is stored on `items` (`current_head_hash`, plus `current_seq`).** This is the owner's spec, plus `current_seq` so devices get the head in one public read. Only `append_ledger_entry` can move it: no role has a column grant for it, and a guard trigger rejects any change made outside the function.

**One write path: `public.append_ledger_entry`, service role only.** No role, including `service_role`, has INSERT/UPDATE/DELETE on `ledger_entries`. The function is `SECURITY DEFINER`, so it is the only way in. It locks the item `FOR UPDATE` and takes a `FOR SHARE` lock on the device, so a revocation can't race a scan. Postgres has no Ed25519 (and `pgsodium` is deprecated), so `submit-scan` verifies signatures. The database enforces everything else.

**Forks are blocked by the schema as well as the function.** `unique (item_id, seq)` and `unique (item_id, prev_hash)` reject a second successor even if someone with owner access bypasses `append_ledger_entry`. Tested both through the function and with a direct insert. A live race of four concurrent API calls produced one append and three `SC409`s.

**Duplicate scans are blocked by an exclusion constraint.** The constraint uses `btree_gist` on `(item_id, device_id, scan_window)`, where `scan_window = [created_at, created_at + 60 s)`. The owner asked for "tag_id + device_id + time window". `item_id` is 1:1 with `tag_id`, and a sliding window on trusted server time is stricter than fixed buckets on the device clock. Violations raise `SCDUP`. 60 seconds is long enough to catch retries and double scans, and short enough not to block a legitimate quick cross-dock rescan.

**Operator identity lives in `ledger_entry_operators`.** `ledger_entries` is publicly readable, so the operator column can't be on it. Admins see all rows; operators see only their own.

**Devices are publicly readable too.** The spec listed items and ledger entries. Public verifiers also need device public keys and revocation times to check signatures. No device column is sensitive.

**Admin writes go straight through RLS.** Registering devices and items, assigning devices, revoking, and resolving anomalies are plain table writes. Column-level grants limit each role to specific columns, and guard triggers enforce immutability and transitions (revocation is permanent, resolved anomalies are final, nobody changes their own role). This removes the planned admin Edge Functions.

**API roles start with no privileges.** Supabase's default "grant all" on new public tables and functions is revoked, so every future migration has to grant explicitly.

**New signups default to `operator`, per the owner's spec.** This is safe because scanning also requires an admin-made device assignment. Whether to keep open signup on the hosted project is a Phase 8 question.

**Devices table details.** `sequence_order` is not unique, so several scanners can share one route position. Optional coordinates are stored as integer micro-degrees for the impossible-travel rule.

**Seed data is local-only.** It uses `example.com` users with dev passwords documented in `seed.sql`. The four checkpoint keypairs were created using Node's crypto module, with private keys kept in the gitignored `tools/simulator/.keys/` and only public keys in the seed.

**Database tests use pgTAP via `supabase test db`.** Fixtures shared by several test files live in `supabase/tests/database/fixtures.psql` and are included with `\ir`. Each test file runs in a transaction that is rolled back.

## 2026-11-16 (Phase 2)

**Ed25519 and SHA-256 come from `@noble/curves` and `@noble/hashes` (2.4.0, pinned exactly).** These were the owner's suggested options:

- They are audited, have no dependencies, and are pure TypeScript/JavaScript, so the same code runs in Deno (Edge Functions), browsers (the public verifier), and Node (simulator).
- They are cross-checked against OpenSSL (`node:crypto`) on 100 random keys and against the RFC 8032 test key.
- `@noble/curves` was chosen over `@noble/ed25519` because it ships alongside `@noble/hashes` (one SHA-256 for hashing and signing) and exposes the point API used for small-order key checks.

Alternatives not chosen:

- **WebCrypto Ed25519:** async-only, availability still varies by runtime, and no control over strictness.
- **tweetnacl:** unmaintained.
- **libsodium.js:** a large WASM bundle.

**Signatures are verified in strict RFC 8032 / FIPS 186-5 mode (`zip215: false`).** This rejects non-canonical encodings, malleated `S ≥ L` signatures, and small-order public keys. A small-order key would let anyone forge a scan; the test suite proves the trivial identity-key forgery is refused. `isValidPublicKey` applies the same key rules so the admin UI can refuse such keys at registration.

**The owner's Phase 2 API maps onto the Phase 1 formats, confirmed with the owner:**

- `canonicalize` and `sha256Hex` are as specified.
- `GENESIS_HASH` becomes `genesisHash(itemId, tagId)`, keeping the per-item genesis.
- `computeEntryHash(signedMessage, signature, createdAtMs)` keeps the device-signed chain position and the server receive time.
- Keygen/sign/verify are `generateKeyPair` / `signScan` / `verifyScan`. They are scan-specific and always apply the domain tag, so there is no general-purpose `sign` to misuse.
- `verifyChain(entries, { item, devices })` returns `firstBrokenIndex` plus coded issues. It needs the item (genesis and head) and the devices (public keys).

**The scan payload is exactly `{ tag_id, device_id, timestamp, nonce }`, per the owner's spec.** Migration `…0500` makes Postgres enforce the same shape: `tag_id` must be the item's tag, `device_id` must be the signing device, and a `timestamp` with ms in UTC replaces Phase 1's placeholder `scanned_at`. The nonce is 128 random bits behind a global unique index, so a reused nonce gets `SCDUP` even when position checks would otherwise pass.

**`verifyChain` sorts by `seq` and links through the stored hashes.**

- Delivery order doesn't matter.
- One tampered entry is reported once rather than cascading down the chain.
- The item-head check catches a truncated tail as long as the `items` row is intact.
- Someone with full database access could still rewrite a whole chain and its head together. The optional external head anchoring in Phase 8 closes that gap.

**The library ships as TypeScript source with no build step.** Vite, Deno, and Node 24 (type stripping) all load `.ts` directly. `erasableSyntaxOnly` keeps it compatible with type stripping. Public values (hashes, signatures, public keys) are lowercase hex strings; secret keys are `Uint8Array`.

**Test vectors come from a committed generator that uses only `node:crypto` and its own minimal JCS.** The library is checked against them in Node, headless Chrome, and Deno, and Postgres is checked against the same values. Browser tests run in Vitest browser mode through Playwright with the installed Chrome (`channel: 'chrome'`), so no separate browser download is needed.

**An integration test runs the library against the real database.** It appends library-signed scans through `append_ledger_entry` and verifies the chain from anonymous reads. It also shows that Postgres stores a wrongly signed scan, because Postgres can't check Ed25519. That makes signature verification in `submit-scan` a hard requirement for Phase 3. Each run leaves its own test items in the local database; `npm run db:reset` clears them.

**npm sometimes drops the `rolldown` macOS binding from the lockfile** (npm/cli#4828), which stops Vitest from starting. Regenerating `package-lock.json` and `node_modules` fixes it. This happened twice, both times after adding dependencies.
