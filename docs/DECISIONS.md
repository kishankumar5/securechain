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

## 2026-11-16 (Phase 3)

**Five Edge Functions, as the owner specified:** `scan`, `verify`, `register-device`, `register-item`, `anomalies`. They replace the single `submit-scan` in the earlier plan. The admin functions don't change who enforces access: they write through a client acting as the caller, so RLS, column grants, and the guard triggers still decide. What they add is input checks that SQL can't do well, such as Ed25519 key validity and refusing anything that looks like a private key.

**`scan` requires a signed-in operator.** This keeps settled decision 3: operators are bound to devices, and the private operator record per entry.

- The body is the owner's `{ device_id, payload, signature }` plus the signed `seq` and `prev_hash`, keeping settled decision 1.
- The item is found from `payload.tag_id`. An optional `item_id` must match.

**`register-item` returns the genesis as an anchor (`seq 0`, `genesis_hash`), not a ledger row.** The owner chose a per-item genesis hash in Phase 2, and every ledger row must carry a device signature. The function also checks that Postgres and `@securechain/core` computed the same genesis.

**Duplicate handling (idempotency):**

- **Exact replay** (same signature): returns the original entry with `200 { duplicate: true, reason: "already_recorded" }`. This is checked before the clock window, so a late retry still gets its original.
- **Same device and item within 60 s:** returns the original with `reason: "scanned_within_window"`.
- **Same nonce, different scan:** `409 nonce_reused`.
- Nothing is ever re-appended.

**Clock window: a scan's `timestamp` may be at most 5 min ahead of or 1 h behind the server** (`SCAN_MAX_FUTURE_MS` and `SCAN_MAX_AGE_MS` in core). Devices sign against the live head (offline scanning is out of scope), so a legitimate scan is at most minutes old. The skew is returned in the error so a device can fix its clock.

**`verify` is public and includes open anomalies, as the owner asked.**

- It shows `rule`, `severity`, `details`, and timestamps.
- `resolved_by` and operator identity are never included. Anomaly `details` must never contain operator identity, which is a rule for Phase 4.
- Its `integrity` result is computed on the server with `verifyChain`. It's labeled advisory: the Phase 5 page recomputes it in the browser, per the standing project rule that verifiers never trust a server verdict.

**One error format: `{ error: { code, message, details? } }`, with stable snake_case codes** (`docs/API.md`). Unexpected errors return `500 internal_error`. Their details go only to the server log, never the response, and request bodies are never logged.

**Auth is checked inside every function, with `verify_jwt = false`.** `auth.getUser(token)` plus `profiles.role` works with the new publishable/secret keys and asymmetric JWT signing keys, where gateway JWT verification does not.

**Functions import `packages/core` from outside `supabase/functions`.** The local edge runtime handles this, so there's no copied `_shared` library to keep in sync. Re-confirm on the first hosted deploy (Phase 8).

- `supabase/functions/deno.json` is the one import map: it pins `@noble/*` 2.4.0 and `@supabase/supabase-js` 2.119.0.
- Lockfiles are off, because the edge runtime (Deno 2.1) can't read the v5 lockfile that current Deno writes. Every import is pinned exactly.

**Local edge runtime quirks.** Hot reload didn't pick up edits here: use `npm run functions:reload` after changing function code. A brand-new function also needs `npm run db:stop && npm run db:start`, since the function list is fixed at startup.

**Measured performance.** A local scan round trip (auth, five lookups, signature check, append) took about 10 ms median and 40 ms max across 16 scans. That's well inside the 2 s target, which the integration test asserts.

## 2026-11-16 (Phase 4)

**Rules are small pure functions in `packages/core/src/rules.ts`, as the owner asked.** Each one has the shape `(context, config) => finding | null`. `evaluateScan` runs the `SCAN_RULES` list, and the scan function builds the context: the chain up to and including the new entry, the previous entry and its device, and any configured transit time. Adding a rule means writing the function, adding it to `SCAN_RULES`, and giving it tests.

**Only the owner's five rules are built.** These are impossible travel, skipped checkpoint, out of order, broken chain, and signature mismatch. The earlier plan's clock-skew and dwell rules and the scheduled re-verification sweep were left out because the Phase 4 spec didn't ask for them. They're noted in `docs/PLAN.md`.

**Impossible travel uses server receive times (`created_at`), which devices can't fake.** The minimum transit time for a checkpoint pair is resolved in this order:

1. `checkpoint_transit_times` (admin-managed, directional, falling back to the reverse pair). A configured value overrides the default, even when it's lower.
2. The great-circle distance at 900 km/h, roughly an air-freight jet. Checkpoints under 1 km apart count as the same site, with no minimum.
3. No minimum, when either checkpoint lacks coordinates.

Comparing consecutive scans by the same device is skipped, since that's already covered by the 60 s duplicate window.

**Skipped checkpoint treats an item's first scan as coming from position 0.** A route must therefore start at checkpoint 1. Staying at the same position (another scanner at the same checkpoint) is not out of order.

**Broken chain re-verifies the chain up to and including the new entry.** Stopping at the new entry means a scan landing at the same moment can't look like a moved head. A broken chain stays broken, so each item has one open `broken_chain` anomaly, and every later scan raises its `occurrences`.

**Signature mismatches are logged before the `422`, as the owner asked.**

- The item is already known at that point, from its tag.
- There's one open anomaly per item and device, with an `occurrences` count, so a misbehaving device can't flood the review queue.
- If logging fails, the scan is still rejected.

**Anomaly storage gained `dedupe_key`, `occurrences`, and `last_seen_at`.** A partial unique index allows only one open anomaly per (item, rule, dedupe key). `record_anomalies()` (service role only) upserts against that index. After an anomaly is resolved, a repeat opens a fresh one instead of reopening it.

**`items.status` follows open anomalies through triggers.**

- Any insert into `anomalies`, by any path, flags the item.
- Resolving its last open anomaly returns it to `ok`. The owner's spec didn't say how items get un-flagged; resolving is an explicit admin action, so it's the natural place to clear the flag.
- Flagged items keep accepting scans: every scan is recorded.

**Rule evaluation can't fail a scan after it's recorded.** If evaluation errors, the entry is already in the ledger, so the response is still `201`, with `anomaly_check: "failed"` and a server-side log, rather than an error that would invite a retry.

**`npm run functions:reload` now restarts the whole stack (data is kept).** The edge runtime only sees module files that existed when the stack started, so adding `rules.ts` crashed every function until a full restart. Restarting just the container isn't enough.

## 2026-11-26 (Phase 5)

**The web app is React 19 + Vite 8 + React Router 7, styled with one hand-written stylesheet.** No UI kit or CSS framework, so the look is our own: warm paper surfaces, ink type, monospace for evidence (tags, hashes, sequence numbers), and three verdict colors (verified, flagged, broken) used the same way everywhere. Light and dark follow the system setting, and reduced motion, reduced transparency, and high contrast are respected. React Router 7 was chosen over 8 because 8 shipped days ago.

**Device keys in the browser are Web Crypto Ed25519 keys, created or imported as non-extractable and stored in IndexedDB as `CryptoKey` objects.**

- Page scripts can ask the browser to sign with a key but can never read its private bytes, so a key can't be copied out of the browser, even by injected script. Injected script could still sign while the page is open; that's the limit of what a browser can offer.
- Web Crypto is the browser's own audited implementation; nothing is hand-rolled. Ed25519 is deterministic, so its signatures are byte-identical to `@securechain/core`'s (a test checks this). Every new or imported key is self-tested against core's strict verifier before it's stored. All verification still goes through `@noble/curves`.
- Keys belong to one browser profile and one origin. `localhost` and `127.0.0.1` are different origins, so the dev server is pinned to `127.0.0.1:5173`.
- Web Crypto and the camera both need a secure context. A phone opening the dev server by LAN address over plain HTTP can't hold keys or scan, so phone testing needs HTTPS (the Phase 8 deploy, or a tunnel).

**Registering a device generates its key pair in the admin's browser; only the 32-byte public key is sent.** The private key is stored under the id the server returns. Operators scan from the browser that holds the key. An operator can also import a device's PKCS#8 key file (the simulator's format, so the seed devices work in a browser). The import is refused unless the key matches the registered public key, and the raw bytes are wiped once the non-extractable key exists.

**Admins assign operators to a device when registering it, and can change the assignment later from the device list.** Without this, a device registered from the console couldn't be used until someone edited `device_assignments` by hand.

**Revoking a device asks for confirmation and deletes this browser's copy of its key.** Revocation is permanent, so a revoked device's key has no further use.

**The public verifier recomputes everything in the browser and ignores the server's `integrity` result.**

- `checkCustody` runs `verifyChain` on the returned entries and device keys. It also checks that the record is for the tag that was asked for, so a server can't answer with a different item's valid chain.
- Server data can only make the verdict worse. Chain broken beats flagged, and flagged (the item's status or any open anomaly) beats verified.
- Each entry shows its own state. An entry that checks out on its own but comes after a failed one is marked "after a break", not verified.
- The page says plainly that this proves the entries shown are authentic and in order, but can't prove nothing was cut from the end. That needs the optional published head digest in Phase 8.

**QR labels encode the item's verify URL, so a phone's own camera opens the record.** The in-app scanner accepts either a bare tag or a `/verify/<tag>` URL from any deployment. It extracts only the tag and never follows the URL. It uses the native `BarcodeDetector` where available and falls back to jsQR, loaded on demand. Typing the tag is always offered as a fallback.

**The operator flow reads the item's head from the public `items` table, signs, and submits.** On `stale_head` (another scan landed first) it re-signs against the head the server reports, up to three attempts.

**Route guards are for navigation only; authorization stays on the server.** The Edge Functions and RLS enforce every role check. The client guard redirects signed-out users to sign-in (with a same-app `next` path, never an external URL) and shows the wrong role a "this area is for…" page.

**The app refuses to start if `VITE_SUPABASE_PUBLISHABLE_KEY` is a secret or service-role key.** Only `VITE_*` variables reach the bundle, and a build check confirmed the only key in it is the publishable one. The local seed accounts are shown on the sign-in page only in development builds.

**Dialogs render into `<body>`.** A dialog opened from inside a form (the camera scanner, opened from the scan form) would otherwise nest its own form inside that form, and pressing Enter reloaded the page. A regression test covers it.

**Not done in this phase:** a Content-Security-Policy (it belongs in the Vercel headers in Phase 8), splitting the 190 KB gzipped main bundle, and a live-camera scan on a real phone. The camera is blocked in the preview pane used for testing, but QR decoding was checked on a generated label.

## 2026-12-01 (Phase 6)

**The simulator is a plain API client.** It signs in as the admin (to register devices and items, assign operators, and configure transit times) and as the operator (to scan), using only the publishable key. It never needs or accepts the secret key. Against the local stack it defaults to the seed accounts and `npx supabase status`. Pointed anywhere else, it requires `SIM_*` credentials, so seed passwords can never be tried against a hosted project.

**Device keys are generated by the simulator and kept in `tools/simulator/.keys/` (gitignored).**

- Keys come from `@securechain/core`'s `generateKeyPair`. Each is written as an unencrypted PKCS#8 PEM file through `node:crypto`: mode 0600, in a 0700 directory, never overwritten.
- That's the same format as the seed devices' keys and the format the web app's operator page imports, so a simulated device can also scan from a browser.
- A separate index file records which devices belong to which server, and holds no secrets.
- After a database reset, every command notices that its devices are gone and asks for `setup` again.

**Demo time is compressed through `checkpoint_transit_times`, not by weakening the rule.** The simulated checkpoints keep real coordinates, which would demand hours per leg at 900 km/h. `setup` configures every forward pair instead, at 2 s per route step (`--leg-seconds`). Journeys wait at least that long between checkpoints, with jitter. This is the configured-override path from Phase 4, working as designed.

**Each attack checks its own outcome, and the command fails if the attack isn't caught.**

- Skip-checkpoint waits out the transit time first, so the skip is the only thing wrong with the scan.
- A replay doesn't raise an anomaly. An exact resend and a re-signed scan within 60 s both get the original entry back, so the replay is absorbed, not merely flagged.

**`tamper-db` plays an attacker with direct database access.** It connects as the table owner, switches off the append-only trigger for one transaction, and backdates a recorded scan. `verifyChain` then reports that entry's signature and entry hash as broken. The server's own check agrees, and the next scan raises `broken_chain`. The command refuses any database that isn't on 127.0.0.1 or localhost. This is also why verification happens in the client: someone with database access can change rows, but can't produce valid signatures without the device keys. A truncated tail is the remaining gap, covered by the optional published head digest in Phase 8.

**The load test races devices on purpose.**

- About 10 of the 50 devices compete for each chain at any moment.
- Load devices share route position 1 and have no coordinates, so racing doesn't trip the anomaly rules. Each device scans each item once, so the 60 s duplicate window never applies.
- Losers get `stale_head` and re-sign against the head the server reports, after a full-jitter exponential backoff capped at 250 ms. A 100 ms cap starved one device past 30 attempts.
- On a transient 502, 503, or 504 (the local edge runtime recycles isolates that hit its CPU soft limit), the client resends the identical body. If the first attempt committed, the exact-replay check returns the original entry, so nothing is recorded twice.
- The pass criteria are:
  - every scan accepted;
  - zero forks (no two entries share a predecessor);
  - contiguous sequence numbers;
  - every link pointing at the entry before it;
  - `verifyChain` passing;
  - entry counts matching the accepted scans;
  - a p95 scan round trip under the 2 s target.
- End-to-end latency, which includes waiting for a turn on a contended chain, is reported alongside but doesn't decide pass or fail.

**`05_seed` now counts only the seed devices' assignments.** Other suites assign the seed operator to devices they create, so `npm test` used to fail on its second run without a reset.

## 2026-12-01 (Phase 7)

The full review, with every finding and how it was handled, is in `docs/TEST_REPORT.md`. These are the decisions it led to.

**An operator must be assigned to a device before the scan function looks at the signature.** Before this, any operator could send a junk signature through any device and log a public `signature_mismatch` that flagged the item. With open signup, "any operator" meant anyone. That contradicted the Phase 1 assumption that a new operator can do nothing until an admin assigns a device. `append_ledger_entry` still checks the assignment inside its transaction.

**Self-signup is off and passwords must be at least 12 characters (local `config.toml`).** The app has no signup flow, and a self-made account got the operator role. Hosted Auth settings (invite-only, MFA for admins) are part of Phase 8.

**A device's location, coordinates, and route position are fixed once it has recorded a scan.** They aren't signed, but the public record shows them for every entry the device signed, and the anomaly rules read them. Editing them would rewrite where past scans happened without breaking the chain. A device that moves becomes a new checkpoint, so register a new device. The display name stays editable. The verify page now says that these come from the device registry.

**Revocation is stamped with the clock after the row lock is held, plus 1 ms.** This corrects the Phase 1 claim that revocation can't race a scan. A revoke that waited behind a scan's lock used to get its transaction's start time, which made a legitimate entry look "accepted after revocation" and the chain read as broken for good. `revoked_at` now sorts after every scan that committed first, at the millisecond precision the verifier compares. `verifyChain` also fails closed if a revocation time can't be read.

**`items.status` can't be written by any API role.** It's recomputed from open anomalies under a lock on the item row, so a concurrent insert and resolve can't leave a flagged item marked `ok`.

**The service role writes nothing directly.** Its unused INSERT, UPDATE, and DELETE grants are gone. It reads, and it runs `append_ledger_entry` and `record_anomalies`. Integration test setup now writes as the admin, through RLS, like the app does.

**New functions get no EXECUTE for PUBLIC.** Every migration must grant execute explicitly, as the project's security rules already require. The test fixtures grant their helpers to the roles they switch to.

**Chains are read in pages.** PostgREST caps a response at 1,000 rows, which made long chains look truncated. `verify` now returns up to 10,000 entries, and beyond that answers `413 chain_too_long`.

**Not changed, and why:**

- **Public reads of items, devices, and the ledger stay.** Narrowing them would change the Phase 1 design.
- **Kept:** the self-test signs its probe under the scan domain tag. The signature never leaves the function, and that tag is what lets core's strict verifier check it.
- **Kept:** core's library exports that only core itself uses.
- **Left for Phase 8 or later:** rate limiting, CORS restricted to the app's origin, admin MFA, recording who submitted rejected scans, and a sweep for failed anomaly checks.

## 2026-12-06

**The simulator also resends after a platform 5xx, not only 502, 503, and 504.** A full test run showed the local edge runtime answering one scan with its own 500 (`WorkerAlreadyRetired`: the request reached a worker it had just retired after a resource limit). The simulator counted that as a failed scan, so the 50-device check failed with 249 of 250 accepted.

It now resends the identical body in these cases:

- any 5xx whose body isn't the scan function's `{ error: { code } }` shape;
- 546, the hosted runtime's resource-limit status.

Resending is safe: if the first attempt committed, the exact-replay check returns the original entry. The function's own `internal_error` is still not retried, so real server faults keep surfacing. The `nfr` check lines now say what actually happened, including error codes, rather than fixed text.

## 2026-12-08 (Phase 8, backend deployed)

**Production Auth settings live in `config.toml` under `[remotes.production]`.** Pushing the plain local config would have switched off email confirmation and two-step login (TOTP) on the hosted project, along with other local-only conveniences. The overrides keep the hosted values everywhere, and `supabase config push` changed only two things: self-signup is off and passwords need 12 characters. `site_url` stays as the hosted default until the web app's domain is final.

**What was pushed, and what wasn't.**

- **Pushed:** the 7 migrations and the 5 Edge Functions.
- **Never pushed:** `seed.sql` and its local test accounts. The live project starts with no users, devices, or items.
- **Verified on the live project:**
  - Every function answers in the API's error format.
  - `verify` reads the database with no sign-in.
  - Anonymous callers can read only items, ledger entries, and devices.
  - Anonymous callers get `permission denied` on every other table and on both ledger functions.

**The web app's security headers live in `vercel.json`.**

- **CSP:** self only, plus the Supabase project for API calls.
- **Framing:** none allowed.
- **HTTPS:** enforced through HSTS.
- **Camera:** only for this site, for QR scans.

The policy was tested by serving the production build locally with the same headers. Every page worked, and nothing was blocked.

## 2026-12-10 (Phase 8, web app deployed)

**Vercel builds from the repository root.** Vercel's monorepo detection set the root directory to `apps/web`. From there, `npm run build -w apps/web` finds no workspace, and the repo-root `vercel.json` (with the security headers) doesn't apply. The project's Root Directory was cleared, and the README says to leave it at the root.

**The production domain is public, and previews stay behind Vercel sign-in.** The verifier is for anyone. Per-deployment and team-scoped URLs keep Vercel's Deployment Protection.

**Supabase's site URL is the deployed app**, so password-reset and invitation emails link to it. Like the other production settings, it lives in `[remotes.production]` in `config.toml`. After the push, `supabase config diff` shows no difference between the repo and the live project.

**What was verified after the deploy:**

- the security headers on the production domain;
- SPA deep links, and 404 for missing assets;
- a bundle built against the hosted project, with only the publishable key;
- the backend accepting the site's cross-origin requests;
- public verify working with no sign-in;
- the owner's admin sign-in.

The in-app browser couldn't open external sites, so the live pages weren't clicked through by automation. The same build was tested under the same headers locally.

## 2026-12-10 (CI)

**One GitHub Actions job runs exactly what the project runs locally.** The steps are:

- format, lint, and typecheck;
- a check that regenerating the test vectors changes nothing;
- the web build;
- `npm test` against a local Supabase stack started in the runner.

It runs on every push to `main` and every pull request.

- **Permissions:** the token is read-only.
- **Pinned actions:** each action is pinned to a full commit SHA, and none is a release under two weeks old (`setup-node` is v7.1.0, not the 8-day-old v7.2.0).
- **No accounts or secrets:** the local stack's keys come from `supabase status` inside the runner.
- **Cold-start guard:** if the edge runtime isn't serving after a cold start, the job restarts the stack once, which is the problem seen locally.

**Checks are judged by exit code, never by reading their last line.** A rehearsal on a fresh clone caught a `deno lint` failure that had been passing unnoticed since Phase 7, because deno prints "Checked N files" either way. It's fixed, and the Phase 7 test report carries a correction.
