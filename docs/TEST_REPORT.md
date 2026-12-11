# Test report

Phase 7 review, 2026-12-01: a strict review of the whole codebase, a security review, the non-functional requirements measured, dead code removed, and an attribution audit.

> **Correction (2026-12-10).** The "lint clean" result below was wrong. From this review onward, `deno lint` failed on one file, `supabase/functions/_shared/requests.ts`: a lint exception had become separated from the regex it covered. The lint checks were read from the last line of output, which deno prints whether or not it found problems. Setting up CI showed the failure. It was fixed in commit `53f68f0`, the code's behaviour didn't change, and CI now judges every check by its exit code.

## Summary

| Area                        | Result                                                                                    |
| --------------------------- | ----------------------------------------------------------------------------------------- |
| Test suites                 | 589 tests, all passing, twice in a row from a clean database                              |
| Lint, format, typecheck     | Clean (ESLint, deno lint, Prettier, `tsc` for core, web, and simulator, `deno check`)     |
| Non-functional requirements | All four pass (below)                                                                     |
| Security review             | 24 findings fixed (3 high, 6 medium, 15 low); 12 recorded as recommendations or decisions |
| Dead code, TODOs            | Removed; there are no TODO, FIXME, XXX, or HACK comments                                  |
| Attribution                 | None in any file or commit message; every commit is the owner's identity                  |

Environment: macOS, local Supabase in Docker Desktop (Postgres 17, the Supabase edge runtime), Node 24.6, Deno 2.9, Google Chrome. All numbers below come from this one laptop running the whole stack.

## Test suites

Run everything with `npm test` (the local stack must be running).

| Suite                  | Command                  | What it covers                                                                                                                                                          | Tests |
| ---------------------- | ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- |
| pgTAP                  | `npm run test:db`        | Privileges, canonical JSON and hashes against the vectors, the append function and its constraints, RLS for every role, the seed, the anomaly engine, Phase 7 hardening | 176   |
| Core (Node and Chrome) | `npm run test:ts`        | Canonical encoding, hashing, Ed25519, payload rules, `verifyChain` (including property tests), anomaly rules, row adapters                                              | 309   |
| Core vs Postgres       | `npm run test:ts`        | Library-signed scans appended through the real RPC and verified from anonymous reads                                                                                    | 6     |
| Web (Chrome)           | `npm run test:ts`        | Browser verification of honest and tampered records, the Web Crypto key store, anomaly wording, tag parsing, the record view, the scanner fallback                      | 41    |
| Simulator              | `npm run test:ts`        | PEM keys, config resolution, the tamper guard, route plan, statistics, fork detection                                                                                   | 24    |
| Simulator vs stack     | `npm run test:ts`        | Setup, a journey, all five attacks, and a small load run against the local stack                                                                                        | 9     |
| Core under Deno        | `npm run test:deno`      | The core library in the Edge Function runtime                                                                                                                           | 5     |
| Edge Functions         | `npm run test:functions` | Request validation, body limits, paged chain reads, and a 30-step integration run of every endpoint and anomaly rule                                                    | 19    |

The suite now runs repeatedly without a database reset. A seed test used to count assignments that other suites create.

## Non-functional requirements

Measured with `npm run sim -- nfr`, which reruns all of this and prints a pass or fail for each requirement.

| Requirement                                        | How it was measured                                                                                                                                           | Result                                                                                                                                                                                                                             |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A scan completes in under 2 s                      | 30 sequential scans by one device, each on its own item                                                                                                       | **Pass.** Round trip p50 18 ms, p95 23 ms, max 26 ms. End to end, including reading the head and signing: max 28 ms.                                                                                                               |
| 50 devices without degradation                     | 50 devices at once, 4 scans each, every device on a different item each round (200 scans). Then 50 devices racing for 5 chains (250 scans).                   | **Pass.** No errors, no forks, every chain verifies. Separate items: p95 549 ms, max 693 ms. Racing: p95 325 ms.                                                                                                                   |
| 100% of duplicates rejected within the 60 s window | Per item: one scan, then 3 byte-for-byte replays and 3 freshly signed re-scans from the same device. Plus 10 scans from one device fired at the same instant. | **Pass.** 69 of 69 duplicates rejected. 1 of the 10 simultaneous scans recorded. No chain gained an entry. A different device inside the window is still recorded.                                                                 |
| Public verify works without signing in             | `GET /verify` with no headers, and with only the publishable key; anonymous reads of every table                                                              | **Pass.** 200 both ways; the record recomputes in the client. No operator identity in the response. Anonymous callers see no rows in profiles, ledger_entry_operators, device_assignments, anomalies, or checkpoint_transit_times. |

What the numbers mean:

- **Latency rises with concurrency because requests queue.** The local stack handles about 110 scans/s. With 50 in flight, each waits behind the others: 50 ÷ 110/s ≈ 450 ms, which matches the observed p50 of 341 ms. Latency stays well inside 2 s with zero errors, which is how "without degradation" is judged here. It isn't flat: p95 is 23× the single-device figure.
- **The racing run is a stress test, not a real scenario.** Ten devices scanning the same physical item at the same instant can't happen. Each request still finishes in under 2 s (p95 325 ms). But a scan that keeps losing the race to append to the head can take up to 5 s end to end (p95 3.0 s) before it lands. There are still zero forks.
- **The 60 s window is per device, enforced by the database.** An exclusion constraint on `[created_at, created_at + 60 s)` per item and device, covered by pgTAP, so it holds even if the API were bypassed.
- **Per-scan cost grows with chain length.** It's about 0.6 ms per existing entry, because the broken-chain rule re-verifies the whole chain on every scan (as the Phase 4 spec asked). Scans stay under 2 s up to roughly 3,000 entries per item.

## Security review

Two reviewers worked in parallel, read-only, each without the other's or the author's conclusions: one on the database and Edge Functions, one on the web app, the core library, and the simulator. The database reviewer also confirmed grants and policies with queries against the running database. Every finding was then checked against the code before anything changed.

### Fixed

| #   | Severity | Finding                                                                                                                                                                     | Fix                                                                                                                                    | Test                                                           |
| --- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| 1   | High     | An operator could send a forged scan through any device and log a public `signature_mismatch` that flagged any item. With open signup, that was anyone.                     | The scan function checks the device assignment before the signature (403, nothing logged). Self-signup is off.                         | Functions integration                                          |
| 2   | High     | Admins could edit a device's location, coordinates, or route position after it had scanned, silently rewriting where past scans happened.                                   | Those fields are fixed once the device has a ledger entry; the name stays editable. The verify page says these come from the registry. | pgTAP 07                                                       |
| 3   | High     | A revoke that waited behind a scan's lock got the transaction's start time, so a legitimate entry looked "accepted after revocation" and the chain read as broken for good. | `revoked_at` is the clock after the lock is held, at millisecond precision, plus 1 ms.                                                 | pgTAP 07, core                                                 |
| 4   | Medium   | Admins and the service role could set `items.status` directly, hiding a flag while anomalies were open.                                                                     | No API role can write it. It's derived from open anomalies.                                                                            | pgTAP 04, 07                                                   |
| 5   | Medium   | A concurrent anomaly insert and resolve could leave an item `ok` with an open anomaly.                                                                                      | The status sync locks the item row and recomputes from what's committed.                                                               | pgTAP 07 (the recompute; the race itself isn't reproduced)     |
| 6   | Medium   | PostgREST's 1,000-row cap cut long chains short. They looked truncated, every scan raised `broken_chain`, and the travel rules lost the previous entry.                     | Chains are read in pages. `verify` answers `413 chain_too_long` past 10,000 entries.                                                   | Functions unit (a fake server capped at 3 rows)                |
| 7   | Medium   | A secret key placed in `VITE_SUPABASE_PUBLISHABLE_KEY` would be bundled before the runtime check could refuse it.                                                           | `vite.config.ts` refuses to build or serve with one.                                                                                   | Manual: the build refused a `sb_secret_` key                   |
| 8   | Medium   | Closing the scanner while the camera permission prompt was open left the camera running.                                                                                    | The late stream is stopped.                                                                                                            | None (no camera in headless tests)                             |
| 9   | Medium   | Weak local Auth: open signup and 6-character passwords.                                                                                                                     | Signup off, 12-character minimum.                                                                                                      | Manual: signup returns `signup_disabled`                       |
| 10  | Low      | The service role had INSERT, UPDATE, and DELETE grants nothing used.                                                                                                        | Revoked. It reads and runs the two append functions.                                                                                   | pgTAP 07                                                       |
| 11  | Low      | New functions were executable by PUBLIC (so anon) unless their migration revoked it.                                                                                        | A global default revoke.                                                                                                               | pgTAP 07                                                       |
| 12  | Low      | The body-size limit trusted Content-Length.                                                                                                                                 | The limit is counted while streaming, and invalid UTF-8 is rejected.                                                                   | Functions unit                                                 |
| 13  | Low      | Integers above 2³¹ − 1 caused 500s on 32-bit columns.                                                                                                                       | Capped in validation.                                                                                                                  | Functions unit                                                 |
| 14  | Low      | Public text accepted control characters and text-direction overrides, which can spoof what's displayed.                                                                     | Rejected (notes may keep line breaks).                                                                                                 | Functions unit                                                 |
| 15  | Low      | The transit lookup built a PostgREST filter from interpolated ids.                                                                                                          | The ids are checked as UUIDs first.                                                                                                    | Code review                                                    |
| 16  | Low      | A browser key that didn't match the registered device would be logged publicly as a forgery.                                                                                | The signature is checked locally against the registered key before sending.                                                            | Code review                                                    |
| 17  | Low      | A double click could submit a scan twice.                                                                                                                                   | An in-flight guard set before any await.                                                                                               | Code review                                                    |
| 18  | Low      | `verifyChain` threw on a negative timestamp, and an unreadable revocation time skipped the revocation check.                                                                | Reported as malformed; an unreadable revocation fails closed.                                                                          | Core                                                           |
| 19  | Low      | Browsers without `String.isWellFormed` (Safari before 16.4) would show every chain as broken.                                                                               | Core checks for lone surrogates itself.                                                                                                | Core (property test against the built-in, and with it removed) |
| 20  | Low      | "Last seen" on a broken record came from an entry that failed.                                                                                                              | It uses the last entry that verified.                                                                                                  | Web                                                            |
| 21  | Low      | The tamper-db local-only guard could be redirected with `?host=`.                                                                                                           | Host and hostaddr parameters are refused.                                                                                              | Simulator                                                      |
| 22  | Low      | An existing keystore directory wasn't tightened to 0700.                                                                                                                    | It's chmodded on every write.                                                                                                          | Simulator                                                      |
| 23  | Low      | Copy overclaimed ("Nothing is taken on trust").                                                                                                                             | Reworded. The verify page says what a browser check can't prove.                                                                       | Code review                                                    |
| 24  | Low      | `engines.node` allowed Node versions that can't run the `.ts` simulator directly.                                                                                           | Now `>=22.18`.                                                                                                                         | n/a                                                            |

### Not fixed: recommendations and owner decisions

| Topic                                                                                                                         | Why it's not fixed here                                                                                   | Suggested next step                                                                            |
| ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Who submitted a rejected scan                                                                                                 | Needs a new admin-only table. Finding 1 already narrows it to the device's assigned operators.            | Add an `anomaly_reporters` table like `ledger_entry_operators`.                                |
| Rate limiting on `/scan` and `/verify`                                                                                        | Belongs at the platform or gateway.                                                                       | Phase 8.                                                                                       |
| CORS limited to the app's origin                                                                                              | Deployment config. Bearer tokens mean it isn't a CSRF risk today.                                         | Phase 8, with an allowed-origins setting.                                                      |
| Anyone can read every item, device, and entry                                                                                 | Public reads were a Phase 1 design decision.                                                              | Decide whether to serve only verify-by-tag.                                                    |
| Admin MFA and invite-only Auth on the hosted project                                                                          | Hosted settings. Requiring MFA locally would block the seed admin.                                        | Phase 8: TOTP, and require `aal2` in `private.is_admin()`.                                     |
| Scans whose anomaly check failed aren't re-checked                                                                            | Needs a background job (deferred since Phase 4).                                                          | A scheduled sweep.                                                                             |
| The verifier's trust root is the server's own response                                                                        | A server that controls the device registry and the head can't be caught by recomputation alone.           | Publish chain-head digests and device key fingerprints somewhere independent (Phase 8 option). |
| New accounts default to the operator role                                                                                     | Harmless with signup off and assignment required. "No role until assigned" would change the data model.   | Revisit if self-signup ever returns.                                                           |
| The key self-test signs under the scan domain tag                                                                             | The probe signature never leaves the function, and that tag is what lets core's strict verifier check it. | None.                                                                                          |
| Core exports nothing outside core uses (`randomBytes`, `KEY_RE`, `DOMAIN_TAGS`, `domainPrefix`, `TIMESTAMP_RE`, `SCAN_RULES`) | They're the shared library's documented API.                                                              | None.                                                                                          |
| 108 key files for devices the reset database no longer has                                                                    | Deleting key material is the owner's call.                                                                | `npm run sim -- prune --yes`                                                                   |
| Per-scan cost grows with chain length (above)                                                                                 | The rule re-verifies the full chain, as specified.                                                        | Incremental checkpoints if chains ever reach thousands of entries.                             |

### Checked and found sound

- **RLS and roles:** RLS is enabled on every public table (confirmed in the database). Anonymous callers can read only items, ledger entries, and devices. Operators see only their own profile, device assignments, and `ledger_entry_operators` rows. No role can change its own role.
- **Ledger writes:**
  - No role, including the service role, can write the ledger tables directly, and triggers make them append-only.
  - Only the service role can run `append_ledger_entry` and `record_anomalies`.
  - Every `SECURITY DEFINER` function pins `search_path`.
  - No role can move a chain head except through the append function.
- **Cryptography:** canonical JSON matches RFC 8785 for the supported subset. Every signature and hash input starts with a versioned domain tag. Ed25519 is verified strictly, rejecting malleable signatures and small-order keys. The test vectors are unchanged by this phase.
- **The browser verifier:**
  - It ignores the server's `integrity` result.
  - It requires the record to be for the tag that was asked for.
  - Server status and anomalies can only make the verdict worse.
- **Secrets and identity:**
  - No secrets are committed, and the only key in the web bundle is the publishable key.
  - Unexpected errors return a generic 500 and are logged only on the server.
  - No public response contains operator identity.
- **Browser keys:** device keys are non-extractable, and an imported key must match the registered public key.
- **Web security:** no `innerHTML`; the post-login redirect accepts only same-app paths; scanned URLs are parsed for the tag and never followed.
- **Dependencies:** `npm audit` reports 0 vulnerabilities. The Edge Function imports are pinned to exact versions.

## Code hygiene

- **Removed:**
  - an unused severity-label map;
  - two unused icons;
  - an unused re-export;
  - the simulator's `bin` entry, which couldn't work because the CLI isn't executable;
  - exports that only their own module used.
- **Comments corrected:** two that overstated what's wiped from memory, and two that misdescribed row types.
- **No TODO, FIXME, XXX, or HACK comments** anywhere.
- **Lint and type checks:** ESLint (with React hook rules), deno lint, Prettier, `tsc` for every TypeScript project, and `deno check` for every function all pass.

## Attribution audit

- All 8 commits before this phase's are authored and committed by the owner's identity, and this one is made the same way.
- No commit message or tracked file contains attribution trailers or tool credits. The only match for the audit's search terms is the project rules file's own rule against them.
- Local editor tooling folders are excluded from git.
