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
