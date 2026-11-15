# Decisions

A short log of engineering decisions, newest at the bottom. Pending decisions are listed under "Open questions" in `docs/PLAN.md`.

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
