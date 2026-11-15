# SecureChain

Tamper-evident supply chain verification. Physical items move through checkpoints. Every scan is signed by a registered checkpoint device and appended to a per-item, hash-chained custody ledger. Anyone can publicly verify an item's history.

## Project

- **Stack:** React + TypeScript + Vite frontend (deployed on Vercel). Supabase for Postgres, Auth, Row-Level Security, and Edge Functions (Deno/TypeScript). Ed25519 for device signatures. SHA-256 hash-chaining for the ledger.
- **Terminology:** blockchain-inspired, NOT a distributed blockchain. Never describe it as a blockchain in code, comments, docs, UI copy, or commit messages. Say "hash-chained custody ledger" or "custody chain".
- **Roles:**
  - `operator`: logs in and submits scans.
  - `admin`: logs in, registers devices and items, revokes devices, reviews anomalies.
  - public verifier: no login, reads and verifies an item's history.
- **Plan and decisions:** follow the phases in `docs/PLAN.md`. Record decisions in `docs/DECISIONS.md`.

## Repository layout (target)

```
apps/web/              React + Vite frontend (public verifier, operator, admin)
packages/core/         Shared pure-TS library: canonical encoding, hashing, Ed25519,
                       chain building/verification, anomaly rules
supabase/migrations/   SQL migrations (schema, RLS, triggers)
supabase/functions/    Edge Functions (Deno)
tools/simulator/       Checkpoint device simulator CLI (Node)
docs/                  PLAN.md, DECISIONS.md
```

## Security invariants

- Device private keys never leave the device. They are never stored in the database, never sent to the server, and never committed. Only public keys get registered.
- Ledger rows are written only by the `submit-scan` Edge Function. RLS gives clients no INSERT, UPDATE, or DELETE on ledger tables, and triggers make ledger rows append-only.
- Use audited libraries for crypto primitives (`@noble/curves`, `@noble/hashes`). Never hand-roll crypto.
- Everything that is signed or hashed goes through the single canonical encoder in `packages/core`. Never sign or hash ad-hoc `JSON.stringify` output.
- Every signature and hash input starts with a versioned domain-separation tag (e.g. `securechain/v1/scan`).
- The public verifier re-checks hashes and signatures in the browser. It never trusts a server-provided "valid" flag.
- Service-role / secret keys stay server-side only. Never expose them through `VITE_*` variables.

## Working style

- Work autonomously. Make reasonable engineering decisions yourself and note them briefly in `docs/DECISIONS.md`.
- Only stop and ask the owner when:
  1. credentials, accounts, or secrets are needed;
  2. an action is destructive or irreversible (dropping data, force-pushing, deleting files the owner wrote);
  3. an ambiguity would change the data model or security design.
- Never commit secrets. Use `.env.local` and keep `.env.example` with placeholders only.
- Write tests for all crypto, hashing, and ledger logic. Run tests before each commit.
- Commit at the end of each phase using conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`).

## Attribution (strict)

- Never add "Co-Authored-By", "Generated with", or any reference to Claude, Anthropic, or AI to commit messages, PR descriptions, code comments, README, or any file.
- Commits must use the owner's local git identity only. Never set or override `user.name` / `user.email`, and never pass `--author`.

## Commands

To be filled in as tooling lands in Phase 1.
