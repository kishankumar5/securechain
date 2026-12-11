# SecureChain

[![CI](https://github.com/kishankumar5/securechain/actions/workflows/ci.yml/badge.svg)](https://github.com/kishankumar5/securechain/actions/workflows/ci.yml)

Tamper-evident custody records for physical goods. Every time an item passes a checkpoint, a registered checkpoint device signs the scan with its Ed25519 key, and the scan is appended to that item's hash-chained custody ledger. Anyone can open an item's public record and check the whole history in their own browser: every signature, every hash, and every link back to the item's genesis anchor.

There's no distributed ledger involved: it's one database, made append-only and tamper-evident by its hash chain.

Live: **https://securechain-ochre.vercel.app**. Search a tag to verify its custody record.

## How it works

- **Devices sign.** Each checkpoint device holds an Ed25519 private key that never leaves it; only the public key is registered.
- **Entries chain.** Each entry's signed message includes the hash of the entry before it, so changing any entry breaks every later link. The exact byte formats and test vectors are in [`docs/FORMATS.md`](docs/FORMATS.md).
- **The database enforces order.** Entries go in through one Postgres function that locks the item, checks the head, and appends. Triggers make the ledger append-only, and unique constraints make a fork impossible.
- **Every scan is checked against anomaly rules.** The rules cover impossible travel, a skipped checkpoint, moving backwards, a broken chain, and forged signatures. A hit flags the item for an admin to review.
- **Verifiers trust nothing.** The public page recomputes every hash and signature in the browser and ignores the server's own verdict.

## Stack

| Part              | What                                                                             |
| ----------------- | -------------------------------------------------------------------------------- |
| `apps/web`        | React + TypeScript + Vite: public verifier, operator scan station, admin console |
| `packages/core`   | Shared TypeScript: canonical JSON, SHA-256, Ed25519 (`@noble/*`), `verifyChain`  |
| `supabase/`       | Postgres schema, RLS, the append function, Edge Functions (Deno), pgTAP tests    |
| `tools/simulator` | Device simulator CLI for demos, attack scenarios, and load tests                 |

The API is described in [`docs/API.md`](docs/API.md), the build plan in [`docs/PLAN.md`](docs/PLAN.md), and the reasoning behind the design in [`docs/DECISIONS.md`](docs/DECISIONS.md).

## Getting started

You need Node 24, Docker Desktop (running), Google Chrome, and Deno 2 (for the Edge Function tests).

```bash
npm install
npm run db:start
```

`db:start` applies the migrations and the local seed on first run. Then create `.env.local` from `.env.example`, filling in the two `VITE_` values from:

```bash
npx supabase status
```

Start the web app at <http://127.0.0.1:5173>:

```bash
npm run dev
```

Run every test suite (it needs the local stack):

```bash
npm test
```

GitHub Actions runs the same checks on every push to `main` and every pull request (`.github/workflows/ci.yml`):

- format, lint, and typecheck;
- a check that the shared test vectors are unchanged;
- the web build;
- the full test suite, against a local Supabase stack started inside CI.

The local seed has two accounts, which work only against the local stack: `admin@example.com` / `local-dev-admin` and `operator@example.com` / `local-dev-operator`.

## Deployment

Production runs on Supabase (database, Auth, Edge Functions) and Vercel (the web app). The steps below are how the live site was deployed. Every command that changes the hosted project has a read-only preview: run that first.

### Supabase

1. Sign in and link the repo to the project. Linking asks for the project's database password.

   ```bash
   npx supabase login
   ```

   ```bash
   npx supabase link --project-ref <project-ref>
   ```

2. **Auth settings.** Preview, then push:

   ```bash
   npx supabase config diff
   ```

   ```bash
   npx supabase config push
   ```

   The `[remotes.production]` section of `supabase/config.toml` keeps the hosted project's own values and changes only three things:
   - self-signup is off;
   - passwords need 12 characters;
   - the site URL is the web app.

   Without that section, a push would apply local-development settings, such as turning off email confirmation and two-step login. So always read the diff first.

3. **Database.** This applies the migrations only. `seed.sql` and its local test accounts never go to production. Preview with `--dry-run`.

   ```bash
   npx supabase db push --remote
   ```

4. **Edge Functions.** This bundles all five with the shared `packages/core` code. `verify_jwt = false` comes from `config.toml`, because the functions authenticate callers themselves.

   ```bash
   npx supabase functions deploy
   ```

5. **First admin.** There's no self-signup, so create the account in the Supabase dashboard:
   - In **Authentication → Users → Add user**, use a password of 12 or more characters and tick **Auto Confirm User**.
   - In the SQL Editor, promote the account:

   ```sql
   update public.profiles set role = 'admin'
   where id = (select id from auth.users where email = 'you@example.com');
   ```

   Admins then create operator accounts the same way (they stay operators) and assign devices to them in the admin console.

### Vercel

- **Import:** import the GitHub repo with the **Root Directory left at the repository root**, not `apps/web`. `vercel.json` lives at the root, and from `apps/web` the build fails with "No workspaces found".
- **Build settings:** leave the build, output, and install overrides off. `vercel.json` sets them, along with SPA routing and the security headers.
  - The headers are a Content-Security-Policy that allows only the site and the Supabase project, HSTS, deny-framing, nosniff, and camera access for this site only.
  - If the Supabase project changes, update `connect-src` in the CSP.
- **Environment variables:**
  - `VITE_SUPABASE_URL` is the project URL.
  - `VITE_SUPABASE_PUBLISHABLE_KEY` is the **publishable** key. The build refuses to run with a secret key here.
- **Deployment Protection:** keep the production domain public, because the verifier is for anyone. Preview deployments can stay behind Vercel sign-in.

### Checking a deploy

- **Headers:** `curl -I https://<your-site>/` should show the CSP and the other security headers.
- **Public verify:** `/verify/<tag>` should work without signing in.
- **Admin access:** signing in as the admin should open the admin console.
- **Simulator (optional):** create an operator account, then set `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, and the four `SIM_*` variables (see "Pointing the simulator elsewhere"). It writes real records to production, so use tags you're happy to keep.

## Demo script

This runs the whole system end to end against the local stack: a legitimate journey, five attacks that each get caught, and a load test. Allow about 10 minutes. Use two terminals: one for the web app, one for the simulator.

### 1. Start clean

```bash
npm run db:reset
```

```bash
npm run dev
```

Open <http://127.0.0.1:5173>. Keep the tab open; you'll come back to it after each step.

### 2. Register the checkpoints

```bash
npm run sim -- setup
```

The simulator creates four checkpoint devices through the API: Shenzhen, Long Beach, Denver, and Boston.

- Each key pair is generated locally. Only the public key is sent; the private keys go to `tools/simulator/.keys/`, which is gitignored.
- The devices are assigned to the seed operator.
- Minimum transit times are configured between them. They're time-compressed to 2 s per leg, so the demo doesn't take days.

Sign in as the admin and open **Admin → Devices** to see them.

### 3. A legitimate journey

```bash
npm run sim -- journey DEMO-001
```

The item is registered and then scanned at each checkpoint in order, a few seconds apart. Every check should pass: four scans recorded, no anomalies, and the chain verified locally.

Open <http://127.0.0.1:5173/verify/DEMO-001>. The record shows **Verified**, with four entries, each linked to the one before it, back to the genesis anchor.

### 4. Five attacks

Each attack uses a fresh tag and checks its own outcome. It prints ✓ for each expectation, and the command fails if the attack isn't caught.

| Command                                            | What it tries                                                 | What should happen                                                               | Verify page           |
| -------------------------------------------------- | ------------------------------------------------------------- | -------------------------------------------------------------------------------- | --------------------- |
| `npm run sim -- attack DEMO-002 skip-checkpoint`   | Starts the route at checkpoint 2                              | Recorded, `skipped_checkpoint` raised                                            | Flagged               |
| `npm run sim -- attack DEMO-003 impossible-travel` | Shenzhen, then Long Beach a few milliseconds later            | Recorded, `impossible_travel` raised                                             | Flagged               |
| `npm run sim -- attack DEMO-004 forged-signature`  | A scan signed with a key that isn't the device's              | Refused (`422 invalid_signature`); the attempt is logged as `signature_mismatch` | Flagged, chain intact |
| `npm run sim -- attack DEMO-005 replay`            | Resends a recorded scan byte for byte, then re-signs it       | Both answered with the original entry; nothing new is recorded                   | Verified, one entry   |
| `npm run sim -- attack DEMO-006 tamper-db`         | Edits a recorded scan directly in Postgres, bypassing the API | `verifyChain` finds the broken entry; the next scan raises `broken_chain`        | Chain broken          |

On the `tamper-db` step:

- It plays an attacker with direct database access. It switches off the append-only trigger for one transaction and backdates a scan's timestamp. It only ever runs against a local database.
- On <http://127.0.0.1:5173/verify/DEMO-006>, the browser recomputes the chain itself. It marks that entry as failed and everything after it as untrusted.

### 5. Review the anomalies

In the web app, open **Admin → Review queue**. The anomalies from step 4 are listed most severe first. Resolve one, for example the skipped checkpoint on DEMO-002 with a note, and DEMO-002's record goes back to **Verified**. Resolving the anomaly doesn't repair DEMO-006: a broken chain stays broken, because the browser recomputes it every time.

### 6. Scan from the browser (optional)

Sign in as the operator and open **Scan**. The simulator's devices show "No key here", because their keys are on disk, not in this browser.

1. Pick **Store receiving scanner**.
2. Choose **Import key file**, and select that device's `.pem` file from `tools/simulator/.keys/` (the device ids are printed by `setup`).
3. Scan `DEMO-002`.

Because Boston is checkpoint 4, the scan skips checkpoint 3 and raises a new anomaly.

### 7. Load test

```bash
npm run sim -- load
```

Fifty devices scan five items at once, so about ten devices race for every chain. Losers of each race get `stale_head` and re-sign against the new head.

The report shows the p50 and p95 latency of each scan round trip, and the end-to-end latency including retries. It then checks every chain:

- no forks;
- sequence numbers are contiguous;
- every link points at the entry before it;
- `verifyChain` passes;
- each chain holds exactly the scans that were accepted.

Use `--devices` and `--items` to change the mix.

To measure the non-functional requirements and get a pass or fail for each, run:

```bash
npm run sim -- nfr
```

It checks scan latency, 50 concurrent devices, duplicate rejection, and public verify. `docs/TEST_REPORT.md` has the latest results.

### 8. Clean up

```bash
npm run db:reset
```

The reset removes the simulator's devices from the database. The next `setup` notices and registers a fresh route. To list the key files left behind for devices that no longer exist, run `npm run sim -- prune`; add `--yes` to delete them.

### Pointing the simulator elsewhere

The simulator reads its settings from the environment and `.env.local`, falling back to `npx supabase status` for the local stack. For a hosted project:

- set `SUPABASE_URL` and `SUPABASE_PUBLISHABLE_KEY`;
- set `SIM_ADMIN_EMAIL`, `SIM_ADMIN_PASSWORD`, `SIM_OPERATOR_EMAIL`, and `SIM_OPERATOR_PASSWORD`.

It never needs the secret key, and `tamper-db` refuses to run against anything but a local database. `npm run sim -- --help` lists every option.
