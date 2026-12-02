# Edge Function API

Base URL: `<SUPABASE_URL>/functions/v1`. Locally, that's `http://127.0.0.1:54321/functions/v1`.

Every function answers CORS preflight (`OPTIONS` → 204). All bodies are JSON. Byte values (hashes, signatures, keys) are lowercase hex.

## Authentication

Send the user's Supabase access token as `Authorization: Bearer <token>`. Each function checks the token with Supabase Auth and loads the caller's role from `profiles`. `verify_jwt` is off in `config.toml` because the functions do this themselves.

Self-signup is off (`enable_signup = false`). Admins create accounts; a new account is an operator, and an operator can only scan from devices an admin has assigned to them.

| Function          | Who                    |
| ----------------- | ---------------------- |
| `scan`            | signed-in **operator** |
| `verify`          | anyone (no token)      |
| `register-device` | **admin**              |
| `register-item`   | **admin**              |
| `anomalies`       | **admin**              |

## Errors

Every error has the same shape:

```json
{
  "error": {
    "code": "stale_head",
    "message": "Human-readable text",
    "details": { "current_seq": 3 }
  }
}
```

`details` is optional. Clients should branch on `code`, not on `message`.

| Status | `code`                                                                                                                                 |
| ------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | `invalid_json`, `invalid_request`, `invalid_payload`, `invalid_scan`, `invalid_public_key`, `private_key_not_allowed`, `item_mismatch` |
| 401    | `unauthorized`                                                                                                                         |
| 403    | `admin_required`, `operator_required`, `device_revoked`, `scan_not_permitted`                                                          |
| 404    | `unknown_device`, `unknown_tag`, `item_not_found`, `anomaly_not_found`, `not_found`, `route_not_found`                                 |
| 405    | `method_not_allowed` (with an `Allow` header)                                                                                          |
| 409    | `stale_head`, `nonce_reused`, `duplicate_scan`, `device_exists`, `tag_exists`, `anomaly_already_resolved`                              |
| 413    | `payload_too_large` (bodies are limited to 16 KiB, counted while reading), `chain_too_long` (verify: more than 10,000 entries)         |
| 422    | `invalid_signature`, `timestamp_out_of_range`                                                                                          |
| 500    | `internal_error` (details are logged server-side, never returned)                                                                      |

## `POST /scan`

A checkpoint device, operated by a signed-in operator, submits one signed scan. Build the body with `createSignedScan` from `@securechain/core`, using the item's current head (`current_seq` and `current_head_hash`, from `verify` or the public `items` table).

```json
{
  "device_id": "d0000000-0000-4000-8000-000000000001",
  "seq": 4,
  "prev_hash": "<current_head_hash>",
  "payload": {
    "tag_id": "TAG-0001",
    "device_id": "d0000000-0000-4000-8000-000000000001",
    "timestamp": "2026-11-16T10:00:00.000Z",
    "nonce": "<32 hex>"
  },
  "signature": "<128 hex>"
}
```

The item is found from `payload.tag_id`. An optional `item_id` may be sent, but it must match.

| Result                                                   | Status | Body                                                                                                |
| -------------------------------------------------------- | ------ | --------------------------------------------------------------------------------------------------- |
| Appended                                                 | 201    | `{ entry, item_status, anomalies, anomaly_check }` (see below)                                      |
| Same signed scan already recorded                        | 200    | `{ entry, duplicate: true, reason: "already_recorded" }` (the original)                             |
| Same device scanned this item < 60 s ago                 | 200    | `{ entry, duplicate: true, reason: "scanned_within_window" }` (the original)                        |
| Head moved since signing                                 | 409    | `stale_head`, `details: { current_seq, current_head_hash }`. Re-sign against that head and resubmit |
| Timestamp more than 5 min ahead or 1 h behind the server | 422    | `timestamp_out_of_range`, `details: { reason, skew_ms, … }`                                         |

Checks run in this order:

1. operator role
2. device known and active
3. the caller is assigned to the device (`403 scan_not_permitted` otherwise, before anything is logged)
4. tag known
5. Ed25519 signature. On a mismatch the attempt is logged as a `signature_mismatch` anomaly (and the item is flagged) before the `422 invalid_signature`.
6. exact replay
7. nonce reuse
8. clock window
9. `append_ledger_entry`: the assignment again (inside the transaction), head, 60 s window
10. anomaly rules (below)

On success:

- `item_status` is `"flagged"` if the item has, or just got, an open anomaly; otherwise `"ok"`.
- `anomalies` lists the anomalies this scan raised, or repeated (with a raised `occurrences`).
- `anomaly_check` is `"failed"` only if evaluating the rules errored. The entry is still recorded, and the failure is logged on the server.

A flagged item keeps accepting scans; every scan is recorded.

### Anomaly rules

Each rule is a small pure function in `packages/core/src/rules.ts`. Any finding is stored in `anomalies` and flags the item. An item returns to `ok` when an admin resolves its last open anomaly.

| Rule                 | Severity | Fires when                                                                                                                    |
| -------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `impossible_travel`  | high     | the time since the previous scan (server times) is below the minimum transit time between the two checkpoints                 |
| `skipped_checkpoint` | medium   | `sequence_order` jumps forward by more than one. A first scan counts as coming from position 0                                |
| `out_of_order`       | high     | `sequence_order` goes backwards                                                                                               |
| `broken_chain`       | critical | the item's chain, up to and including this entry, fails `verifyChain`. One open anomaly per item; repeats raise `occurrences` |
| `signature_mismatch` | high     | a scan is rejected for a bad signature. One open anomaly per item and device; repeats raise `occurrences`                     |

The minimum transit time for a checkpoint pair is decided in this order:

1. The admin-configured value in `checkpoint_transit_times` (exact direction first, then the reverse pair). It may be lower than the default, including 0.
2. Otherwise, the great-circle distance between the two checkpoints' coordinates at 900 km/h, with 0 for checkpoints under 1 km apart.
3. Otherwise (no coordinates), no minimum.

Admins manage transit times through the Data API, under RLS:

```
POST /rest/v1/checkpoint_transit_times
{ "from_device_id": "<uuid>", "to_device_id": "<uuid>", "min_transit_seconds": 43200 }
```

Anomaly `details` contain device ids, sequence orders, and timings, never operator identity.

## `GET /verify?tag_id=TAG-0001`

Public. Returns everything needed to verify an item independently:

```json
{
  "item": { "id", "tag_id", "description", "genesis_hash", "current_head_hash", "current_seq", "status", "created_at" },
  "entries": [{ "id", "item_id", "seq", "device_id", "payload", "signature", "prev_hash", "entry_hash", "created_at" }],
  "devices": [{ "id", "name", "location", "lat_e6", "lon_e6", "sequence_order", "public_key", "status", "revoked_at", "created_at" }],
  "integrity": { "ok": true, "first_broken_index": null, "issues": [], "verified_at": "…", "note": "…" },
  "open_anomalies": [{ "id", "item_id", "ledger_entry_id", "rule", "severity", "details", "status", "occurrences", "created_at", "last_seen_at" }]
}
```

The server computes `integrity` with `verifyChain`. It's a convenience, not a guarantee: verifiers should recompute it from `entries` and `devices`. Operator identity is never included.

All entries are returned, paged past PostgREST's row limit. An item with more than 10,000 entries gets `413 chain_too_long`.

## `POST /register-device` (admin)

```json
{
  "name": "Dock 3 scanner",
  "location": "Reno, NV",
  "sequence_order": 3,
  "public_key": "<64 hex>",
  "lat_e6": 39529633,
  "lon_e6": -119813803
}
```

- The coordinates are optional but must be sent together.
- The key pair is generated on the device (`generateKeyPair`), and only the 32-byte public key is sent. Any field that looks like a private key (`private_key`, `secret…`, `seed`, or a 64-byte key in `public_key`) is refused with `private_key_not_allowed`.
- Malformed or small-order keys get `invalid_public_key`.

Returns `201 { device }`.

## `POST /register-item` (admin)

```json
{ "tag_id": "TAG-0042", "description": "Smartwatch, batch C" }
```

Returns `201 { item, genesis: { seq: 0, hash } }`. The genesis hash is derived from the item's id and tag (`docs/FORMATS.md`) and is the `prev_hash` of the first scan. It's an anchor hash, not a ledger row.

## `GET /anomalies[?item_id=<uuid>]` (admin)

Returns `200 { anomalies: [...] }`: open anomalies, newest first. Each one includes `item.tag_id` and `entry.seq`.

## `POST /anomalies/<id>/resolve` (admin)

```json
{ "note": "Checked on site; scanner clock was wrong." }
```

Returns `200 { anomaly }`, with `resolved_by` and `resolved_at` set by the database. A second resolve gets `409 anomaly_already_resolved`.

## Input rules

These apply to every function:

- Bodies must be JSON objects with only the listed keys.
- Integers (`seq`, `sequence_order`) must be between 1 and 2,147,483,647, the range of the Postgres columns.
- Text shown on the public record (`name`, `location`, `description`) may not contain control characters or Unicode text-direction overrides. Resolution notes may contain line breaks and tabs.
- Once a device has recorded a scan, its `location`, coordinates, and `sequence_order` are fixed (`SC405` through the Data API); register a new device instead. Its `name` can still change.
- `items.status` can't be set directly by any role. It's derived from the item's open anomalies.
