# Byte formats (v1)

This is the source of truth for every byte that gets signed or hashed. Postgres (`supabase/migrations/*_integrity.sql`) and `packages/core` both implement it and must produce identical output for the vectors below. Never change a format in place. Bump the domain tag to `v2` instead.

## Conventions

- **Domain separation:** every hash or signature input starts with an ASCII tag, then one `0x00` byte.
- **Bytes inside JSON:** lowercase hex (hashes are 64 chars, signatures 128).
- **UUIDs inside JSON:** lowercase canonical form (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`). In binary framing, the raw 16 bytes.
- **Timestamps inside JSON:** UTC with milliseconds, e.g. `2026-11-16T10:00:00.000Z` (what `Date.prototype.toISOString()` produces).
- **Integers in binary framing:** big-endian.

## Canonical JSON

RFC 8785 (JCS), restricted to a subset that round-trips exactly through Postgres `jsonb` and JavaScript:

- **Object keys:** lower_snake_case ASCII, matching `^[a-z][a-z0-9_]{0,63}$`. With ASCII-only keys, byte order and UTF-16 order agree.
- **Numbers:** safe integers only, |n| ≤ 2^53 − 1. No fractions, so coordinates are integer micro-degrees (`lat_e6`).
- **Other values:** strings, booleans, `null`, arrays, nested objects.

Input outside the subset is rejected (`SC400`), never silently re-encoded.

## Genesis hash

```
genesis_hash = SHA-256( "securechain/v1/genesis" || 0x00 || item_id[16 bytes] || SHA-256(utf8(tag_id)) )
```

This binds the chain to the item's id and its physical tag. Postgres computes it when an item is inserted. `description` is not included, so it can still be edited.

## Signed message and device signature

The device signs where its entry goes in the chain (`seq`, `prev_hash`) together with the scan payload:

```
signed_message = JCS({ "v": 1, "item_id", "seq", "prev_hash", "device_id", "payload" })
signature      = Ed25519.sign( device_private_key, "securechain/v1/scan" || 0x00 || utf8(signed_message) )
```

The payload is exactly these four string fields, with no others:

| Field       | Rule                                                                             |
| ----------- | -------------------------------------------------------------------------------- |
| `tag_id`    | equals the item's `tag_id`                                                       |
| `device_id` | equals the entry's `device_id` (the signing device)                              |
| `timestamp` | device clock, UTC with milliseconds (`2026-11-16T10:00:00.000Z`), a real instant |
| `nonce`     | 16 random bytes as 32 lowercase hex characters; never reused (unique index)      |

`validateScanPayload` in `packages/core` and `append_ledger_entry` in Postgres enforce the same rules. The whole `signed_message` must be at most 4096 bytes.

Signatures are verified in RFC 8032 / FIPS 186-5 strict mode (noble's `zip215: false`). That rejects:

- non-canonical point encodings;
- `S ≥ L` (malleated signatures);
- small-order public keys, which would otherwise let anyone forge a signature.

`isValidPublicKey` applies the same key checks before a device is registered.

## Entry hash

Fixed-length binary framing, so Postgres can compute the hash without trusting the caller:

```
entry_hash = SHA-256(
  "securechain/v1/entry" || 0x00
  || SHA-256(utf8(signed_message))     -- 32 bytes
  || signature                         -- 64 bytes
  || int64_be(created_at_unix_ms)      --  8 bytes, server receive time
)
```

`created_at` is assigned by Postgres at millisecond precision, so the chain also commits to when the server accepted each scan. Operator identity is deliberately left out, which lets the public recompute every hash.

## Verifying an item

`verifyChain` in `packages/core` does all of this and reports the first broken index:

1. Recompute `genesis_hash` from `item_id` and `tag_id`.
2. For each entry, in `seq` order starting at 1 with no gaps:
   - `prev_hash` equals the previous entry's `entry_hash` (or `genesis_hash` for seq 1);
   - the payload has the shape above and names this item's tag and this entry's device;
   - rebuild `signed_message` from the stored columns and verify `signature` with the device's registered public key;
   - recompute `entry_hash` and compare;
   - check the device was not revoked before `created_at`.
3. The last `entry_hash` equals `items.current_head_hash`.

## Test vectors

Computed independently by `packages/core/scripts/generate-vectors.mjs`, using only Node's built-in crypto (OpenSSL) and its own minimal JCS. The full set, which also includes the RFC 8032 Ed25519 test key, a real scan signature and a complete two-entry chain, is in `packages/core/test/vectors.json`. Those vectors are checked in Node, Chrome and Deno. Postgres checks the values below in `supabase/tests/database/02_canonical_and_hashes.test.sql`.

| Input      | Value                                                                                                                                                                                                                               |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| item_id    | `11111111-1111-4111-8111-111111111111`                                                                                                                                                                                              |
| device_id  | `22222222-2222-4222-8222-222222222222`                                                                                                                                                                                              |
| seq        | `7`                                                                                                                                                                                                                                 |
| prev_hash  | `ab` repeated 32 times                                                                                                                                                                                                              |
| payload    | `{"scanned_at":"2026-11-15T12:00:00.000Z","note":"tab\there \"q\" back\\slash /slash café ✓ 😀 ctl\u0001 del\u007f","count":-42,"big":9007199254740991,"ok":true,"none":null,"nested":{"b":[1,"x",null,{"z":0,"a":[]}],"a":false}}` |
| tag_id     | `TAG-VECTOR-1`                                                                                                                                                                                                                      |
| signature  | bytes `0x00` … `0x3f`                                                                                                                                                                                                               |
| created_at | `2026-11-15T12:00:00.123Z` (1794744000123 ms)                                                                                                                                                                                       |

| Output                             | Value                                                              |
| ---------------------------------- | ------------------------------------------------------------------ |
| SHA-256(signed_message), 430 bytes | `ac2a11ecaef545995f67412b59bb9a79af780e5a5b4a9dba95a94ca20ff7361b` |
| genesis_hash                       | `4ba5dbf623abeadf5691f17241acc19c0ef590020d0126587ccaac11f72a08a6` |
| entry_hash                         | `9d0d3e1fa07fede100c7e70300317905b3861ecdc82fd60b634fb0341cab6ab9` |

## Error codes from `append_ledger_entry`

| SQLSTATE | Meaning                                                                                               |
| -------- | ----------------------------------------------------------------------------------------------------- |
| `SC400`  | malformed input or payload outside the canonical subset                                               |
| `SC403`  | not an operator, operator not assigned to the device, or device revoked                               |
| `SC404`  | unknown item or device                                                                                |
| `SC405`  | attempt to modify append-only or immutable data                                                       |
| `SC409`  | stale chain head (`seq` or `prev_hash` doesn't match). The device re-fetches the head and signs again |
| `SCDUP`  | same item scanned by the same device within 60 seconds, or a reused nonce or signature                |

PostgREST returns these as HTTP 400 with the code in the body. The `scan` Edge Function maps them to HTTP errors (`docs/API.md`).
