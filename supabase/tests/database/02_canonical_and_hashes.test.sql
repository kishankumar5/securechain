-- Canonical encoding and hash functions, checked against vectors computed
-- independently with Node's built-in crypto and a JavaScript JCS encoder.
-- packages/core must reproduce the same vectors (docs/FORMATS.md).
begin;
create extension if not exists pgtap with schema extensions;
select plan(16);

-- Vector 1: signed message with escapes, non-ASCII, nesting, max safe integer.
select is(
  encode(sha256(convert_to(private.signed_message(
    '11111111-1111-4111-8111-111111111111',
    7,
    decode(repeat('ab', 32), 'hex'),
    '22222222-2222-4222-8222-222222222222',
    '{"scanned_at":"2026-11-15T12:00:00.000Z","note":"tab\there \"q\" back\\slash /slash café ✓ 😀 ctl\u0001 del\u007f","count":-42,"big":9007199254740991,"ok":true,"none":null,"nested":{"b":[1,"x",null,{"z":0,"a":[]}],"a":false}}'::jsonb
  ), 'UTF8')), 'hex'),
  'ac2a11ecaef545995f67412b59bb9a79af780e5a5b4a9dba95a94ca20ff7361b',
  'signed message matches the JavaScript JCS vector byte for byte'
);

-- Vector 2: genesis hash.
select is(
  encode(private.genesis_hash('11111111-1111-4111-8111-111111111111', 'TAG-VECTOR-1'), 'hex'),
  '4ba5dbf623abeadf5691f17241acc19c0ef590020d0126587ccaac11f72a08a6',
  'genesis_hash matches the Node vector'
);

-- Vector 3: entry hash over vector 1, signature bytes 0x00..0x3f, created_at with ms.
select is(
  encode(private.entry_hash(
    private.signed_message(
      '11111111-1111-4111-8111-111111111111', 7, decode(repeat('ab', 32), 'hex'),
      '22222222-2222-4222-8222-222222222222',
      '{"scanned_at":"2026-11-15T12:00:00.000Z","note":"tab\there \"q\" back\\slash /slash café ✓ 😀 ctl\u0001 del\u007f","count":-42,"big":9007199254740991,"ok":true,"none":null,"nested":{"b":[1,"x",null,{"z":0,"a":[]}],"a":false}}'::jsonb
    ),
    decode('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', 'hex'),
    '2026-11-15T12:00:00.123Z'
  ), 'hex'),
  '9d0d3e1fa07fede100c7e70300317905b3861ecdc82fd60b634fb0341cab6ab9',
  'entry_hash matches the Node vector'
);

-- Canonical JSON basics.
select is(private.canonical_json('{"b":1,"a":[true,null,"x"]}'), '{"a":[true,null,"x"],"b":1}',
  'keys are sorted and whitespace removed');
select is(private.canonical_json('{}'), '{}', 'empty object');
select is(private.canonical_json('[]'), '[]', 'empty array');
select is(private.canonical_json('"line\nbreak"'), '"line\nbreak"', 'control characters use short escapes');
select is(private.canonical_json('1e2'), '100', 'integer-valued exponent normalizes to plain digits');
select is(private.canonical_json('-0'), '0', 'negative zero normalizes to 0');
select is(private.canonical_json('{"a_1":{"z":[{"b":2,"a":1}]}}'), '{"a_1":{"z":[{"a":1,"b":2}]}}',
  'nested objects inside arrays are sorted too');

-- Outside the canonical subset: rejected, never silently re-encoded.
select throws_ok($$ select private.canonical_json('1.5') $$, 'SC400', null, 'floats are rejected');
select throws_ok($$ select private.canonical_json('10.0') $$, 'SC400', null,
  'decimal points are rejected even for whole numbers');
select throws_ok($$ select private.canonical_json('9007199254740992') $$, 'SC400', null,
  'integers beyond 2^53-1 are rejected');
select throws_ok($$ select private.canonical_json('{"camelCase":1}') $$, 'SC400', null,
  'non-snake_case keys are rejected');
select throws_ok($$ select private.canonical_json('{"café":1}') $$, 'SC400', null,
  'non-ASCII keys are rejected');
select throws_ok($$ select private.canonical_json('{"ok":{"Bad":1}}') $$, 'SC400', null,
  'nested keys are validated too');

select * from finish();
rollback;
