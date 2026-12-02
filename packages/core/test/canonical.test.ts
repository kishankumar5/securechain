import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { CanonicalJsonError, canonicalize, type JsonValue } from '../src/index.ts';

const key = fc.stringMatching(/^[a-z][a-z0-9_]{0,10}$/);
const safeString = fc
  .string({ unit: 'grapheme', maxLength: 20 })
  .filter((s) => !s.includes('\u0000'));
const leaf: fc.Arbitrary<JsonValue> = fc.oneof(
  fc.constant(null),
  fc.boolean(),
  fc.maxSafeInteger(),
  safeString,
);
const json: fc.Arbitrary<JsonValue> = fc.letrec<{ value: JsonValue }>((tie) => ({
  value: fc.oneof(
    { depthSize: 'small', withCrossShrink: true },
    leaf,
    fc.array(tie('value'), { maxLength: 4 }),
    fc.dictionary(key, tie('value'), { maxKeys: 4 }),
  ),
})).value;

/** Rebuilds every object in `value` with its keys inserted in a shuffled order. */
function reorderKeys(value: JsonValue, seed: number): JsonValue {
  if (Array.isArray(value)) return value.map((v) => reorderKeys(v, seed));
  if (value === null || typeof value !== 'object') return value;
  const keys = Object.keys(value);
  const shuffled = keys
    .map((k, i) => ({ k, r: (Math.imul(i + 1, 2654435761) ^ seed) >>> 0 }))
    .sort((a, b) => a.r - b.r)
    .map(({ k }) => k);
  return Object.fromEntries(shuffled.map((k) => [k, reorderKeys(value[k]!, seed)]));
}

describe('canonicalize', () => {
  it('sorts keys and removes whitespace', () => {
    expect(canonicalize({ tag_id: 'TAG-1', device_id: 'd', timestamp: 't', nonce: 'n' })).toBe(
      '{"device_id":"d","nonce":"n","tag_id":"TAG-1","timestamp":"t"}',
    );
  });

  it('is stable across key insertion order', () => {
    const a = { b: 1, a: { d: [1, { y: true, x: null }], c: 'x' } };
    const b = { a: { c: 'x', d: [1, { x: null, y: true }] }, b: 1 };
    expect(canonicalize(a)).toBe(canonicalize(b));
  });

  it('is stable across key insertion order (property)', () => {
    fc.assert(
      fc.property(json, fc.integer(), (value, seed) => {
        expect(canonicalize(reorderKeys(value, seed))).toBe(canonicalize(value));
      }),
    );
  });

  it('round-trips through JSON.parse and is idempotent (property)', () => {
    fc.assert(
      fc.property(json, (value) => {
        const text = canonicalize(value);
        expect(JSON.parse(text)).toEqual(value);
        expect(canonicalize(JSON.parse(text))).toBe(text);
      }),
    );
  });

  it('keeps array order', () => {
    expect(canonicalize([3, 1, 2])).toBe('[3,1,2]');
  });

  it('escapes like JSON.stringify and keeps non-ASCII as UTF-8', () => {
    expect(canonicalize('a"b\\c\n\u0001é😀')).toBe('"a\\"b\\\\c\\n\\u0001é😀"');
  });

  it('normalizes -0 to 0', () => {
    expect(canonicalize(-0)).toBe('0');
  });

  it.each<[string, unknown]>([
    ['a float', 1.5],
    ['NaN', Number.NaN],
    ['Infinity', Number.POSITIVE_INFINITY],
    ['an unsafe integer', 2 ** 53],
    ['a camelCase key', { tagId: 1 }],
    ['a key starting with a digit', { '1a': 1 }],
    ['a non-ASCII key', { café: 1 }],
    ['an empty key', { '': 1 }],
    ['a lone surrogate', '\ud800'],
    ['a NUL character', 'a\u0000b'],
    ['an undefined value', { a: undefined }],
    ['undefined', undefined],
    ['a bigint', 1n],
    ['a function', () => 1],
    ['a Date', new Date(0)],
    ['a Map', new Map()],
    ['a class instance', new (class Thing {})()],
    ['a sparse array', [1, , 3]], // eslint-disable-line no-sparse-arrays
  ])('rejects %s', (_label, value) => {
    expect(() => canonicalize(value)).toThrow(CanonicalJsonError);
  });

  it('rejects nesting deeper than 32 levels', () => {
    let deep: JsonValue = 1;
    for (let i = 0; i < 40; i++) deep = [deep];
    expect(() => canonicalize(deep)).toThrow(/nesting/);
  });

  it('reports where the bad value is', () => {
    expect(() => canonicalize({ payload: { ok: [1, 2.5] } })).toThrow(/\$\.payload\.ok\[1\]/);
  });

  it('accepts objects with a null prototype', () => {
    const o = Object.assign(Object.create(null) as Record<string, number>, { b: 2, a: 1 });
    expect(canonicalize(o)).toBe('{"a":1,"b":2}');
  });
});

describe('lone-surrogate check without String.prototype.isWellFormed', () => {
  it('agrees with the built-in on arbitrary UTF-16', () => {
    fc.assert(
      fc.property(
        fc.string({ unit: 'binary', maxLength: 12 }).filter((s) => !s.includes('\u0000')),
        (s) => {
          let threw = false;
          try {
            canonicalize({ s });
          } catch (error) {
            threw = error instanceof CanonicalJsonError;
          }
          expect(threw).toBe(!s.isWellFormed());
        },
      ),
      { numRuns: 2000 },
    );
  });

  it('works where the built-in is missing (Safari before 16.4)', () => {
    const original = String.prototype.isWellFormed;
    Reflect.deleteProperty(String.prototype, 'isWellFormed');
    try {
      expect(canonicalize({ a: 'é😀😀' })).toBe('{"a":"é😀😀"}');
      for (const bad of ['\ud800', '\udc00', 'x\ud83d', '\ud83d\ud83d', '\ude00\ud83d']) {
        expect(() => canonicalize({ a: bad }), JSON.stringify(bad)).toThrow(CanonicalJsonError);
      }
    } finally {
      Object.defineProperty(String.prototype, 'isWellFormed', {
        value: original,
        writable: true,
        configurable: true,
      });
    }
  });
});
