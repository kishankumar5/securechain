// Canonical JSON: RFC 8785 (JCS) restricted to a subset that round-trips
// exactly through Postgres jsonb and JavaScript. Mirrors
// private.canonical_json in supabase/migrations; see docs/FORMATS.md.
//
//   * object keys: lower_snake_case ASCII, so UTF-16 and byte order agree
//   * numbers: safe integers only (no floats, NaN, or Infinity)
//   * strings: well-formed Unicode without U+0000 (Postgres jsonb rejects it)
//   * plain objects and dense arrays only
//
// Anything outside the subset throws instead of being silently re-encoded.

/**
 * True unless the string has a lone surrogate. Same result as ES2024's
 * String.prototype.isWellFormed, which some still-supported browsers (Safari
 * before 16.4) lack; without it every entry would fail to encode there.
 */
function isWellFormed(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

export type JsonPrimitive = null | boolean | number | string;
export type JsonValue = JsonPrimitive | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

export class CanonicalJsonError extends Error {
  override name = 'CanonicalJsonError';
  /** JSONPath-style location of the offending value, e.g. $.payload.note. */
  readonly path: string;
  constructor(message: string, path: string) {
    super(`${message} at ${path}`);
    this.path = path;
  }
}

export const KEY_RE = /^[a-z][a-z0-9_]{0,63}$/;
const MAX_DEPTH = 32;

/** Deterministic JSON: sorted keys, no whitespace, same bytes for the same value. */
export function canonicalize(value: unknown): string {
  return encode(value, '$', 0);
}

function encode(value: unknown, path: string, depth: number): string {
  if (depth > MAX_DEPTH) throw new CanonicalJsonError(`nesting deeper than ${MAX_DEPTH}`, path);
  if (value === null) return 'null';

  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';

    case 'number':
      if (!Number.isSafeInteger(value)) {
        throw new CanonicalJsonError(`only safe integers are allowed, got ${value}`, path);
      }
      return Object.is(value, -0) ? '0' : String(value);

    case 'string':
      if (!isWellFormed(value)) throw new CanonicalJsonError('string has a lone surrogate', path);
      if (value.includes('\u0000')) throw new CanonicalJsonError('string contains U+0000', path);
      // JSON.stringify escapes exactly what JCS escapes for well-formed strings.
      return JSON.stringify(value);

    case 'object': {
      if (Array.isArray(value)) {
        const items: string[] = [];
        for (let i = 0; i < value.length; i++) {
          if (!(i in value)) throw new CanonicalJsonError('sparse arrays are not allowed', path);
          items.push(encode(value[i], `${path}[${i}]`, depth + 1));
        }
        return `[${items.join(',')}]`;
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new CanonicalJsonError('only plain objects are allowed', path);
      }
      const record = value as Record<string, unknown>;
      const members: string[] = [];
      for (const key of Object.keys(record).sort()) {
        if (!KEY_RE.test(key)) {
          throw new CanonicalJsonError(
            `key ${JSON.stringify(key)} is not lower_snake_case ASCII`,
            path,
          );
        }
        if (record[key] === undefined) {
          throw new CanonicalJsonError(`key ${JSON.stringify(key)} is undefined`, path);
        }
        members.push(`${JSON.stringify(key)}:${encode(record[key], `${path}.${key}`, depth + 1)}`);
      }
      return `{${members.join(',')}}`;
    }

    default:
      throw new CanonicalJsonError(`unsupported type ${typeof value}`, path);
  }
}
