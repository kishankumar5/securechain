import { describe, expect, it } from 'vitest';
import { safeNext } from '../auth/context.ts';
import { isServerSideKey } from './env.ts';
import { parseTagInput, readTag, verifyPath, verifyUrl } from './tag.ts';

describe('parseTagInput', () => {
  it('accepts typed tags and trims them', () => {
    expect(parseTagInput('TAG-0001')).toBe('TAG-0001');
    expect(parseTagInput('  lot.7:a_b-1 \n')).toBe('lot.7:a_b-1');
  });

  it('extracts the tag from a scanned verify URL on any deployment', () => {
    expect(parseTagInput('https://securechain.example/verify/TAG-0001')).toBe('TAG-0001');
    expect(parseTagInput('http://127.0.0.1:5173/verify/TAG%3A7/')).toBe('TAG:7');
  });

  it('rejects anything else', () => {
    for (const value of [
      '',
      '-TAG',
      'TAG 0001',
      'TAG/0001',
      'https://example.com/items/TAG-0001',
      'https://example.com/verify/TAG-0001/extra',
      'javascript:alert(1)//verify/TAG',
      'ftp://example.com/verify/TAG-0001',
      'https://example.com/verify/%E0%A4%A',
      'x'.repeat(129),
    ]) {
      expect(parseTagInput(value), value).toBeNull();
    }
  });

  it('builds the URL a QR label encodes, and round-trips it', () => {
    expect(verifyPath('TAG:7')).toBe('/verify/TAG%3A7');
    const url = verifyUrl('TAG-0042', 'https://securechain.example');
    expect(url).toBe('https://securechain.example/verify/TAG-0042');
    expect(parseTagInput(url)).toBe('TAG-0042');
  });

  it('explains what is wrong with typed input', () => {
    expect(readTag('')).toEqual([null, 'Enter a tag ID or scan its QR code.']);
    expect(readTag('TAG 1')[1]).toMatch(/letters, digits/);
    expect(readTag('TAG-1')).toEqual(['TAG-1', null]);
  });
});

describe('safeNext', () => {
  it('allows only same-app paths after sign-in', () => {
    expect(safeNext('/admin/devices')).toBe('/admin/devices');
    for (const value of [
      null,
      '',
      'https://evil.example',
      '//evil.example',
      '/\\evil.example',
      'admin',
    ]) {
      expect(safeNext(value), String(value)).toBeNull();
    }
  });
});

describe('isServerSideKey', () => {
  const jwt = (claims: object) =>
    `eyJhbGciOiJIUzI1NiJ9.${btoa(JSON.stringify(claims)).replace(/=+$/, '')}.signature`;

  it('refuses secret and service-role keys in the browser bundle', () => {
    expect(isServerSideKey('sb_secret_abc123')).toBe(true);
    expect(isServerSideKey(jwt({ role: 'service_role' }))).toBe(true);
  });

  it('accepts publishable and anon keys', () => {
    expect(isServerSideKey('sb_publishable_abc123')).toBe(false);
    expect(isServerSideKey(jwt({ role: 'anon' }))).toBe(false);
  });
});
