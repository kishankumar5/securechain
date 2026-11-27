import { TAG_ID_RE } from '@securechain/core';

export function verifyPath(tagId: string): string {
  return `/verify/${encodeURIComponent(tagId)}`;
}

/** The URL printed in an item's QR code. Phone cameras open it directly. */
export function verifyUrl(tagId: string, origin = window.location.origin): string {
  return `${origin}${verifyPath(tagId)}`;
}

/**
 * Accepts a typed tag or a scanned QR value (a bare tag or a …/verify/<tag> URL
 * from any SecureChain deployment). Returns the tag, or null. Only the tag is
 * extracted; a scanned URL is never followed.
 */
export function parseTagInput(raw: string): string | null {
  const text = raw.trim();
  if (TAG_ID_RE.test(text)) return text;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  const match = /^\/verify\/([^/]+)\/?$/.exec(url.pathname);
  if (!match) return null;
  let tag: string;
  try {
    tag = decodeURIComponent(match[1]!);
  } catch {
    return null;
  }
  return TAG_ID_RE.test(tag) ? tag : null;
}

export const TAG_HINT =
  'Enter a tag like TAG-0001 (letters, digits, and . _ : - only), or scan its QR code.';

/** Validates typed input; returns [tag, error]. */
export function readTag(raw: string): [string | null, string | null] {
  if (!raw.trim()) return [null, 'Enter a tag ID or scan its QR code.'];
  const tag = parseTagInput(raw);
  return tag ? [tag, null] : [null, TAG_HINT];
}
