// Node only: noble's Ed25519 must agree with OpenSSL (node:crypto) on every key.
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  bytesToHex,
  publicKeyFromSecretKey,
  scanSigningBytes,
  signScan,
  verifyScan,
} from '../src/index.ts';

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

describe('noble vs node:crypto', () => {
  it('produces identical keys and signatures, and each verifies the other', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.string({ unit: 'grapheme', maxLength: 64 }),
        (seed, text) => {
          const message = JSON.stringify({ text });
          const nodeKey = createPrivateKey({
            key: Buffer.concat([PKCS8_PREFIX, seed]),
            format: 'der',
            type: 'pkcs8',
          });
          const nodePub = createPublicKey(nodeKey);
          const nodePubHex = Buffer.from(
            nodePub.export({ format: 'jwk' }).x!,
            'base64url',
          ).toString('hex');
          const nodeSig = bytesToHex(sign(null, scanSigningBytes(message), nodeKey));

          expect(publicKeyFromSecretKey(seed)).toBe(nodePubHex);
          expect(signScan(message, seed)).toBe(nodeSig);
          expect(verifyScan(message, nodeSig, nodePubHex)).toBe(true);
          expect(
            verify(
              null,
              scanSigningBytes(message),
              nodePub,
              Buffer.from(signScan(message, seed), 'hex'),
            ),
          ).toBe(true);
        },
      ),
      { numRuns: 100 },
    );
  });
});
