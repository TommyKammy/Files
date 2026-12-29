import { describe, expect, it } from 'vitest';
import {
  canonicalIdempotencyPayloadHash,
  parseOptionalIdempotencyKeyFromHeader,
  parseOptionalIdempotencyKeyFromHeaderOrBody,
} from '../../src/security/idempotency.js';

describe('idempotency key parser & payload hash (C-07b / Issue #63)', () => {
  it('accepts omitted or blank header as undefined', () => {
    expect(parseOptionalIdempotencyKeyFromHeader(undefined)).toEqual({
      ok: true,
      value: undefined,
    });
    expect(parseOptionalIdempotencyKeyFromHeader('')).toEqual({
      ok: true,
      value: undefined,
    });
    expect(parseOptionalIdempotencyKeyFromHeader('   \t  ')).toEqual({
      ok: true,
      value: undefined,
    });
  });

  it('accepts 1..128 printable non-whitespace ASCII characters and trims outer whitespace', () => {
    const maxKey = 'a'.repeat(128);
    expect(parseOptionalIdempotencyKeyFromHeader(maxKey)).toEqual({
      ok: true,
      value: maxKey,
    });
    expect(parseOptionalIdempotencyKeyFromHeader('  req-01_ABC:xyz!  ')).toEqual({
      ok: true,
      value: 'req-01_ABC:xyz!',
    });
  });

  it('rejects length >= 129, internal whitespace, control characters, and non-ASCII', () => {
    expect(parseOptionalIdempotencyKeyFromHeader('a'.repeat(129))).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('abc def')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('abc\ndef')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('abc\x00def')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('abc\x7fdef')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('キー123')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
  });

  it('handles header and body idempotencyKey agreement, fallback, and mismatch', () => {
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, undefined)).toEqual({
      ok: true,
      value: undefined,
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody('k-1', undefined)).toEqual({
      ok: true,
      value: 'k-1',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, 'k-2')).toEqual({
      ok: true,
      value: 'k-2',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody('k-same', '  k-same  ')).toEqual({
      ok: true,
      value: 'k-same',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody('k-a', 'k-b')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, 12345)).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, 'bad key')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, null)).toEqual({
      ok: true,
      value: undefined,
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, '')).toEqual({
      ok: true,
      value: undefined,
    });
  });

  it('distinguishes expectedVersion omitted vs 0 and expiresAtProvided true vs false', () => {
    const hOmitted = canonicalIdempotencyPayloadHash({
      expectedVersion: 'omitted',
      expiresAtProvided: false,
      expiresAt: null,
    });
    const hZero = canonicalIdempotencyPayloadHash({
      expectedVersion: 0,
      expiresAtProvided: false,
      expiresAt: null,
    });
    const hExpiresNull = canonicalIdempotencyPayloadHash({
      expectedVersion: 0,
      expiresAtProvided: true,
      expiresAt: null,
    });
    expect(hOmitted).not.toBe(hZero);
    expect(hZero).not.toBe(hExpiresNull);
    expect(hOmitted).toMatch(/^[0-9a-f]{64}$/);
  });
});
