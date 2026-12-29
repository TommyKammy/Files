import crypto from 'node:crypto';

/**
 * Shared Idempotency-Key parser & payload digest helper (`C-07b` / Issue #63).
 *
 * Accepts 1..128 printable non-whitespace ASCII characters (`0x21`..`0x7e`).
 */
export const IDEMPOTENCY_KEY_RE = /^[\x21-\x7e]{1,128}$/;

export type ParsedOptionalIdempotencyKey =
  | { readonly ok: true; readonly value: string | undefined }
  | {
      readonly ok: false;
      readonly code: 'INVALID_REQUEST';
      readonly message: string;
    };

export function parseOptionalIdempotencyKeyFromHeader(
  rawHeader: string | undefined
): ParsedOptionalIdempotencyKey {
  if (rawHeader === undefined) {
    return { ok: true, value: undefined };
  }
  const trimmed = rawHeader.trim();
  if (trimmed.length === 0) {
    return { ok: true, value: undefined };
  }
  if (!IDEMPOTENCY_KEY_RE.test(trimmed)) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: 'Idempotency-Key must be 1..128 printable non-whitespace ASCII characters',
    };
  }
  return { ok: true, value: trimmed };
}

export function parseOptionalIdempotencyKeyFromHeaderOrBody(
  rawHeader: string | undefined,
  rawBodyValue: unknown
): ParsedOptionalIdempotencyKey {
  const parsedHeader = parseOptionalIdempotencyKeyFromHeader(rawHeader);
  if (!parsedHeader.ok) {
    return parsedHeader;
  }

  let bodyKey: string | undefined;
  if (rawBodyValue !== undefined && rawBodyValue !== null && rawBodyValue !== '') {
    if (typeof rawBodyValue !== 'string') {
      return {
        ok: false,
        code: 'INVALID_REQUEST',
        message: 'idempotencyKey must be a string',
      };
    }
    const trimmedBody = rawBodyValue.trim();
    if (trimmedBody.length > 0) {
      if (!IDEMPOTENCY_KEY_RE.test(trimmedBody)) {
        return {
          ok: false,
          code: 'INVALID_REQUEST',
          message: 'idempotencyKey must be 1..128 printable non-whitespace ASCII characters',
        };
      }
      bodyKey = trimmedBody;
    }
  }

  if (parsedHeader.value !== undefined && bodyKey !== undefined && parsedHeader.value !== bodyKey) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: 'Conflicting Idempotency-Key values in header and body',
    };
  }

  return { ok: true, value: parsedHeader.value ?? bodyKey };
}

export function canonicalIdempotencyPayloadHash(payload: unknown): string {
  return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}
