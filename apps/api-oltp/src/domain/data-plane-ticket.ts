import crypto from 'node:crypto';

export const DELIVERY_TICKET_VERSION = 1;
export const DELIVERY_TICKET_PREFIX = 'v1';
export const MIN_DATA_PLANE_SECRET_BYTES = 32;
export const DEFAULT_DELIVERY_TICKET_TTL_SECONDS = 60;
export const MAX_DELIVERY_TICKET_TTL_SECONDS = 300;
export const MAX_DELIVERY_TICKET_LEN = 4096;

export type DeliveryIntent = 'preview' | 'download';

export interface DeliveryTicketPayload {
  v: 1;
  jti: string;
  tenantId: string;
  actorId: string;
  actorEmail: string;
  fileId: string;
  fileVersion: string;
  authzEpoch: string;
  intent: DeliveryIntent;
  shareGrantId?: string | null;
  apiTokenId?: string | null;
  pinnedVersionId?: string | null;
  exp: number;
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

export function assertValidDataPlaneSecret(secret: string, label: string): void {
  if (typeof secret !== 'string' || Buffer.byteLength(secret, 'utf8') < MIN_DATA_PLANE_SECRET_BYTES) {
    throw new Error(`${label} must be at least ${MIN_DATA_PLANE_SECRET_BYTES} bytes`);
  }
  if (hasControlChars(secret)) {
    throw new Error(`${label} must not contain control characters`);
  }
}

function assertNonEmptyField(value: unknown, maxLen: number, name: string): string {
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > maxLen) {
    throw new Error(`Invalid delivery ticket field: ${name}`);
  }
  if (hasControlChars(value)) {
    throw new Error(`Control characters in delivery ticket field: ${name}`);
  }
  return value;
}

function computeHmacSha256(secret: string, signingInput: string): Buffer {
  return crypto.createHmac('sha256', Buffer.from(secret, 'utf8')).update(signingInput, 'utf8').digest();
}

export function signDeliveryTicket(payload: DeliveryTicketPayload, secret: string): string {
  assertValidDataPlaneSecret(secret, 'DATA_PLANE_TICKET_SECRET');
  if (payload.v !== DELIVERY_TICKET_VERSION) {
    throw new Error('Unsupported delivery ticket version');
  }
  if (payload.intent !== 'preview' && payload.intent !== 'download') {
    throw new Error('Invalid delivery intent');
  }
  if (!Number.isSafeInteger(payload.exp) || payload.exp <= 0) {
    throw new Error('Invalid delivery ticket expiration');
  }

  const normalized: DeliveryTicketPayload = {
    v: 1,
    jti: assertNonEmptyField(payload.jti, 128, 'jti'),
    tenantId: assertNonEmptyField(payload.tenantId, 128, 'tenantId'),
    actorId: assertNonEmptyField(payload.actorId, 128, 'actorId'),
    actorEmail: assertNonEmptyField(payload.actorEmail, 256, 'actorEmail'),
    fileId: assertNonEmptyField(payload.fileId, 128, 'fileId'),
    fileVersion: assertNonEmptyField(payload.fileVersion, 64, 'fileVersion'),
    authzEpoch: assertNonEmptyField(payload.authzEpoch, 128, 'authzEpoch'),
    intent: payload.intent,
    ...(payload.shareGrantId
      ? { shareGrantId: assertNonEmptyField(payload.shareGrantId, 128, 'shareGrantId') }
      : {}),
    ...(payload.apiTokenId
      ? { apiTokenId: assertNonEmptyField(payload.apiTokenId, 128, 'apiTokenId') }
      : {}),
    ...(payload.pinnedVersionId
      ? { pinnedVersionId: assertNonEmptyField(payload.pinnedVersionId, 128, 'pinnedVersionId') }
      : {}),
    exp: payload.exp,
  };

  const encodedPayload = Buffer.from(JSON.stringify(normalized), 'utf8').toString('base64url');
  const signingInput = `${DELIVERY_TICKET_PREFIX}.${encodedPayload}`;
  const mac = computeHmacSha256(secret, signingInput).toString('base64url');
  return `${signingInput}.${mac}`;
}

export function verifyDeliveryTicket(
  rawToken: string,
  secret: string,
  nowUnixSecs = Math.floor(Date.now() / 1000)
):
  | { ok: true; payload: DeliveryTicketPayload }
  | { ok: false; code: 'INVALID_TICKET' | 'TICKET_EXPIRED' } {
  if (!rawToken || rawToken.length > MAX_DELIVERY_TICKET_LEN) {
    return { ok: false, code: 'INVALID_TICKET' };
  }
  const parts = rawToken.split('.');
  if (parts.length !== 3 || parts[0] !== DELIVERY_TICKET_PREFIX || !parts[1] || !parts[2]) {
    return { ok: false, code: 'INVALID_TICKET' };
  }

  let providedMac: Buffer;
  try {
    providedMac = Buffer.from(parts[2], 'base64url');
  } catch {
    return { ok: false, code: 'INVALID_TICKET' };
  }
  if (providedMac.length !== 32) {
    return { ok: false, code: 'INVALID_TICKET' };
  }

  const signingInput = `${parts[0]}.${parts[1]}`;
  const expectedMac = computeHmacSha256(secret, signingInput);
  if (!crypto.timingSafeEqual(providedMac, expectedMac)) {
    return { ok: false, code: 'INVALID_TICKET' };
  }

  let parsed: DeliveryTicketPayload;
  try {
    parsed = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as DeliveryTicketPayload;
  } catch {
    return { ok: false, code: 'INVALID_TICKET' };
  }

  try {
    if (
      parsed.v !== DELIVERY_TICKET_VERSION ||
      (parsed.intent !== 'preview' && parsed.intent !== 'download') ||
      !Number.isSafeInteger(parsed.exp) ||
      parsed.exp <= 0
    ) {
      return { ok: false, code: 'INVALID_TICKET' };
    }
    assertNonEmptyField(parsed.jti, 128, 'jti');
    assertNonEmptyField(parsed.tenantId, 128, 'tenantId');
    assertNonEmptyField(parsed.actorId, 128, 'actorId');
    assertNonEmptyField(parsed.actorEmail, 256, 'actorEmail');
    assertNonEmptyField(parsed.fileId, 128, 'fileId');
    assertNonEmptyField(parsed.fileVersion, 64, 'fileVersion');
    assertNonEmptyField(parsed.authzEpoch, 128, 'authzEpoch');
    if (parsed.shareGrantId !== undefined && parsed.shareGrantId !== null) {
      assertNonEmptyField(parsed.shareGrantId, 128, 'shareGrantId');
    }
    if (parsed.apiTokenId !== undefined && parsed.apiTokenId !== null) {
      assertNonEmptyField(parsed.apiTokenId, 128, 'apiTokenId');
    }
    if (parsed.pinnedVersionId !== undefined && parsed.pinnedVersionId !== null) {
      assertNonEmptyField(parsed.pinnedVersionId, 128, 'pinnedVersionId');
    }
  } catch {
    return { ok: false, code: 'INVALID_TICKET' };
  }

  if (nowUnixSecs > parsed.exp) {
    return { ok: false, code: 'TICKET_EXPIRED' };
  }

  return { ok: true, payload: parsed };
}
