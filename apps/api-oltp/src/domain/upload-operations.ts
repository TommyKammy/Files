import crypto from 'node:crypto';
import type { ClassificationLabel } from './capabilities.js';

export const UPLOAD_OPERATION_STATUSES = [
  'pending',
  'verifying',
  'completed',
  'failed',
  'expired',
] as const;

export type UploadOperationStatus = (typeof UPLOAD_OPERATION_STATUSES)[number];
export type UploadConflictPolicy = 'fail' | 'rename' | 'new_version';

export const UPLOAD_OPERATION_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

const CLASSIFICATION_RANK: Readonly<Record<ClassificationLabel, number>> = {
  unset: 0,
  public: 1,
  internal: 2,
  confidential: 3,
};

export function normalizeUploadOperationId(
  raw: unknown
): { ok: true; value: string } | { ok: false; code: string; message: string } {
  if (typeof raw !== 'string') {
    return { ok: false, code: 'INVALID_OPERATION_ID', message: 'operationId must be a UUID string' };
  }
  const trimmed = raw.trim().toLowerCase();
  if (!UUID_RE.test(trimmed)) {
    return { ok: false, code: 'INVALID_OPERATION_ID', message: 'operationId must be a valid UUID' };
  }
  return { ok: true, value: trimmed };
}

export function normalizeExpectedSha256(
  raw: unknown
): { ok: true; value: string } | { ok: false; code: string; message: string } {
  if (typeof raw !== 'string') {
    return { ok: false, code: 'INVALID_SHA256', message: 'expectedSha256 must be a 64-char hex string' };
  }
  const trimmed = raw.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(trimmed)) {
    return { ok: false, code: 'INVALID_SHA256', message: 'expectedSha256 must be 64 lowercase/uppercase hex chars' };
  }
  return { ok: true, value: trimmed };
}

export function normalizeExpectedBaseVersionId(
  raw: unknown
): { ok: true; value: string } | { ok: false; code: string; message: string } {
  if (typeof raw !== 'string') {
    return {
      ok: false,
      code: 'INVALID_BASE_VERSION_ID',
      message: 'expectedBaseVersionId must be a non-empty string',
    };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 128 || CONTROL_CHAR_RE.test(trimmed)) {
    return {
      ok: false,
      code: 'INVALID_BASE_VERSION_ID',
      message: 'expectedBaseVersionId must be 1..128 printable characters',
    };
  }
  return { ok: true, value: trimmed };
}

export function normalizeRequestedClassification(
  raw: unknown
): { ok: true; value: ClassificationLabel | null } | { ok: false; code: string; message: string } {
  if (raw === undefined || raw === null || raw === '') {
    return { ok: true, value: null };
  }
  if (
    raw === 'unset' ||
    raw === 'public' ||
    raw === 'internal' ||
    raw === 'confidential'
  ) {
    return { ok: true, value: raw };
  }
  return {
    ok: false,
    code: 'INVALID_CLASSIFICATION',
    message: 'classification must be one of unset, public, internal, confidential',
  };
}

/**
 * Enforces the folder classification floor: requested classification may elevate
 * sensitivity, never silently downgrade below the parent folder's label.
 */
export function resolveEffectiveClassification(
  folderFloor: ClassificationLabel,
  requested: ClassificationLabel | null | undefined
): ClassificationLabel {
  if (!requested) return folderFloor;
  return CLASSIFICATION_RANK[requested] > CLASSIFICATION_RANK[folderFloor]
    ? requested
    : folderFloor;
}

export interface UploadOperationFingerprintInput {
  folderId: string;
  targetFileId: string | null;
  fileName: string;
  sizeBytes: number;
  mimeType: string;
  classification: ClassificationLabel | null;
  conflictPolicy: UploadConflictPolicy;
  expectedBaseVersionId: string | null;
  expectedSha256: string | null;
}

/**
 * Deterministic SHA-256 fingerprint of normalized upload request parameters.
 * Deliberately excludes `apiTokenId` / volatile headers so token rotation
 * preserves idempotency for `(tenant_id, actor_id, operation_id)`.
 */
export function computeUploadOperationFingerprint(
  input: UploadOperationFingerprintInput
): string {
  const canonical = JSON.stringify({
    folderId: input.folderId,
    targetFileId: input.targetFileId ?? null,
    fileName: input.fileName,
    sizeBytes: input.sizeBytes,
    mimeType: input.mimeType,
    classification: input.classification ?? null,
    conflictPolicy: input.conflictPolicy,
    expectedBaseVersionId: input.expectedBaseVersionId ?? null,
    expectedSha256: input.expectedSha256 ? input.expectedSha256.toLowerCase() : null,
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}
