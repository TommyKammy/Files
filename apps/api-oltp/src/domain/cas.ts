export const OLTP_CAS_GC_QUEUE = 'oltp.cas.gc';
export const CAS_SHA256_RE = /^[0-9a-f]{64}$/;
export const CAS_BLOB_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
export const DEFAULT_CAS_GC_GRACE_SECONDS = 86_400;
export const MAX_CAS_GC_GRACE_SECONDS = 2_592_000;

const CONTROL_CHAR_RE = /[\u0000-\u0020\u007f]/;

export function normalizeCasSha256(raw: string): string {
  const normalized = raw.trim().toLowerCase();
  if (!CAS_SHA256_RE.test(normalized)) {
    throw new Error('Invalid CAS SHA-256 hex digest (expected 64 hex characters)');
  }
  return normalized;
}

export function validateCasTenantId(tenantId: string): string {
  if (
    !tenantId ||
    tenantId === '.' ||
    tenantId === '..' ||
    tenantId.toLowerCase() === 'tenants' ||
    tenantId.toLowerCase() === '_chunks' ||
    tenantId.includes('/') ||
    tenantId.includes('\\') ||
    CONTROL_CHAR_RE.test(tenantId)
  ) {
    throw new Error('Invalid CAS tenantId for object key namespace');
  }
  return tenantId;
}

/**
 * Builds a tenant-scoped content-addressed object key compatible with Rust
 * `files_object_store::validate_tenant_object_key`:
 * `tenants/<tenantId>/blobs/<sha[0..2]>/<sha[2..4]>/<sha256>/<blobId>`.
 */
export function buildCasBlobObjectKey(
  tenantId: string,
  sha256: string,
  blobId: string
): string {
  const safeTenantId = validateCasTenantId(tenantId);
  const safeSha = normalizeCasSha256(sha256);
  if (!CAS_BLOB_ID_RE.test(blobId)) {
    throw new Error('Invalid CAS blobId (expected 8..64 chars of A-Z, a-z, 0-9, _, -)');
  }
  const key = `tenants/${safeTenantId}/blobs/${safeSha.slice(0, 2)}/${safeSha.slice(2, 4)}/${safeSha}/${blobId}`;
  if (Buffer.byteLength(key, 'utf8') > 1024) {
    throw new Error('CAS object key exceeds maximum allowed length of 1024 UTF-8 bytes');
  }
  return key;
}

export interface ParsedCasBlobObjectKey {
  tenantId: string;
  sha256: string;
  blobId: string;
}

export function parseCasBlobObjectKey(objectKey: string): ParsedCasBlobObjectKey | null {
  if (!objectKey || objectKey.startsWith('/') || objectKey.includes('\\')) {
    return null;
  }
  const parts = objectKey.split('/');
  if (parts.length !== 7 || parts[0] !== 'tenants' || parts[2] !== 'blobs') {
    return null;
  }
  const tenantId = parts[1]!;
  const shard1 = parts[3]!;
  const shard2 = parts[4]!;
  const sha256 = parts[5]!;
  const blobId = parts[6]!;
  try {
    validateCasTenantId(tenantId);
  } catch {
    return null;
  }
  if (!CAS_SHA256_RE.test(sha256)) {
    return null;
  }
  if (shard1 !== sha256.slice(0, 2) || shard2 !== sha256.slice(2, 4)) {
    return null;
  }
  if (!CAS_BLOB_ID_RE.test(blobId)) {
    return null;
  }
  return { tenantId, sha256, blobId };
}

export function computeDeduplicationStats(input: {
  logicalBytes: number;
  physicalBlobBytes: number;
}): { savedBytes: number; dedupRatio: number } {
  const logical = Math.max(0, Number.isFinite(input.logicalBytes) ? input.logicalBytes : 0);
  const physical = Math.max(
    0,
    Number.isFinite(input.physicalBlobBytes) ? input.physicalBlobBytes : 0
  );
  const savedBytes = Math.max(0, logical - physical);
  const dedupRatio = logical === 0 ? 0 : Math.round((savedBytes / logical) * 10_000) / 10_000;
  return { savedBytes, dedupRatio };
}
