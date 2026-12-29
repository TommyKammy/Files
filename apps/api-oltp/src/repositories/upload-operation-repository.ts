import crypto from 'node:crypto';
import { authorize, type ResourceSnapshot } from '@accesskit/core';
import { protectRead } from '@accesskit/protector-json';
import { sql, type Kysely, type Transaction } from 'kysely';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase, UploadOperationStatus, UploadOperationsTable } from '../db/types.js';
import { can, type ClassificationLabel } from '../domain/capabilities.js';
import {
  normalizeUploadOperationId,
  UPLOAD_OPERATION_RETENTION_MS,
  type UploadConflictPolicy,
} from '../domain/upload-operations.js';
import {
  compileTenantAccessKitBundle,
  toPrincipalSnapshot,
} from '../security/accesskit-policy.js';
import { verifyApiTokenLiveInTx } from './api-token-repository.js';
import {
  readDbClockTimestampInTx,
  resolveAuthzEpoch,
  resolveTargetAccess,
  type OltpAuthUser,
} from './authorization-repository.js';
import { OltpDomainError } from './folder-repository.js';

export interface UploadOperationResultDto {
  fileId: string;
  versionId: string;
  versionNum: number;
  sha256: string;
  sizeBytes: number;
  classification: ClassificationLabel;
  completedAt: string;
}

export interface UploadOperationDto {
  id: string;
  operationId: string;
  actorId: string;
  folderId: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  conflictPolicy: UploadConflictPolicy;
  expectedBaseVersionId: string | null;
  expectedSha256: string | null;
  sessionId: string | null;
  status: UploadOperationStatus;
  retryable: boolean;
  failureCode: string | null;
  result: UploadOperationResultDto | null;
  expiresAt: string;
  retentionUntil: string;
  createdAt: string;
  updatedAt: string;
}

export type UploadOperationRow = {
  id: string;
  tenant_id: string;
  actor_id: string;
  operation_id: string;
  request_fingerprint: string;
  folder_id: string;
  target_file_id: string | null;
  file_name: string;
  mime_type: string;
  size_bytes: string;
  requested_classification: ClassificationLabel | null;
  conflict_policy: UploadConflictPolicy;
  expected_base_version_id: string | null;
  expected_sha256: string | null;
  session_id: string | null;
  status: UploadOperationStatus;
  retryable: boolean;
  failure_code: string | null;
  file_id: string | null;
  version_id: string | null;
  version_num: string | null;
  sha256: string | null;
  committed_size_bytes: string | null;
  classification: ClassificationLabel | null;
  completed_at: Date | null;
  expires_at: Date;
  retention_until: Date;
  created_at: Date;
  updated_at: Date;
};

/**
 * Deterministic per-`(tenant, actor, operationId)` advisory transaction lock
 * so 10 concurrent identical `upload-init` requests converge to exactly 1 reservation.
 */
export async function lockUploadOperationInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  actorId: string,
  operationId: string
): Promise<void> {
  const key = `upload_op:${tenantId}:${actorId}:${operationId}`;
  await sql`SELECT pg_advisory_xact_lock(hashtextextended(${key}, 0))`.execute(tx);
}

export async function loadLiveUserAndEpochInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  opts?: { asOf?: Date }
): Promise<{ user: OltpAuthUser; epoch: string }> {
  const row = await tx
    .selectFrom('users as u')
    .innerJoin('tenants as t', 't.id', 'u.tenant_id')
    .select([
      'u.id',
      'u.tenant_id',
      'u.email',
      'u.role',
      'u.user_type',
      'u.status',
      't.authz_epoch',
      'u.permission_epoch',
    ])
    .where('u.tenant_id', '=', tenantId)
    .where('u.id', '=', userId)
    .executeTakeFirst();
  if (!row || row.status !== 'active') {
    throw new OltpDomainError('UNAUTHORIZED', 401, 'Active user required');
  }
  const epoch = await resolveAuthzEpoch(tx, tenantId, userId, { asOf: opts?.asOf });
  return {
    user: {
      id: row.id,
      tenantId: row.tenant_id,
      email: row.email,
      role: row.role,
      userType: row.user_type,
      status: row.status,
    },
    epoch,
  };
}

/**
 * Projects an `upload_operations` row through AccessKit `v0.1.0` `protector-json`
 * (`hardProhibitedFields: ['signedUrl', 'objectKey']`, `ownerId eqPrincipalId`).
 */
export function projectUploadOperationDto(
  liveUser: OltpAuthUser,
  epoch: string,
  row: UploadOperationRow
): UploadOperationDto {
  const bundle = compileTenantAccessKitBundle(liveUser.tenantId);
  const principal = toPrincipalSnapshot(liveUser, epoch);
  const resource: ResourceSnapshot = {
    type: 'upload_operation',
    id: row.id,
    tenantId: row.tenant_id,
    version: '1',
    attributes: {
      ownerId: row.actor_id,
      status: row.status,
    },
  };
  const decision = authorize(bundle.compiled, {
    principal,
    resource,
    action: 'upload_operation_read',
    expectedAccessEpoch: epoch,
  });
  if (decision.outcome !== 'allow') {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      `AccessKit denied upload_operation read: ${decision.reasonCode}`
    );
  }

  const protectedRes = protectRead(bundle.uploadOperationReadProtection, decision, {
    type: 'upload_operation',
    id: row.id,
    tenantId: row.tenant_id,
    version: '1',
    values: {
      id: row.id,
      operationId: row.operation_id,
      actorId: row.actor_id,
      folderId: row.folder_id,
      fileName: row.file_name,
      mimeType: row.mime_type,
      sizeBytes: String(row.size_bytes),
      conflictPolicy: row.conflict_policy,
      expectedBaseVersionId: row.expected_base_version_id ?? '',
      expectedSha256: row.expected_sha256 ?? '',
      sessionId: row.session_id ?? '',
      status: row.status,
      retryable: Boolean(row.retryable),
      failureCode: row.failure_code ?? '',
      fileId: row.file_id ?? '',
      versionId: row.version_id ?? '',
      versionNum: row.version_num !== null ? String(row.version_num) : '',
      sha256: row.sha256 ?? '',
      committedSizeBytes:
        row.committed_size_bytes !== null ? String(row.committed_size_bytes) : '',
      classification: row.classification ?? '',
      completedAt: row.completed_at ? row.completed_at.toISOString() : '',
      expiresAt: row.expires_at.toISOString(),
      retentionUntil: row.retention_until.toISOString(),
      createdAt: row.created_at.toISOString(),
      updatedAt: row.updated_at.toISOString(),
    },
  });
  if (protectedRes.status !== 'protected') {
    throw new OltpDomainError('PROJECTION_FAILED', 500, protectedRes.reasonCode);
  }

  const raw = JSON.parse(Buffer.from(protectedRes.response.copyBytes()).toString('utf8')) as {
    id: string;
    operationId: string;
    actorId: string;
    folderId: string;
    fileName: string;
    mimeType: string;
    sizeBytes: string;
    conflictPolicy: UploadConflictPolicy;
    expectedBaseVersionId: string;
    expectedSha256: string;
    sessionId: string;
    status: UploadOperationStatus;
    retryable: boolean;
    failureCode: string;
    fileId: string;
    versionId: string;
    versionNum: string;
    sha256: string;
    committedSizeBytes: string;
    classification: string;
    completedAt: string;
    expiresAt: string;
    retentionUntil: string;
    createdAt: string;
    updatedAt: string;
  };

  const hasResult =
    raw.status === 'completed' &&
    raw.fileId !== '' &&
    raw.versionId !== '' &&
    raw.versionNum !== '' &&
    raw.sha256 !== '' &&
    raw.committedSizeBytes !== '' &&
    raw.classification !== '' &&
    raw.completedAt !== '';

  return {
    id: raw.id,
    operationId: raw.operationId,
    actorId: raw.actorId,
    folderId: raw.folderId,
    fileName: raw.fileName,
    mimeType: raw.mimeType,
    sizeBytes: Number(raw.sizeBytes),
    conflictPolicy: raw.conflictPolicy,
    expectedBaseVersionId: raw.expectedBaseVersionId || null,
    expectedSha256: raw.expectedSha256 || null,
    sessionId: raw.sessionId || null,
    status: raw.status,
    retryable: raw.retryable,
    failureCode: raw.failureCode || null,
    result: hasResult
      ? {
          fileId: raw.fileId,
          versionId: raw.versionId,
          versionNum: Number(raw.versionNum),
          sha256: raw.sha256,
          sizeBytes: Number(raw.committedSizeBytes),
          classification: raw.classification as ClassificationLabel,
          completedAt: raw.completedAt,
        }
      : null,
    expiresAt: raw.expiresAt,
    retentionUntil: raw.retentionUntil,
    createdAt: raw.createdAt,
    updatedAt: raw.updatedAt,
  };
}

export async function createUploadOperationInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    actorId: string;
    operationId: string;
    requestFingerprint: string;
    folderId: string;
    targetFileId: string | null;
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    requestedClassification: ClassificationLabel | null;
    conflictPolicy: UploadConflictPolicy;
    expectedBaseVersionId: string | null;
    expectedSha256: string | null;
    sessionId: string;
    expiresAt: Date;
    now?: Date;
  }
): Promise<UploadOperationRow> {
  const now = input.now ?? new Date();
  const retentionUntil = new Date(now.getTime() + UPLOAD_OPERATION_RETENTION_MS);
  const inserted = await tx
    .insertInto('upload_operations')
    .values({
      id: crypto.randomUUID(),
      tenant_id: input.tenantId,
      actor_id: input.actorId,
      operation_id: input.operationId,
      request_fingerprint: input.requestFingerprint,
      folder_id: input.folderId,
      target_file_id: input.targetFileId,
      file_name: input.fileName,
      mime_type: input.mimeType,
      size_bytes: String(input.sizeBytes),
      requested_classification: input.requestedClassification,
      conflict_policy: input.conflictPolicy,
      expected_base_version_id: input.expectedBaseVersionId,
      expected_sha256: input.expectedSha256,
      session_id: input.sessionId,
      status: 'pending',
      retryable: true,
      failure_code: null,
      file_id: null,
      version_id: null,
      version_num: null,
      sha256: null,
      committed_size_bytes: null,
      classification: null,
      completed_at: null,
      expires_at: input.expiresAt,
      retention_until: retentionUntil,
      created_at: now,
      updated_at: now,
    })
    .returningAll()
    .executeTakeFirstOrThrow();
  return inserted as unknown as UploadOperationRow;
}

export async function markUploadOperationVerifyingInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    actorId: string;
    operationId: string;
  }
): Promise<void> {
  await tx
    .updateTable('upload_operations')
    .set({
      status: 'verifying',
      retryable: true,
      failure_code: null,
      updated_at: new Date(),
    })
    .where('tenant_id', '=', input.tenantId)
    .where('actor_id', '=', input.actorId)
    .where('operation_id', '=', input.operationId)
    .where('status', '=', 'pending')
    .execute();
}

export async function markUploadOperationFailedInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    actorId: string;
    operationId: string;
    sessionId?: string;
    failureCode: string;
    retryable: boolean;
  }
): Promise<boolean> {
  let query = tx
    .updateTable('upload_operations')
    .set({
      status: 'failed',
      retryable: input.retryable,
      failure_code: input.failureCode,
      updated_at: new Date(),
    })
    .where('tenant_id', '=', input.tenantId)
    .where('actor_id', '=', input.actorId)
    .where('operation_id', '=', input.operationId)
    .where('status', 'in', ['pending', 'verifying']);
  if (input.sessionId !== undefined) {
    query = query.where('session_id', '=', input.sessionId);
  }
  const updated = await query.returning('id').executeTakeFirst();
  return Boolean(updated);
}

/**
 * Re-queries an upload operation strictly for its owning actor (`(tenant_id, actor_id, operation_id)`).
 * Performs live folder ACL + API-token (`FOR SHARE`) re-authorization before returning any metadata.
 * Never persists or returns presigned storage URLs or `object_key`.
 */
export async function getUploadOperation(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  rawOperationId: string
): Promise<{
  operation: UploadOperationDto;
  uploadUrl: string | null;
}> {
  const normalized = normalizeUploadOperationId(rawOperationId);
  if (!normalized.ok) {
    throw new OltpDomainError(normalized.code, 400, normalized.message);
  }
  const operationId = normalized.value;

  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user: liveUser } = await loadLiveUserAndEpochInTx(
      tx,
      caller.tenantId,
      caller.id
    );
    const effectiveUser: OltpAuthUser = caller.apiToken
      ? { ...liveUser, apiToken: caller.apiToken }
      : liveUser;

    let row = (await tx
      .selectFrom('upload_operations')
      .selectAll()
      .where('tenant_id', '=', effectiveUser.tenantId)
      .where('actor_id', '=', effectiveUser.id)
      .where('operation_id', '=', operationId)
      .forUpdate()
      .executeTakeFirst()) as unknown as UploadOperationRow | undefined;

    const now = await readDbClockTimestampInTx(tx);
    if (!row || row.retention_until.getTime() <= now.getTime()) {
      throw new OltpDomainError(
        'UPLOAD_OPERATION_NOT_FOUND',
        404,
        'Upload operation not found'
      );
    }

    const requiredScope = row.target_file_id ? 'files:version:create' : 'files:create';
    if (effectiveUser.apiToken) {
      const liveToken = await verifyApiTokenLiveInTx(tx, {
        tenantId: effectiveUser.tenantId,
        tokenId: effectiveUser.apiToken.id,
        userId: effectiveUser.id,
        requiredScope,
        folderId: row.folder_id,
        lockMode: 'share',
      });
      if (!liveToken.ok) {
        if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
          throw new OltpDomainError(
            'UPLOAD_OPERATION_NOT_FOUND',
            404,
            'Upload operation not found'
          );
        }
        throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
      }
    }

    const folderAccess = await resolveTargetAccess(tx, effectiveUser, 'folder', row.folder_id, {
      asOf: now,
    });
    const requiredCap = row.target_file_id ? 'item.upload_version' : 'item.upload_new';
    if (
      !folderAccess ||
      !folderAccess.exists ||
      folderAccess.deletedAt !== null ||
      folderAccess.accessMode !== 'full' ||
      !can(folderAccess.capabilities, requiredCap)
    ) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Forbidden: permission to access this upload operation has been revoked'
      );
    }

    // Reconcile expiry state against authoritative DB clock and linked session row.
    let sessionOpen = false;
    if (row.session_id) {
      const session = await tx
        .selectFrom('sync_upload_sessions')
        .select(['status', 'expires_at'])
        .where('tenant_id', '=', row.tenant_id)
        .where('id', '=', row.session_id)
        .executeTakeFirst();
      if (session && session.status === 'open' && session.expires_at.getTime() > now.getTime()) {
        sessionOpen = true;
      }
    }

    if (
      (row.status === 'pending' || row.status === 'verifying') &&
      (row.expires_at.getTime() <= now.getTime() || !sessionOpen)
    ) {
      const updated = (await tx
        .updateTable('upload_operations')
        .set({
          status: 'expired',
          retryable: true,
          failure_code: 'UPLOAD_SESSION_EXPIRED',
          updated_at: now,
        })
        .where('tenant_id', '=', row.tenant_id)
        .where('actor_id', '=', row.actor_id)
        .where('operation_id', '=', row.operation_id)
        .where('status', 'in', ['pending', 'verifying'])
        .returningAll()
        .executeTakeFirst()) as unknown as UploadOperationRow | undefined;
      if (updated) {
        row = updated;
      }
    }

    const liveEpoch = await resolveAuthzEpoch(tx, effectiveUser.tenantId, effectiveUser.id, {
      asOf: now,
    });
    const dto = projectUploadOperationDto(liveUser, liveEpoch, row);
    const uploadUrl =
      row.status === 'pending' && sessionOpen && row.session_id
        ? `/api/files/upload-put/${encodeURIComponent(row.session_id)}`
        : null;

    return { operation: dto, uploadUrl };
  });
}

/**
 * Transitions expired `pending`/`verifying` operations to `expired` (retryable)
 * and deletes operation records past `retention_until`.
 */
export async function cleanupExpiredUploadOperations(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  now?: Date
): Promise<{ expiredCount: number; deletedCount: number }> {
  const effectiveNow = now ?? (await readDbClockTimestampInTx(tx));
  const expiredRes = await sql<{ id: string }>`
    WITH to_expire AS (
      SELECT tenant_id, actor_id, operation_id
        FROM upload_operations
       WHERE tenant_id = ${tenantId}
         AND status IN ('pending', 'verifying')
         AND expires_at <= ${effectiveNow}
       ORDER BY expires_at ASC
       LIMIT 500
       FOR UPDATE SKIP LOCKED
    )
    UPDATE upload_operations uo
       SET status = 'expired',
           retryable = true,
           failure_code = 'UPLOAD_SESSION_EXPIRED',
           updated_at = ${effectiveNow}
      FROM to_expire
     WHERE uo.tenant_id = to_expire.tenant_id
       AND uo.actor_id = to_expire.actor_id
       AND uo.operation_id = to_expire.operation_id
    RETURNING uo.id
  `.execute(tx);

  const deletedRes = await sql<{ id: string }>`
    WITH to_delete AS (
      SELECT tenant_id, actor_id, operation_id
        FROM upload_operations
       WHERE tenant_id = ${tenantId}
         AND retention_until <= ${effectiveNow}
         AND (status NOT IN ('pending', 'verifying') OR expires_at <= ${effectiveNow})
       ORDER BY retention_until ASC
       LIMIT 500
       FOR UPDATE SKIP LOCKED
    )
    DELETE FROM upload_operations uo
     USING to_delete
     WHERE uo.tenant_id = to_delete.tenant_id
       AND uo.actor_id = to_delete.actor_id
       AND uo.operation_id = to_delete.operation_id
    RETURNING uo.id
  `.execute(tx);

  return {
    expiredCount: expiredRes.rows.length,
    deletedCount: deletedRes.rows.length,
  };
}

export type { UploadOperationsTable };
