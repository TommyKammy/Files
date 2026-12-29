import crypto from 'node:crypto';
import type { PgBoss } from 'pg-boss';
import { sql, type Transaction } from 'kysely';
import type {
  LegalHoldStatus,
  LegalHoldTargetType,
  OltpDatabase,
  RetentionPolicyTargetType,
} from '../db/types.js';
import {
  CLASSIFICATION_RANK,
  isTenantAdmin,
  type ClassificationLabel,
} from '../domain/capabilities.js';
import {
  enqueueOutboxEvent,
  recordAuditLog,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import { canonicalIdempotencyPayloadHash } from '../security/idempotency.js';
import type { OltpAuthUser } from './authorization-repository.js';
import {
  lockIdempotencyKey,
  lockTenantFolderHierarchy,
  OltpDomainError,
} from './folder-repository.js';
import {
  assertIdempotencyRecordMatches,
  insertIdempotencyRecordInTx,
  readIdempotencyRecordInTx,
} from './idempotency-repository.js';

const MS_PER_DAY = 86_400_000;
const VALID_CLASSIFICATIONS = new Set<ClassificationLabel>([
  'unset',
  'confidential',
  'internal',
  'public',
]);
const VALID_HOLD_TARGET_TYPES = new Set<LegalHoldTargetType>(['folder', 'file', 'user']);
const VALID_RETENTION_TARGET_TYPES = new Set<RetentionPolicyTargetType>([
  'folder',
  'classification',
]);

export interface PurgeProtectionResult {
  blocked: boolean;
  reason: 'legal_hold' | 'retention_policy' | null;
  holdId?: string;
  holdName?: string;
  policyId?: string;
  policyName?: string;
  retainUntil?: string;
}

export interface LegalHoldDto {
  id: string;
  name: string;
  reason: string | null;
  targetType: LegalHoldTargetType;
  targetId: string;
  status: LegalHoldStatus;
  createdBy: string;
  releasedBy: string | null;
  releasedAt: string | null;
  createdAt: string;
}

export interface RetentionPolicyDto {
  id: string;
  name: string;
  targetType: RetentionPolicyTargetType;
  targetValue: string;
  retentionDays: number;
  policyVersion: string;
  enabled: boolean;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

function toLegalHoldDto(row: {
  id: string;
  name: string;
  reason: string | null;
  target_type: LegalHoldTargetType;
  target_id: string;
  status: LegalHoldStatus;
  created_by: string;
  released_by: string | null;
  released_at: Date | null;
  created_at: Date;
}): LegalHoldDto {
  return {
    id: row.id,
    name: row.name,
    reason: row.reason,
    targetType: row.target_type,
    targetId: row.target_id,
    status: row.status,
    createdBy: row.created_by,
    releasedBy: row.released_by,
    releasedAt: row.released_at ? row.released_at.toISOString() : null,
    createdAt: row.created_at.toISOString(),
  };
}

function toRetentionPolicyDto(row: {
  id: string;
  name: string;
  target_type: RetentionPolicyTargetType;
  target_value: string;
  retention_days: number;
  policy_version?: string;
  enabled: boolean;
  created_by: string;
  created_at: Date;
  updated_at: Date;
}): RetentionPolicyDto {
  return {
    id: row.id,
    name: row.name,
    targetType: row.target_type,
    targetValue: row.target_value,
    retentionDays: row.retention_days,
    policyVersion: String(row.policy_version ?? '1'),
    enabled: row.enabled,
    createdBy: row.created_by,
    createdAt: row.created_at.toISOString(),
    updatedAt: row.updated_at.toISOString(),
  };
}

function assertTenantAdmin(user: OltpAuthUser): void {
  if (!isTenantAdmin(user)) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'Forbidden: tenant admin role required for legal hold and retention management'
    );
  }
}

async function requireActiveTenantAdminInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser
): Promise<OltpAuthUser> {
  const row = await tx
    .selectFrom('users')
    .select(['id', 'tenant_id', 'email', 'role', 'user_type', 'status'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', user.id)
    .forShare()
    .executeTakeFirst();
  if (
    !row ||
    row.status !== 'active' ||
    !isTenantAdmin({
      role: row.role,
      userType: row.user_type,
      status: row.status,
    })
  ) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'Forbidden: active tenant admin role required for legal hold and retention management'
    );
  }
  return {
    id: row.id,
    tenantId: row.tenant_id,
    email: row.email,
    role: row.role,
    userType: row.user_type,
    status: row.status,
  };
}

export function formatPurgeProtectionMessage(result: PurgeProtectionResult): string {
  if (result.reason === 'retention_policy') {
    const label = result.policyName ? `「${result.policyName}」` : '';
    const until = result.retainUntil ? ` (${result.retainUntil} まで)` : '';
    return `保持ポリシー${label}の保持期間内のため完全に削除できません${until}。`;
  }
  const label = result.holdName ? `「${result.holdName}」` : '';
  return `法的保持${label}が有効なため完全に削除できません。`;
}

/**
 * Checks whether moving a folder subtree (`includeSelf: false`) or an individual file
 * (`includeSelf: true`) from `fromFolderId` to `toFolderId` would detach any folder
 * carrying an active folder-scoped Legal Hold or an enabled Retention Policy that still
 * protects unexpired content in the moving file or subtree.
 */
export async function checkDetachedFolderProtectionsInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  input: {
    fromFolderId: string;
    toFolderId: string | null;
    includeSelf: boolean;
    movingItemCreatedAt?: Date;
    movingFileId?: string;
    now?: Date;
  }
): Promise<PurgeProtectionResult> {
  const minDepth = input.includeSelf ? 0 : 1;
  const nowIso = (input.now ?? new Date()).toISOString();

  let effectiveMovingAnchor = input.movingItemCreatedAt ?? null;
  if (input.includeSelf && input.movingFileId) {
    const maxObjRes = await sql<{ max_created_at: Date | null }>`
      SELECT MAX(created_at) AS max_created_at
        FROM file_objects
       WHERE tenant_id = ${tenantId}
         AND file_id = ${input.movingFileId}
    `.execute(tx);
    const maxObjCreatedAt = maxObjRes.rows[0]?.max_created_at;
    if (
      maxObjCreatedAt &&
      (!effectiveMovingAnchor || maxObjCreatedAt.getTime() > effectiveMovingAnchor.getTime())
    ) {
      effectiveMovingAnchor = maxObjCreatedAt;
    }
  }

  const detachedHold = await sql<{ id: string; name: string }>`
    SELECT lh.id, lh.name
      FROM folder_closures fc_old
      JOIN legal_holds lh
        ON lh.tenant_id = fc_old.tenant_id
       AND lh.status = 'active'
       AND lh.target_type = 'folder'
       AND lh.target_id = fc_old.ancestor_id
     WHERE fc_old.tenant_id = ${tenantId}
       AND fc_old.descendant_id = ${input.fromFolderId}
       AND fc_old.depth >= ${minDepth}
       AND (
         ${input.toFolderId}::text IS NULL
         OR fc_old.ancestor_id NOT IN (
           SELECT fc_new.ancestor_id
             FROM folder_closures fc_new
            WHERE fc_new.tenant_id = ${tenantId}
              AND fc_new.descendant_id = ${input.toFolderId ?? ''}
         )
       )
     ORDER BY lh.created_at ASC
     LIMIT 1
  `.execute(tx);
  if (detachedHold.rows[0]) {
    return {
      blocked: true,
      reason: 'legal_hold',
      holdId: detachedHold.rows[0].id,
      holdName: detachedHold.rows[0].name,
    };
  }

  const unexpiredContentPredicate = input.includeSelf
    ? effectiveMovingAnchor && Number.isFinite(effectiveMovingAnchor.getTime())
      ? sql`AND ${nowIso}::timestamptz < (${effectiveMovingAnchor.toISOString()}::timestamptz + (rp.retention_days * interval '24 hours'))`
      : sql``
    : sql`AND (
            EXISTS (
              SELECT 1
                FROM folders f
               WHERE f.tenant_id = ${tenantId}
                 AND f.id IN (
                   SELECT sub.descendant_id
                     FROM folder_closures sub
                    WHERE sub.tenant_id = ${tenantId}
                      AND sub.ancestor_id = ${input.fromFolderId}
                 )
                 AND ${nowIso}::timestamptz < (f.created_at + (rp.retention_days * interval '24 hours'))
            )
            OR EXISTS (
              SELECT 1
                FROM files fl
               WHERE fl.tenant_id = ${tenantId}
                 AND fl.folder_id IN (
                   SELECT sub.descendant_id
                     FROM folder_closures sub
                    WHERE sub.tenant_id = ${tenantId}
                      AND sub.ancestor_id = ${input.fromFolderId}
                 )
                 AND (
                   ${nowIso}::timestamptz < (fl.created_at + (rp.retention_days * interval '24 hours'))
                   OR EXISTS (
                     SELECT 1
                       FROM file_objects fo
                      WHERE fo.tenant_id = fl.tenant_id
                        AND fo.file_id = fl.id
                        AND ${nowIso}::timestamptz < (fo.created_at + (rp.retention_days * interval '24 hours'))
                   )
                 )
            )
          )`;

  const detachedRetention = await sql<{ id: string; name: string }>`
    SELECT rp.id, rp.name
      FROM folder_closures fc_old
      JOIN retention_policies rp
        ON rp.tenant_id = fc_old.tenant_id
       AND rp.enabled = true
       AND rp.target_type = 'folder'
       AND rp.target_value = fc_old.ancestor_id
     WHERE fc_old.tenant_id = ${tenantId}
       AND fc_old.descendant_id = ${input.fromFolderId}
       AND fc_old.depth >= ${minDepth}
       AND (
         ${input.toFolderId}::text IS NULL
         OR fc_old.ancestor_id NOT IN (
           SELECT fc_new.ancestor_id
             FROM folder_closures fc_new
            WHERE fc_new.tenant_id = ${tenantId}
              AND fc_new.descendant_id = ${input.toFolderId ?? ''}
         )
       )
       ${unexpiredContentPredicate}
     ORDER BY rp.created_at ASC
     LIMIT 1
  `.execute(tx);
  if (detachedRetention.rows[0]) {
    return {
      blocked: true,
      reason: 'retention_policy',
      policyId: detachedRetention.rows[0].id,
      policyName: detachedRetention.rows[0].name,
    };
  }

  return { blocked: false, reason: null };
}

/**
 * Checks whether changing a file's or folder's classification from `fromClassification`
 * to `toClassification` would detach an active, unexpired classification-scoped retention
 * policy without an equal-or-longer enabled policy covering `toClassification`.
 */
export async function checkDetachedClassificationRetentionInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  input: {
    fromClassification: ClassificationLabel;
    toClassification: ClassificationLabel;
    createdAt: Date;
    /** When provided for a file, anchors checks to `GREATEST(createdAt, MAX(file_objects.created_at))`. */
    fileId?: string;
    now?: Date;
  }
): Promise<PurgeProtectionResult> {
  if (input.fromClassification === input.toClassification) {
    return { blocked: false, reason: null };
  }
  let createdMs = input.createdAt.getTime();
  if (input.fileId) {
    const maxObjRes = await sql<{ max_created_at: Date | null }>`
      SELECT MAX(created_at) AS max_created_at
        FROM file_objects
       WHERE tenant_id = ${tenantId}
         AND file_id = ${input.fileId}
    `.execute(tx);
    const maxObjCreatedAt = maxObjRes.rows[0]?.max_created_at;
    if (
      maxObjCreatedAt &&
      (!Number.isFinite(createdMs) || maxObjCreatedAt.getTime() > createdMs)
    ) {
      createdMs = maxObjCreatedAt.getTime();
    }
  }
  if (!Number.isFinite(createdMs)) {
    return { blocked: false, reason: null };
  }
  const nowMs = (input.now ?? new Date()).getTime();

  const sourcePolicies = await tx
    .selectFrom('retention_policies')
    .select(['id', 'name', 'retention_days'])
    .where('tenant_id', '=', tenantId)
    .where('enabled', '=', true)
    .where('target_type', '=', 'classification')
    .where('target_value', '=', input.fromClassification)
    .orderBy('retention_days', 'desc')
    .orderBy('created_at', 'asc')
    .execute();

  if (sourcePolicies.length === 0) {
    return { blocked: false, reason: null };
  }

  const longestActive = sourcePolicies.find(
    (policy) => nowMs < createdMs + policy.retention_days * MS_PER_DAY
  );
  if (!longestActive) {
    return { blocked: false, reason: null };
  }

  const destPolicy = await tx
    .selectFrom('retention_policies')
    .select('retention_days')
    .where('tenant_id', '=', tenantId)
    .where('enabled', '=', true)
    .where('target_type', '=', 'classification')
    .where('target_value', '=', input.toClassification)
    .orderBy('retention_days', 'desc')
    .executeTakeFirst();

  if (destPolicy && destPolicy.retention_days >= longestActive.retention_days) {
    return { blocked: false, reason: null };
  }

  return {
    blocked: true,
    reason: 'retention_policy',
    policyId: longestActive.id,
    policyName: longestActive.name,
    retainUntil: new Date(createdMs + longestActive.retention_days * MS_PER_DAY).toISOString(),
  };
}

/**
 * Checks whether escalating the classification of folders and files within the subtree rooted
 * at `rootFolderId` to `targetClassification` would detach any active, unexpired
 * classification-scoped retention policy lacking an equal-or-longer enabled policy on
 * `targetClassification`.
 */
export async function checkDetachedSubtreeClassificationRetentionInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  input: {
    rootFolderId: string;
    targetClassification: ClassificationLabel;
    excludeRootFolder?: boolean;
    onlyActive?: boolean;
    now?: Date;
  }
): Promise<PurgeProtectionResult> {
  const nowIso = (input.now ?? new Date()).toISOString();
  const targetRank = CLASSIFICATION_RANK[input.targetClassification];
  const activeFolderFilter = input.onlyActive ? sql`AND f.deleted_at IS NULL` : sql``;
  const activeFileFilter = input.onlyActive ? sql`AND fl.deleted_at IS NULL` : sql``;
  const excludeRootFilter = input.excludeRootFolder
    ? sql`AND fc.descendant_id <> ${input.rootFolderId}`
    : sql``;

  const detached = await sql<{ id: string; name: string }>`
    SELECT rp.id, rp.name
      FROM retention_policies rp
     WHERE rp.tenant_id = ${tenantId}
       AND rp.enabled = true
       AND rp.target_type = 'classification'
       AND (
         EXISTS (
           SELECT 1
             FROM folders f
            WHERE f.tenant_id = ${tenantId}
              ${activeFolderFilter}
              AND f.id IN (
                SELECT fc.descendant_id
                  FROM folder_closures fc
                 WHERE fc.tenant_id = ${tenantId}
                   AND fc.ancestor_id = ${input.rootFolderId}
                   ${excludeRootFilter}
              )
              AND f.classification = rp.target_value
              AND (
                CASE f.classification
                  WHEN 'confidential' THEN 3
                  WHEN 'internal' THEN 2
                  WHEN 'public' THEN 1
                  ELSE 0
                END
              ) < ${targetRank}
              AND ${nowIso}::timestamptz < (f.created_at + (rp.retention_days * interval '24 hours'))
         )
         OR EXISTS (
           SELECT 1
             FROM files fl
            WHERE fl.tenant_id = ${tenantId}
              ${activeFileFilter}
              AND fl.folder_id IN (
                SELECT fc.descendant_id
                  FROM folder_closures fc
                 WHERE fc.tenant_id = ${tenantId}
                   AND fc.ancestor_id = ${input.rootFolderId}
              )
              AND fl.classification = rp.target_value
              AND (
                CASE fl.classification
                  WHEN 'confidential' THEN 3
                  WHEN 'internal' THEN 2
                  WHEN 'public' THEN 1
                  ELSE 0
                END
              ) < ${targetRank}
              AND (
                ${nowIso}::timestamptz < (fl.created_at + (rp.retention_days * interval '24 hours'))
                OR EXISTS (
                  SELECT 1
                    FROM file_objects fo
                   WHERE fo.tenant_id = fl.tenant_id
                     AND fo.file_id = fl.id
                     AND ${nowIso}::timestamptz < (fo.created_at + (rp.retention_days * interval '24 hours'))
                )
              )
         )
       )
       AND NOT EXISTS (
         SELECT 1
           FROM retention_policies rp_dest
          WHERE rp_dest.tenant_id = ${tenantId}
            AND rp_dest.enabled = true
            AND rp_dest.target_type = 'classification'
            AND rp_dest.target_value = ${input.targetClassification}
            AND rp_dest.retention_days >= rp.retention_days
       )
     ORDER BY rp.retention_days DESC, rp.created_at ASC
     LIMIT 1
  `.execute(tx);

  if (detached.rows[0]) {
    return {
      blocked: true,
      reason: 'retention_policy',
      policyId: detached.rows[0].id,
      policyName: detached.rows[0].name,
    };
  }
  return { blocked: false, reason: null };
}

/**
 * Evaluates whether a file or folder is protected from permanent purge by an
 * active legal hold (direct, ancestor folder, descendant, or creator user) or
 * an active retention policy whose retention window has not yet elapsed.
 */
export async function checkPurgeProtectionInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  targetType: 'file' | 'folder',
  targetId: string,
  opts?: { now?: Date }
): Promise<PurgeProtectionResult> {
  const nowMs = (opts?.now ?? new Date()).getTime();

  // (a) Direct active legal hold on the target itself
  const directHold = await tx
    .selectFrom('legal_holds')
    .select(['id', 'name'])
    .where('tenant_id', '=', tenantId)
    .where('status', '=', 'active')
    .where('target_type', '=', targetType)
    .where('target_id', '=', targetId)
    .orderBy('created_at', 'asc')
    .executeTakeFirst();
  if (directHold) {
    return {
      blocked: true,
      reason: 'legal_hold',
      holdId: directHold.id,
      holdName: directHold.name,
    };
  }

  let folderId: string | null = null;
  let createdBy: string | null = null;
  let classification: ClassificationLabel | null = null;
  let createdAt: Date | null = null;

  if (targetType === 'file') {
    const fileRow = await tx
      .selectFrom('files')
      .select(['folder_id', 'created_by', 'classification', 'created_at'])
      .where('tenant_id', '=', tenantId)
      .where('id', '=', targetId)
      .executeTakeFirst();
    if (fileRow) {
      folderId = fileRow.folder_id;
      createdBy = fileRow.created_by;
      classification = fileRow.classification;
      createdAt = fileRow.created_at;
    }
  } else {
    const folderRow = await tx
      .selectFrom('folders')
      .select(['created_by', 'classification', 'created_at'])
      .where('tenant_id', '=', tenantId)
      .where('id', '=', targetId)
      .executeTakeFirst();
    if (folderRow) {
      createdBy = folderRow.created_by;
      classification = folderRow.classification;
      createdAt = folderRow.created_at;
    }
  }

  // (b) Ancestor folder hold (and descendant folder / file holds when purging a folder)
  if (targetType === 'file' && folderId) {
    const ancestorHold = await sql<{ id: string; name: string }>`
      SELECT lh.id, lh.name
        FROM folder_closures fc
        JOIN legal_holds lh
          ON lh.tenant_id = fc.tenant_id
         AND lh.status = 'active'
         AND lh.target_type = 'folder'
         AND lh.target_id = fc.ancestor_id
       WHERE fc.tenant_id = ${tenantId}
         AND fc.descendant_id = ${folderId}
       ORDER BY lh.created_at ASC
       LIMIT 1
    `.execute(tx);
    if (ancestorHold.rows[0]) {
      return {
        blocked: true,
        reason: 'legal_hold',
        holdId: ancestorHold.rows[0].id,
        holdName: ancestorHold.rows[0].name,
      };
    }
  } else if (targetType === 'folder') {
    const relatedFolderHold = await sql<{ id: string; name: string }>`
      SELECT lh.id, lh.name
        FROM legal_holds lh
       WHERE lh.tenant_id = ${tenantId}
         AND lh.status = 'active'
         AND lh.target_type = 'folder'
         AND (
           lh.target_id IN (
             SELECT ancestor_id
               FROM folder_closures
              WHERE tenant_id = ${tenantId} AND descendant_id = ${targetId}
           )
           OR lh.target_id IN (
             SELECT descendant_id
               FROM folder_closures
              WHERE tenant_id = ${tenantId} AND ancestor_id = ${targetId}
           )
         )
       ORDER BY lh.created_at ASC
       LIMIT 1
    `.execute(tx);
    if (relatedFolderHold.rows[0]) {
      return {
        blocked: true,
        reason: 'legal_hold',
        holdId: relatedFolderHold.rows[0].id,
        holdName: relatedFolderHold.rows[0].name,
      };
    }

    const descendantFileHold = await sql<{ id: string; name: string }>`
      SELECT lh.id, lh.name
        FROM legal_holds lh
        JOIN files fl
          ON fl.tenant_id = lh.tenant_id
         AND lh.target_type = 'file'
         AND lh.target_id = fl.id
        JOIN folder_closures fc
          ON fc.tenant_id = fl.tenant_id
         AND fc.descendant_id = fl.folder_id
       WHERE lh.tenant_id = ${tenantId}
         AND lh.status = 'active'
         AND fc.ancestor_id = ${targetId}
       ORDER BY lh.created_at ASC
       LIMIT 1
    `.execute(tx);
    if (descendantFileHold.rows[0]) {
      return {
        blocked: true,
        reason: 'legal_hold',
        holdId: descendantFileHold.rows[0].id,
        holdName: descendantFileHold.rows[0].name,
      };
    }
  }

  // (c) Active legal hold on creator user (including version creators & descendant folder/version creators)
  if (createdBy) {
    const userHold = await tx
      .selectFrom('legal_holds')
      .select(['id', 'name'])
      .where('tenant_id', '=', tenantId)
      .where('status', '=', 'active')
      .where('target_type', '=', 'user')
      .where('target_id', '=', createdBy)
      .orderBy('created_at', 'asc')
      .executeTakeFirst();
    if (userHold) {
      return {
        blocked: true,
        reason: 'legal_hold',
        holdId: userHold.id,
        holdName: userHold.name,
      };
    }
  }

  if (targetType === 'file') {
    const versionUserHold = await sql<{ id: string; name: string }>`
      SELECT lh.id, lh.name
        FROM legal_holds lh
        JOIN file_objects fo
          ON fo.tenant_id = lh.tenant_id
         AND lh.target_type = 'user'
         AND lh.target_id = fo.created_by
       WHERE lh.tenant_id = ${tenantId}
         AND lh.status = 'active'
         AND fo.file_id = ${targetId}
       ORDER BY lh.created_at ASC
       LIMIT 1
    `.execute(tx);
    if (versionUserHold.rows[0]) {
      return {
        blocked: true,
        reason: 'legal_hold',
        holdId: versionUserHold.rows[0].id,
        holdName: versionUserHold.rows[0].name,
      };
    }
  }

  if (targetType === 'folder') {
    const descendantUserHold = await sql<{ id: string; name: string }>`
      SELECT lh.id, lh.name
        FROM legal_holds lh
        JOIN files fl
          ON fl.tenant_id = lh.tenant_id
         AND lh.target_type = 'user'
         AND lh.target_id = fl.created_by
        JOIN folder_closures fc
          ON fc.tenant_id = fl.tenant_id
         AND fc.descendant_id = fl.folder_id
       WHERE lh.tenant_id = ${tenantId}
         AND lh.status = 'active'
         AND fc.ancestor_id = ${targetId}
       ORDER BY lh.created_at ASC
       LIMIT 1
    `.execute(tx);
    if (descendantUserHold.rows[0]) {
      return {
        blocked: true,
        reason: 'legal_hold',
        holdId: descendantUserHold.rows[0].id,
        holdName: descendantUserHold.rows[0].name,
      };
    }

    const descendantFolderUserHold = await sql<{ id: string; name: string }>`
      SELECT lh.id, lh.name
        FROM legal_holds lh
        JOIN folders fsub
          ON fsub.tenant_id = lh.tenant_id
         AND lh.target_type = 'user'
         AND lh.target_id = fsub.created_by
        JOIN folder_closures fc
          ON fc.tenant_id = fsub.tenant_id
         AND fc.descendant_id = fsub.id
       WHERE lh.tenant_id = ${tenantId}
         AND lh.status = 'active'
         AND fc.ancestor_id = ${targetId}
         AND fc.depth > 0
       ORDER BY lh.created_at ASC
       LIMIT 1
    `.execute(tx);
    if (descendantFolderUserHold.rows[0]) {
      return {
        blocked: true,
        reason: 'legal_hold',
        holdId: descendantFolderUserHold.rows[0].id,
        holdName: descendantFolderUserHold.rows[0].name,
      };
    }
  }

  // (d) Active retention policies on classification or ancestor folders
  const evalRetention = async (
    evalFolderId: string | null,
    evalClassification: ClassificationLabel | null,
    evalCreatedAt: Date | null
  ): Promise<PurgeProtectionResult | null> => {
    if (!evalCreatedAt) return null;
    const createdMs = evalCreatedAt.getTime();
    if (!Number.isFinite(createdMs)) return null;

    const matching = await sql<{ id: string; name: string; retention_days: number }>`
      SELECT id, name, retention_days
        FROM retention_policies
       WHERE tenant_id = ${tenantId}
         AND enabled = true
         AND (
           (target_type = 'classification' AND target_value = ${evalClassification ?? ''})
           OR (
             target_type = 'folder'
             AND ${evalFolderId}::text IS NOT NULL
             AND target_value IN (
               SELECT ancestor_id
                 FROM folder_closures
                WHERE tenant_id = ${tenantId}
                  AND descendant_id = ${evalFolderId ?? ''}
             )
           )
         )
       ORDER BY retention_days DESC, created_at ASC
    `.execute(tx);

    for (const policy of matching.rows) {
      const retainUntilMs = createdMs + policy.retention_days * MS_PER_DAY;
      if (nowMs < retainUntilMs) {
        return {
          blocked: true,
          reason: 'retention_policy',
          policyId: policy.id,
          policyName: policy.name,
          retainUntil: new Date(retainUntilMs).toISOString(),
        };
      }
    }
    return null;
  };

  let effectiveRetentionAnchor = createdAt;
  if (targetType === 'file') {
    const maxObjRes = await sql<{ max_created_at: Date | null }>`
      SELECT MAX(created_at) AS max_created_at
        FROM file_objects
       WHERE tenant_id = ${tenantId}
         AND file_id = ${targetId}
    `.execute(tx);
    const maxObjCreatedAt = maxObjRes.rows[0]?.max_created_at;
    if (
      maxObjCreatedAt &&
      (!effectiveRetentionAnchor || maxObjCreatedAt.getTime() > effectiveRetentionAnchor.getTime())
    ) {
      effectiveRetentionAnchor = maxObjCreatedAt;
    }
  }

  const selfRetention = await evalRetention(
    targetType === 'folder' ? targetId : folderId,
    classification,
    effectiveRetentionAnchor
  );
  if (selfRetention) {
    return selfRetention;
  }

  // When purging a folder, verify no descendant file, descendant version, or descendant
  // folder has a stricter classification or newer created_at inside an active retention window.
  if (targetType === 'folder') {
    const childPolicyMatch = await sql<{
      id: string;
      name: string;
      retain_until: Date;
    }>`
      SELECT rp.id,
             rp.name,
             (GREATEST(fl.created_at, COALESCE((
               SELECT MAX(fo.created_at)
                 FROM file_objects fo
                WHERE fo.tenant_id = fl.tenant_id
                  AND fo.file_id = fl.id
             ), fl.created_at)) + (rp.retention_days * interval '24 hours')) AS retain_until
        FROM folder_closures fc_sub
        JOIN files fl
          ON fl.tenant_id = fc_sub.tenant_id
         AND fl.folder_id = fc_sub.descendant_id
        JOIN retention_policies rp
          ON rp.tenant_id = fl.tenant_id
         AND rp.enabled = true
         AND (
           (rp.target_type = 'classification' AND rp.target_value = fl.classification)
           OR (
             rp.target_type = 'folder'
             AND rp.target_value IN (
               SELECT fc_anc.ancestor_id
                 FROM folder_closures fc_anc
                WHERE fc_anc.tenant_id = fl.tenant_id
                  AND fc_anc.descendant_id = fl.folder_id
             )
           )
         )
       WHERE fc_sub.tenant_id = ${tenantId}
         AND fc_sub.ancestor_id = ${targetId}
         AND (GREATEST(fl.created_at, COALESCE((
           SELECT MAX(fo.created_at)
             FROM file_objects fo
            WHERE fo.tenant_id = fl.tenant_id
              AND fo.file_id = fl.id
         ), fl.created_at)) + (rp.retention_days * interval '24 hours')) > ${new Date(nowMs)}
       ORDER BY retain_until DESC
       LIMIT 1
    `.execute(tx);
    if (childPolicyMatch.rows[0]) {
      return {
        blocked: true,
        reason: 'retention_policy',
        policyId: childPolicyMatch.rows[0].id,
        policyName: childPolicyMatch.rows[0].name,
        retainUntil: childPolicyMatch.rows[0].retain_until.toISOString(),
      };
    }

    const childFolderPolicyMatch = await sql<{
      id: string;
      name: string;
      retain_until: Date;
    }>`
      SELECT rp.id,
             rp.name,
             (fsub.created_at + (rp.retention_days * interval '24 hours')) AS retain_until
        FROM folder_closures fc_sub
        JOIN folders fsub
          ON fsub.tenant_id = fc_sub.tenant_id
         AND fsub.id = fc_sub.descendant_id
        JOIN retention_policies rp
          ON rp.tenant_id = fsub.tenant_id
         AND rp.enabled = true
         AND (
           (rp.target_type = 'classification' AND rp.target_value = fsub.classification)
           OR (
             rp.target_type = 'folder'
             AND rp.target_value IN (
               SELECT fc_anc.ancestor_id
                 FROM folder_closures fc_anc
                WHERE fc_anc.tenant_id = fsub.tenant_id
                  AND fc_anc.descendant_id = fsub.id
             )
           )
         )
       WHERE fc_sub.tenant_id = ${tenantId}
         AND fc_sub.ancestor_id = ${targetId}
         AND fc_sub.depth > 0
         AND (fsub.created_at + (rp.retention_days * interval '24 hours')) > ${new Date(nowMs)}
       ORDER BY retain_until DESC
       LIMIT 1
    `.execute(tx);
    if (childFolderPolicyMatch.rows[0]) {
      return {
        blocked: true,
        reason: 'retention_policy',
        policyId: childFolderPolicyMatch.rows[0].id,
        policyName: childFolderPolicyMatch.rows[0].name,
        retainUntil: childFolderPolicyMatch.rows[0].retain_until.toISOString(),
      };
    }

    const descendantVersionUserHold = await sql<{ id: string; name: string }>`
      SELECT lh.id, lh.name
        FROM legal_holds lh
        JOIN file_objects fo
          ON fo.tenant_id = lh.tenant_id
         AND lh.target_type = 'user'
         AND lh.target_id = fo.created_by
        JOIN files fl
          ON fl.tenant_id = fo.tenant_id
         AND fl.id = fo.file_id
        JOIN folder_closures fc
          ON fc.tenant_id = fl.tenant_id
         AND fc.descendant_id = fl.folder_id
       WHERE lh.tenant_id = ${tenantId}
         AND lh.status = 'active'
         AND fc.ancestor_id = ${targetId}
       ORDER BY lh.created_at ASC
       LIMIT 1
    `.execute(tx);
    if (descendantVersionUserHold.rows[0]) {
      return {
        blocked: true,
        reason: 'legal_hold',
        holdId: descendantVersionUserHold.rows[0].id,
        holdName: descendantVersionUserHold.rows[0].name,
      };
    }
  }

  // (e) Immutable per-version retention snapshots (`file_version_retentions`).
  // Enforced even if the originating retention policy was later disabled, shortened, deleted,
  // or detached by a folder move or classification change (Issue #4).
  const nowDate = new Date(nowMs);
  if (targetType === 'file') {
    const versionSnapshot = await tx
      .selectFrom('file_version_retentions')
      .select(['policy_id', 'policy_name', 'retain_until'])
      .where('tenant_id', '=', tenantId)
      .where('file_id', '=', targetId)
      .where('retain_until', '>', nowDate)
      .orderBy('retain_until', 'desc')
      .executeTakeFirst();
    if (versionSnapshot) {
      return {
        blocked: true,
        reason: 'retention_policy',
        policyId: versionSnapshot.policy_id ?? undefined,
        policyName: versionSnapshot.policy_name,
        retainUntil: versionSnapshot.retain_until.toISOString(),
      };
    }
  } else {
    const childSnapshot = await sql<{
      policy_id: string | null;
      policy_name: string;
      retain_until: Date;
    }>`
      SELECT fvr.policy_id, fvr.policy_name, fvr.retain_until
        FROM folder_closures fc_sub
        JOIN files fl
          ON fl.tenant_id = fc_sub.tenant_id
         AND fl.folder_id = fc_sub.descendant_id
        JOIN file_version_retentions fvr
          ON fvr.tenant_id = fl.tenant_id
         AND fvr.file_id = fl.id
       WHERE fc_sub.tenant_id = ${tenantId}
         AND fc_sub.ancestor_id = ${targetId}
         AND fvr.retain_until > ${nowDate}
       ORDER BY fvr.retain_until DESC
       LIMIT 1
    `.execute(tx);
    if (childSnapshot.rows[0]) {
      return {
        blocked: true,
        reason: 'retention_policy',
        policyId: childSnapshot.rows[0].policy_id ?? undefined,
        policyName: childSnapshot.rows[0].policy_name,
        retainUntil: childSnapshot.rows[0].retain_until.toISOString(),
      };
    }
  }

  return { blocked: false, reason: null };
}

/**
 * Shared purge-protection evaluation for a single immutable file version (`fileId + versionId`).
 * Checks:
 *   1. Active legal holds on the file, ancestor folders, or creator user.
 *   2. Immutable `file_version_retentions` snapshot for this exact `versionId` (strict `now < retain_until`).
 *   3. Currently enabled dynamic `retention_policies` covering the file's classification or ancestor folders.
 */
export async function checkVersionPurgeProtectionInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  fileId: string,
  versionId: string,
  opts?: { now?: Date }
): Promise<PurgeProtectionResult> {
  const now = opts?.now ?? new Date();
  const nowMs = now.getTime();

  const fileRow = await tx
    .selectFrom('files')
    .select(['folder_id', 'created_by', 'classification', 'created_at'])
    .where('tenant_id', '=', tenantId)
    .where('id', '=', fileId)
    .executeTakeFirst();
  if (!fileRow) {
    return { blocked: false, reason: null };
  }

  // Active legal holds (direct file, ancestor folder, creator user)
  const directHold = await tx
    .selectFrom('legal_holds')
    .select(['id', 'name'])
    .where('tenant_id', '=', tenantId)
    .where('status', '=', 'active')
    .where('target_type', '=', 'file')
    .where('target_id', '=', fileId)
    .orderBy('created_at', 'asc')
    .executeTakeFirst();
  if (directHold) {
    return {
      blocked: true,
      reason: 'legal_hold',
      holdId: directHold.id,
      holdName: directHold.name,
    };
  }

  const ancestorHold = await sql<{ id: string; name: string }>`
    SELECT lh.id, lh.name
      FROM folder_closures fc
      JOIN legal_holds lh
        ON lh.tenant_id = fc.tenant_id
       AND lh.status = 'active'
       AND lh.target_type = 'folder'
       AND lh.target_id = fc.ancestor_id
     WHERE fc.tenant_id = ${tenantId}
       AND fc.descendant_id = ${fileRow.folder_id}
     ORDER BY lh.created_at ASC
     LIMIT 1
  `.execute(tx);
  if (ancestorHold.rows[0]) {
    return {
      blocked: true,
      reason: 'legal_hold',
      holdId: ancestorHold.rows[0].id,
      holdName: ancestorHold.rows[0].name,
    };
  }

  const userHold = await tx
    .selectFrom('legal_holds')
    .select(['id', 'name'])
    .where('tenant_id', '=', tenantId)
    .where('status', '=', 'active')
    .where('target_type', '=', 'user')
    .where('target_id', '=', fileRow.created_by)
    .orderBy('created_at', 'asc')
    .executeTakeFirst();
  if (userHold) {
    return {
      blocked: true,
      reason: 'legal_hold',
      holdId: userHold.id,
      holdName: userHold.name,
    };
  }

  // Immutable snapshot for this specific version
  const objRow = await tx
    .selectFrom('file_objects')
    .select(['created_at', 'created_by'])
    .where('tenant_id', '=', tenantId)
    .where('file_id', '=', fileId)
    .where('version_id', '=', versionId)
    .executeTakeFirst();

  if (objRow?.created_by && objRow.created_by !== fileRow.created_by) {
    const versionCreatorHold = await tx
      .selectFrom('legal_holds')
      .select(['id', 'name'])
      .where('tenant_id', '=', tenantId)
      .where('status', '=', 'active')
      .where('target_type', '=', 'user')
      .where('target_id', '=', objRow.created_by)
      .orderBy('created_at', 'asc')
      .executeTakeFirst();
    if (versionCreatorHold) {
      return {
        blocked: true,
        reason: 'legal_hold',
        holdId: versionCreatorHold.id,
        holdName: versionCreatorHold.name,
      };
    }
  }

  const snapshot = await tx
    .selectFrom('file_version_retentions')
    .select(['policy_id', 'policy_name', 'retain_until'])
    .where('tenant_id', '=', tenantId)
    .where('file_id', '=', fileId)
    .where('version_id', '=', versionId)
    .executeTakeFirst();
  if (snapshot && nowMs < snapshot.retain_until.getTime()) {
    return {
      blocked: true,
      reason: 'retention_policy',
      policyId: snapshot.policy_id ?? undefined,
      policyName: snapshot.policy_name,
      retainUntil: snapshot.retain_until.toISOString(),
    };
  }

  // Currently active dynamic retention policies anchored to the version's creation timestamp
  const anchorMs = (objRow?.created_at ?? fileRow.created_at).getTime();
  if (Number.isFinite(anchorMs)) {
    const matching = await sql<{ id: string; name: string; retention_days: number }>`
      SELECT id, name, retention_days
        FROM retention_policies
       WHERE tenant_id = ${tenantId}
         AND enabled = true
         AND (
           (target_type = 'classification' AND target_value = ${fileRow.classification})
           OR (
             target_type = 'folder'
             AND target_value IN (
               SELECT ancestor_id
                 FROM folder_closures
                WHERE tenant_id = ${tenantId}
                  AND descendant_id = ${fileRow.folder_id}
             )
           )
         )
       ORDER BY retention_days DESC, created_at ASC
    `.execute(tx);
    for (const policy of matching.rows) {
      const retainUntilMs = anchorMs + policy.retention_days * MS_PER_DAY;
      if (nowMs < retainUntilMs) {
        return {
          blocked: true,
          reason: 'retention_policy',
          policyId: policy.id,
          policyName: policy.name,
          retainUntil: new Date(retainUntilMs).toISOString(),
        };
      }
    }
  }

  return { blocked: false, reason: null };
}

export async function listLegalHoldsInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  filter?: { status?: LegalHoldStatus }
): Promise<LegalHoldDto[]> {
  assertTenantAdmin(user);
  let query = tx
    .selectFrom('legal_holds')
    .selectAll()
    .where('tenant_id', '=', user.tenantId);
  if (filter?.status) {
    query = query.where('status', '=', filter.status);
  }
  const rows = await query
    .orderBy('created_at', 'desc')
    .orderBy('id', 'desc')
    .execute();
  return rows.map(toLegalHoldDto);
}

export async function createLegalHoldWithIdempotencyInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    name: unknown;
    reason?: unknown;
    targetType: unknown;
    targetId: unknown;
    idempotencyKey?: string;
    requireIdempotencyKey?: boolean;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<
  | { legalHold: LegalHoldDto; replayed: false; currentState: 'active' }
  | { legalHold: LegalHoldDto | null; replayed: true; currentState: LegalHoldStatus | 'deleted' }
> {
  assertTenantAdmin(user);

  const idempotencyKey = input.idempotencyKey?.trim() || undefined;
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  if (!name || name.length > 255) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'name must be 1..255 characters');
  }
  let reason: string | null = null;
  if (input.reason !== undefined && input.reason !== null) {
    if (typeof input.reason !== 'string') {
      throw new OltpDomainError('INVALID_REQUEST', 400, 'reason must be a string');
    }
    const trimmedReason = input.reason.trim();
    if (trimmedReason.length > 1000) {
      throw new OltpDomainError('INVALID_REQUEST', 400, 'reason must be at most 1000 characters');
    }
    reason = trimmedReason.length > 0 ? trimmedReason : null;
  }
  const targetType = input.targetType as LegalHoldTargetType;
  if (!VALID_HOLD_TARGET_TYPES.has(targetType)) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'targetType must be one of folder, file, user'
    );
  }
  const targetId = typeof input.targetId === 'string' ? input.targetId.trim() : '';
  if (!targetId || targetId.length > 255) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'targetId is required');
  }

  // Global lock order: oltp_idempotency -> oltp_folder_hierarchy -> users (FOR SHARE).
  if (idempotencyKey) {
    await lockIdempotencyKey(tx, user.tenantId, idempotencyKey);
  }
  await lockTenantFolderHierarchy(tx, user.tenantId);
  const activeUser = await requireActiveTenantAdminInTx(tx, user);

  const payloadHash = canonicalIdempotencyPayloadHash({
    name,
    reason,
    targetType,
    targetId,
  });
  const existingIdem = idempotencyKey
    ? await readIdempotencyRecordInTx(tx, activeUser.tenantId, idempotencyKey)
    : undefined;
  if (
    existingIdem &&
    existingIdem.actor_id === activeUser.id &&
    existingIdem.action === 'legal_hold.create' &&
    existingIdem.payload_hash === payloadHash
  ) {
    const holdId =
      typeof existingIdem.result_json.id === 'string' ? existingIdem.result_json.id : '';
    const live = holdId
      ? await tx
          .selectFrom('legal_holds')
          .selectAll()
          .where('tenant_id', '=', activeUser.tenantId)
          .where('id', '=', holdId)
          .executeTakeFirst()
      : undefined;
    return {
      legalHold: live ? toLegalHoldDto(live) : null,
      replayed: true,
      currentState: live ? live.status : 'deleted',
    };
  }

  // Verify target exists within tenant BEFORE key-required / key-conflict errors
  if (targetType === 'file') {
    const exists = await tx
      .selectFrom('files')
      .select('id')
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', targetId)
      .executeTakeFirst();
    if (!exists) {
      throw new OltpDomainError('TARGET_NOT_FOUND', 404, 'Target file not found');
    }
  } else if (targetType === 'folder') {
    const exists = await tx
      .selectFrom('folders')
      .select('id')
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', targetId)
      .executeTakeFirst();
    if (!exists) {
      throw new OltpDomainError('TARGET_NOT_FOUND', 404, 'Target folder not found');
    }
  } else {
    const exists = await tx
      .selectFrom('users')
      .select('id')
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', targetId)
      .executeTakeFirst();
    if (!exists) {
      throw new OltpDomainError('TARGET_NOT_FOUND', 404, 'Target user not found');
    }
  }

  if (input.requireIdempotencyKey && !idempotencyKey) {
    throw new OltpDomainError(
      'IDEMPOTENCY_KEY_REQUIRED',
      400,
      'Idempotency-Key header or idempotencyKey body field is required'
    );
  }
  if (existingIdem) {
    assertIdempotencyRecordMatches(existingIdem, {
      actorId: activeUser.id,
      action: 'legal_hold.create',
      payloadHash,
    });
  }

  const id = crypto.randomUUID();
  const inserted = await tx
    .insertInto('legal_holds')
    .values({
      id,
      tenant_id: activeUser.tenantId,
      name,
      reason,
      target_type: targetType,
      target_id: targetId,
      status: 'active',
      created_by: activeUser.id,
      released_by: null,
      released_at: null,
    })
    .returningAll()
    .executeTakeFirstOrThrow();

  const operationId = crypto.randomUUID();
  const scopeSnapshot = {
    tenantId: activeUser.tenantId,
    targetType: 'legal_hold',
    targetId: id,
    actorId: activeUser.id,
    capturedAt: new Date().toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: activeUser.tenantId,
    operationId,
    actorId: activeUser.id,
    actorEmail: activeUser.email,
    actorIp: input.actorIp,
    action: 'legal_hold.create',
    targetType: 'legal_hold',
    targetId: id,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: { name, targetType, targetId },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: activeUser.tenantId,
      operationId,
      eventType: 'legal_hold.created',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: activeUser.id,
        holdId: id,
        targetType,
        targetId,
        status: 'active',
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  if (idempotencyKey) {
    await insertIdempotencyRecordInTx(tx, {
      tenantId: activeUser.tenantId,
      idempotencyKey,
      actorId: activeUser.id,
      operationId,
      action: 'legal_hold.create',
      payloadHash,
      resultJson: { id },
    });
  }

  return {
    legalHold: toLegalHoldDto(inserted),
    replayed: false,
    currentState: 'active',
  };
}

export async function createLegalHoldInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    name: unknown;
    reason?: unknown;
    targetType: unknown;
    targetId: unknown;
    idempotencyKey?: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<LegalHoldDto> {
  const res = await createLegalHoldWithIdempotencyInTx(tx, user, input, boss);
  if (!res.legalHold) {
    throw new OltpDomainError('LEGAL_HOLD_NOT_FOUND', 404, 'Legal hold not found');
  }
  return res.legalHold;
}

export async function releaseLegalHoldInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    holdId: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<LegalHoldDto> {
  assertTenantAdmin(user);

  const existing = await tx
    .selectFrom('legal_holds')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.holdId)
    .forUpdate()
    .executeTakeFirst();
  if (!existing) {
    throw new OltpDomainError('LEGAL_HOLD_NOT_FOUND', 404, 'Legal hold not found');
  }
  if (existing.status === 'released') {
    return toLegalHoldDto(existing);
  }

  const now = new Date();
  const updated = await tx
    .updateTable('legal_holds')
    .set({
      status: 'released',
      released_by: user.id,
      released_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.holdId)
    .returningAll()
    .executeTakeFirstOrThrow();

  const operationId = crypto.randomUUID();
  const scopeSnapshot = {
    tenantId: user.tenantId,
    targetType: 'legal_hold',
    targetId: input.holdId,
    actorId: user.id,
    capturedAt: now.toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'legal_hold.release',
    targetType: 'legal_hold',
    targetId: input.holdId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      targetType: existing.target_type,
      targetId: existing.target_id,
    },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'legal_hold.released',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: user.id,
        holdId: input.holdId,
        targetType: existing.target_type,
        targetId: existing.target_id,
        status: 'released',
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  return toLegalHoldDto(updated);
}

export async function listRetentionPoliciesInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser
): Promise<RetentionPolicyDto[]> {
  assertTenantAdmin(user);
  const rows = await tx
    .selectFrom('retention_policies')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .orderBy('created_at', 'desc')
    .orderBy('id', 'desc')
    .execute();
  return rows.map(toRetentionPolicyDto);
}

async function validateRetentionTarget(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  targetType: RetentionPolicyTargetType,
  targetValue: string
): Promise<void> {
  if (targetType === 'classification') {
    if (!VALID_CLASSIFICATIONS.has(targetValue as ClassificationLabel)) {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        'targetValue must be one of unset, public, internal, confidential'
      );
    }
    return;
  }
  const folder = await tx
    .selectFrom('folders')
    .select('id')
    .where('tenant_id', '=', tenantId)
    .where('id', '=', targetValue)
    .executeTakeFirst();
  if (!folder) {
    throw new OltpDomainError('TARGET_NOT_FOUND', 404, 'Target folder not found');
  }
}

export async function createRetentionPolicyWithIdempotencyInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    name: unknown;
    targetType: unknown;
    targetValue: unknown;
    retentionDays: unknown;
    enabled?: unknown;
    idempotencyKey?: string;
    requireIdempotencyKey?: boolean;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<
  | { retentionPolicy: RetentionPolicyDto; replayed: false; currentState: 'active' }
  | { retentionPolicy: RetentionPolicyDto | null; replayed: true; currentState: 'active' | 'deleted' }
> {
  assertTenantAdmin(user);

  const idempotencyKey = input.idempotencyKey?.trim() || undefined;
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  if (!name || name.length > 255) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'name must be 1..255 characters');
  }
  const targetType = input.targetType as RetentionPolicyTargetType;
  if (!VALID_RETENTION_TARGET_TYPES.has(targetType)) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'targetType must be one of folder, classification'
    );
  }
  const targetValue = typeof input.targetValue === 'string' ? input.targetValue.trim() : '';
  if (!targetValue || targetValue.length > 255) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'targetValue is required');
  }
  const retentionDays =
    typeof input.retentionDays === 'number' ? input.retentionDays : Number.NaN;
  if (
    !Number.isSafeInteger(retentionDays) ||
    retentionDays < 1 ||
    retentionDays > 3650
  ) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'retentionDays must be an integer between 1 and 3650'
    );
  }
  if (input.enabled !== undefined && typeof input.enabled !== 'boolean') {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'enabled must be a boolean');
  }
  const enabled = input.enabled === undefined ? true : input.enabled;

  // Global lock order: oltp_idempotency -> oltp_folder_hierarchy -> users (FOR SHARE).
  if (idempotencyKey) {
    await lockIdempotencyKey(tx, user.tenantId, idempotencyKey);
  }
  await lockTenantFolderHierarchy(tx, user.tenantId);
  const activeUser = await requireActiveTenantAdminInTx(tx, user);

  const payloadHash = canonicalIdempotencyPayloadHash({
    name,
    targetType,
    targetValue,
    retentionDays,
    enabled,
  });
  const existingIdem = idempotencyKey
    ? await readIdempotencyRecordInTx(tx, activeUser.tenantId, idempotencyKey)
    : undefined;
  if (
    existingIdem &&
    existingIdem.actor_id === activeUser.id &&
    existingIdem.action === 'retention_policy.create' &&
    existingIdem.payload_hash === payloadHash
  ) {
    const policyId =
      typeof existingIdem.result_json.id === 'string' ? existingIdem.result_json.id : '';
    const live = policyId
      ? await tx
          .selectFrom('retention_policies')
          .selectAll()
          .where('tenant_id', '=', activeUser.tenantId)
          .where('id', '=', policyId)
          .executeTakeFirst()
      : undefined;
    return {
      retentionPolicy: live ? toRetentionPolicyDto(live) : null,
      replayed: true,
      currentState: live ? 'active' : 'deleted',
    };
  }

  // Validate target existence / classification BEFORE key-required / key-conflict errors
  await validateRetentionTarget(tx, activeUser.tenantId, targetType, targetValue);

  if (input.requireIdempotencyKey && !idempotencyKey) {
    throw new OltpDomainError(
      'IDEMPOTENCY_KEY_REQUIRED',
      400,
      'Idempotency-Key header or idempotencyKey body field is required'
    );
  }
  if (existingIdem) {
    assertIdempotencyRecordMatches(existingIdem, {
      actorId: activeUser.id,
      action: 'retention_policy.create',
      payloadHash,
    });
  }

  const id = crypto.randomUUID();
  const inserted = await tx
    .insertInto('retention_policies')
    .values({
      id,
      tenant_id: activeUser.tenantId,
      name,
      target_type: targetType,
      target_value: targetValue,
      retention_days: retentionDays,
      enabled,
      created_by: activeUser.id,
    })
    .returningAll()
    .executeTakeFirstOrThrow();

  const operationId = crypto.randomUUID();
  const scopeSnapshot = {
    tenantId: activeUser.tenantId,
    targetType: 'retention_policy',
    targetId: id,
    actorId: activeUser.id,
    capturedAt: new Date().toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: activeUser.tenantId,
    operationId,
    actorId: activeUser.id,
    actorEmail: activeUser.email,
    actorIp: input.actorIp,
    action: 'retention_policy.create',
    targetType: 'retention_policy',
    targetId: id,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: { name, targetType, targetValue, retentionDays, enabled },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: activeUser.tenantId,
      operationId,
      eventType: 'retention_policy.created',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: activeUser.id,
        policyId: id,
        targetType,
        targetValue,
        retentionDays,
        enabled,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  if (idempotencyKey) {
    await insertIdempotencyRecordInTx(tx, {
      tenantId: activeUser.tenantId,
      idempotencyKey,
      actorId: activeUser.id,
      operationId,
      action: 'retention_policy.create',
      payloadHash,
      resultJson: { id },
    });
  }

  return {
    retentionPolicy: toRetentionPolicyDto(inserted),
    replayed: false,
    currentState: 'active',
  };
}

export async function createRetentionPolicyInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    name: unknown;
    targetType: unknown;
    targetValue: unknown;
    retentionDays: unknown;
    enabled?: unknown;
    idempotencyKey?: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<RetentionPolicyDto> {
  const res = await createRetentionPolicyWithIdempotencyInTx(tx, user, input, boss);
  if (!res.retentionPolicy) {
    throw new OltpDomainError('RETENTION_POLICY_NOT_FOUND', 404, 'Retention policy not found');
  }
  return res.retentionPolicy;
}

export async function updateRetentionPolicyInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    policyId: string;
    name?: unknown;
    retentionDays?: unknown;
    enabled?: unknown;
    expectedVersion?: string;
    requireExpectedVersion?: boolean;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<RetentionPolicyDto> {
  assertTenantAdmin(user);

  // Serialize retention policy updates (e.g. re-enabling) with concurrent purge / move.
  await lockTenantFolderHierarchy(tx, user.tenantId);

  const existing = await tx
    .selectFrom('retention_policies')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.policyId)
    .forUpdate()
    .executeTakeFirst();
  if (!existing) {
    throw new OltpDomainError('RETENTION_POLICY_NOT_FOUND', 404, 'Retention policy not found');
  }
  if (input.requireExpectedVersion && input.expectedVersion === undefined) {
    throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
  }
  if (
    input.expectedVersion !== undefined &&
    String(existing.policy_version) !== input.expectedVersion
  ) {
    throw new OltpDomainError(
      'VERSION_CONFLICT',
      409,
      `Retention policy version conflict: expected v${input.expectedVersion}, current is v${existing.policy_version}`,
      { details: { currentVersion: String(existing.policy_version) } }
    );
  }

  let nextName = existing.name;
  if (input.name !== undefined) {
    if (typeof input.name !== 'string' || !input.name.trim() || input.name.trim().length > 255) {
      throw new OltpDomainError('INVALID_REQUEST', 400, 'name must be 1..255 characters');
    }
    nextName = input.name.trim();
  }

  let nextRetentionDays = existing.retention_days;
  if (input.retentionDays !== undefined) {
    if (
      typeof input.retentionDays !== 'number' ||
      !Number.isSafeInteger(input.retentionDays) ||
      input.retentionDays < 1 ||
      input.retentionDays > 3650
    ) {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        'retentionDays must be an integer between 1 and 3650'
      );
    }
    nextRetentionDays = input.retentionDays;
  }

  let nextEnabled = existing.enabled;
  if (input.enabled !== undefined) {
    if (typeof input.enabled !== 'boolean') {
      throw new OltpDomainError('INVALID_REQUEST', 400, 'enabled must be a boolean');
    }
    nextEnabled = input.enabled;
  }

  const now = new Date();
  const updated = await tx
    .updateTable('retention_policies')
    .set({
      name: nextName,
      retention_days: nextRetentionDays,
      enabled: nextEnabled,
      policy_version: sql<string>`policy_version + 1`,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.policyId)
    .returningAll()
    .executeTakeFirstOrThrow();

  const operationId = crypto.randomUUID();
  const scopeSnapshot = {
    tenantId: user.tenantId,
    targetType: 'retention_policy',
    targetId: input.policyId,
    actorId: user.id,
    capturedAt: now.toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'retention_policy.update',
    targetType: 'retention_policy',
    targetId: input.policyId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: { name: nextName, retentionDays: nextRetentionDays, enabled: nextEnabled },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'retention_policy.updated',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: user.id,
        policyId: input.policyId,
        retentionDays: nextRetentionDays,
        enabled: nextEnabled,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  return toRetentionPolicyDto(updated);
}

export async function deleteRetentionPolicyInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    policyId: string;
    expectedVersion?: string;
    requireExpectedVersion?: boolean;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<{ ok: true; id: string }> {
  assertTenantAdmin(user);

  // Serialize retention policy deletion with concurrent upload/restore/backfill snapshot writes.
  await lockTenantFolderHierarchy(tx, user.tenantId);

  const existing = await tx
    .selectFrom('retention_policies')
    .select(['id', 'policy_version'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.policyId)
    .forUpdate()
    .executeTakeFirst();
  if (!existing) {
    throw new OltpDomainError('RETENTION_POLICY_NOT_FOUND', 404, 'Retention policy not found');
  }
  if (input.requireExpectedVersion && input.expectedVersion === undefined) {
    throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
  }
  if (
    input.expectedVersion !== undefined &&
    String(existing.policy_version) !== input.expectedVersion
  ) {
    throw new OltpDomainError(
      'VERSION_CONFLICT',
      409,
      `Retention policy version conflict: expected v${input.expectedVersion}, current is v${existing.policy_version}`,
      { details: { currentVersion: String(existing.policy_version) } }
    );
  }

  const deleted = await tx
    .deleteFrom('retention_policies')
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.policyId)
    .returningAll()
    .executeTakeFirstOrThrow();

  const operationId = crypto.randomUUID();
  const scopeSnapshot = {
    tenantId: user.tenantId,
    targetType: 'retention_policy',
    targetId: input.policyId,
    actorId: user.id,
    capturedAt: new Date().toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'retention_policy.delete',
    targetType: 'retention_policy',
    targetId: input.policyId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      name: deleted.name,
      targetType: deleted.target_type,
      targetValue: deleted.target_value,
    },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'retention_policy.deleted',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: user.id,
        policyId: input.policyId,
        targetType: deleted.target_type,
        targetValue: deleted.target_value,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  return { ok: true, id: input.policyId };
}
