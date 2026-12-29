import crypto from 'node:crypto';
import { authorize, type ResourceSnapshot } from '@accesskit/core';
import { protectRead } from '@accesskit/protector-json';
import { sql, type Kysely, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import { kyselyTxAsBossDb, withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import {
  parseStoredApiTokenScopes,
  tokenHasScope,
} from '../domain/api-tokens.js';
import {
  can,
  isTenantAdmin,
  pickStricterClassification,
  type ClassificationLabel,
} from '../domain/capabilities.js';
import {
  DEFAULT_CAS_GC_GRACE_SECONDS,
  OLTP_CAS_GC_QUEUE,
} from '../domain/cas.js';
import { buildConflictRenamedFileName } from '../domain/upload-operations.js';
import {
  buildRetentionGuaranteeScope,
  evaluateVersionRetentionStatus,
  selectStrictestRetentionSnapshot,
  type PurgeJobKind,
  type PurgeJobStatus,
  type RetentionGuaranteeScope,
  type RetentionPolicyCandidate,
  type VersionRetentionPolicySource,
  type VersionRetentionStatus,
} from '../domain/version-retention.js';
import {
  assertAuditCapacityAvailable,
  enqueueOutboxEvent,
  recordAuditLog,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import {
  compileTenantAccessKitBundle,
  toPrincipalSnapshot,
} from '../security/accesskit-policy.js';
import { verifyApiTokenLiveInTx } from './api-token-repository.js';
import {
  permissionNotExpiredSql,
  readDbClockTimestampInTx,
  resolveAuthzEpoch,
  resolveTargetAccess,
  signOpaqueCursorPayload,
  verifyOpaqueCursorSignature,
  type OltpAuthUser,
} from './authorization-repository.js';
import { purgeTrashedFileInTx } from './cas-repository.js';
import {
  lockTenantFolderHierarchy,
  lockTenantFolderHierarchyShared,
  lockTenantSyncFeed,
  OltpDomainError,
} from './folder-repository.js';
import {
  checkDetachedClassificationRetentionInTx,
  checkPurgeProtectionInTx,
  checkVersionPurgeProtectionInTx,
  formatPurgeProtectionMessage,
} from './legal-hold-repository.js';
import type { SyncObjectStore } from './sync-object-store.js';

export interface VersionRetentionSummaryDto {
  policyId: string | null;
  policyName: string | null;
  policyVersion: string | null;
  policySource: VersionRetentionPolicySource | null;
  anchoredAt: string | null;
  retainUntil: string | null;
  status: VersionRetentionStatus;
}

export interface FileVersionWithRetentionDto {
  versionId: string;
  versionNum: number;
  sizeBytes: number;
  contentSha256: string;
  mimeType: string | null;
  restoredFromVersionId: string | null;
  createdBy: string;
  createdAt: string;
  isCurrent: boolean;
  restorable: boolean;
  retention: VersionRetentionSummaryDto;
}

export interface PurgeJobDto {
  id: string;
  operationId: string;
  jobKind: PurgeJobKind;
  status: PurgeJobStatus;
  dryRun: boolean;
  targetFolderId: string | null;
  totalCount: number;
  purgedCount: number;
  skippedCount: number;
  rejectedCount: number;
  cursorIndex: number;
  processedItemIds: string[];
  resultSummary: Record<string, unknown>;
  requestedBy: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}

export interface VersionRetentionDeps {
  boss?: PgBoss;
  syncObjectStore?: SyncObjectStore;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  now?: Date;
  /** Optional dynamic clock (used by deterministic expiry-drift regression tests). */
  nowFn?: () => Date;
  /**
   * Host-owned allow-list of synthetic tenants permitted for read-only MCP delivery.
   * When omitted, falls back to `process.env.OLTP_MCP_SYNTHETIC_TENANT_IDS` (default empty = deny all).
   */
  mcpSyntheticAllowedTenantIds?: readonly string[];
  /**
   * Test-only synchronization hook invoked right after acquiring the shared hierarchy lock
   * and BEFORE locking `users FOR SHARE` (used for deterministic 3-way deadlock tests).
   */
  onAfterHierarchyLock?: () => Promise<void>;
  /**
   * Test-only synchronization hook invoked right after acquiring verification locks.
   */
  onAfterMcpVerifyLock?: () => Promise<void>;
  /**
   * Test-only synchronization hook invoked inside the MCP allowed-audit savepoint
   * right after audit/outbox writes and before final post-audit freshness rechecks.
   */
  onAfterMcpAllowedAuditWrite?: () => Promise<void>;
}

function sha256EqualsConstantTime(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.toLowerCase(), 'utf8');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function computePurgePayloadHash(input: {
  jobKind: string;
  targetFolderId: string | null;
  fileIds: readonly string[];
}): string {
  const canonical = JSON.stringify({
    jobKind: input.jobKind,
    targetFolderId: input.targetFolderId,
    fileIds: [...input.fileIds].sort(),
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function isPgErrorCode(err: unknown, code: string): boolean {
  if (!err || typeof err !== 'object') return false;
  const candidate = err as { code?: unknown; cause?: { code?: unknown } };
  return candidate.code === code || candidate.cause?.code === code;
}

function assertNoApiToken(user: OltpAuthUser, action: string): void {
  if (user.apiToken) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      `API tokens are not permitted to perform ${action}`
    );
  }
}

async function isFileQuarantinedInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  fileId: string
): Promise<boolean> {
  const row = await tx
    .selectFrom('file_tags')
    .select('tag')
    .where('tenant_id', '=', tenantId)
    .where('file_id', '=', fileId)
    .where('tag', '=', 'quarantined')
    .executeTakeFirst();
  return Boolean(row);
}

export async function hasTrashedFolderPurgeGrantInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  folderId: string,
  asOf?: Date
): Promise<boolean> {
  const res = await sql<{ allowed: boolean }>`
    SELECT EXISTS (
      SELECT 1
        FROM folder_closures fc
        JOIN permissions p
          ON p.tenant_id = fc.tenant_id
         AND p.target_type = 'folder'
         AND p.target_id = fc.ancestor_id
       WHERE fc.tenant_id = ${tenantId}
         AND fc.descendant_id = ${folderId}
         AND p.role IN ('owner', 'co_owner')
         AND ${permissionNotExpiredSql('p', asOf)}
         AND (
           (p.grantee_type = 'user' AND p.grantee_id = ${userId})
           OR (
             p.grantee_type = 'group'
             AND EXISTS (
               SELECT 1
                 FROM group_members gm
                WHERE gm.tenant_id = fc.tenant_id
                  AND gm.group_id = p.grantee_id
                  AND gm.user_id = ${userId}
             )
           )
         )
    ) AS allowed
  `.execute(tx);
  return Boolean(res.rows[0]?.allowed);
}

async function loadLiveUserAndEpochInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  opts?: { lockUser?: boolean; lockTenant?: boolean; asOf?: Date }
): Promise<{ user: OltpAuthUser; epoch: string }> {
  // Use single-table `FOR SHARE` when requested so concurrent `scimUpdateUser` / `scimDeleteUser`
  // (`FOR NO KEY UPDATE` on `users`) serialize with destructive mutations without blocking
  // unrelated tenant `authz_epoch` updates. Always lock `users` BEFORE `tenants`.
  const userQuery = tx
    .selectFrom('users')
    .select([
      'id',
      'tenant_id',
      'email',
      'role',
      'user_type',
      'status',
      'permission_epoch',
    ])
    .where('tenant_id', '=', tenantId)
    .where('id', '=', userId);
  const row = await (opts?.lockUser ? userQuery.forShare() : userQuery).executeTakeFirst();
  if (!row || row.status !== 'active') {
    throw new OltpDomainError('UNAUTHORIZED', 401, 'Active user required');
  }
  const tenantQuery = tx
    .selectFrom('tenants')
    .select(['authz_epoch'])
    .where('id', '=', tenantId);
  await (opts?.lockTenant ? tenantQuery.forShare() : tenantQuery).executeTakeFirstOrThrow();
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

async function loadTrashRetentionDaysInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<number> {
  const row = await tx
    .selectFrom('tenant_policies')
    .select('trash_retention_days')
    .where('tenant_id', '=', tenantId)
    .executeTakeFirst();
  return row?.trash_retention_days ?? 30;
}

async function computeAncestorClassificationFloorInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string | null
): Promise<ClassificationLabel> {
  if (!folderId) return 'unset';
  const rows = await sql<{ classification: ClassificationLabel }>`
    SELECT f.classification
      FROM folder_closures fc
      JOIN folders f
        ON f.tenant_id = fc.tenant_id
       AND f.id = fc.ancestor_id
     WHERE fc.tenant_id = ${tenantId}
       AND fc.descendant_id = ${folderId}
  `.execute(tx);
  let floor: ClassificationLabel = 'unset';
  for (const r of rows.rows) {
    floor = pickStricterClassification(floor, r.classification);
  }
  return floor;
}

function assertAccessKitVersionRetentionRead(
  user: OltpAuthUser,
  epoch: string,
  classification: ClassificationLabel,
  fileId: string
) {
  const bundle = compileTenantAccessKitBundle(user.tenantId);
  const resource: ResourceSnapshot = {
    type: 'version_retention_record',
    id: `${fileId}:meta`,
    tenantId: user.tenantId,
    version: '1',
    attributes: {
      fileId,
      versionId: 'meta',
      status: 'no_guarantee',
      classification,
    },
  };
  const decision = authorize(bundle.compiled, {
    principal: toPrincipalSnapshot(user, epoch),
    resource,
    action: 'version_retention_read',
    expectedAccessEpoch: epoch,
  });
  if (decision.outcome !== 'allow') {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      `AccessKit denied version_retention_read: ${decision.reasonCode}`
    );
  }
  return bundle;
}

function protectVersionRetentionRecord(
  user: OltpAuthUser,
  epoch: string,
  classification: ClassificationLabel,
  record: {
    fileId: string;
    versionId: string;
    versionNum: number;
    status: VersionRetentionStatus;
    policyId: string | null;
    policyName: string | null;
    policyVersion: string | null;
    policySource: VersionRetentionPolicySource | null;
    anchoredAt: string | null;
    retainUntil: string | null;
  }
): VersionRetentionSummaryDto {
  const bundle = compileTenantAccessKitBundle(user.tenantId);
  const resource: ResourceSnapshot = {
    type: 'version_retention_record',
    id: `${record.fileId}:${record.versionId}`,
    tenantId: user.tenantId,
    version: record.policyVersion ?? '1',
    attributes: {
      fileId: record.fileId,
      versionId: record.versionId,
      status: record.status,
      classification,
    },
  };
  const decision = authorize(bundle.compiled, {
    principal: toPrincipalSnapshot(user, epoch),
    resource,
    action: 'version_retention_read',
    expectedAccessEpoch: epoch,
  });
  if (decision.outcome !== 'allow') {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      `AccessKit denied version_retention_read: ${decision.reasonCode}`
    );
  }
  const protectedRes = protectRead(bundle.versionRetentionReadProtection, decision, {
    type: 'version_retention_record',
    id: `${record.fileId}:${record.versionId}`,
    tenantId: user.tenantId,
    version: record.policyVersion ?? '1',
    values: {
      fileId: record.fileId,
      versionId: record.versionId,
      versionNum: String(record.versionNum),
      status: record.status,
      policyId: record.policyId ?? '',
      policyName: record.policyName ?? '',
      policyVersion: record.policyVersion ?? '',
      policySource: record.policySource ?? '',
      anchoredAt: record.anchoredAt ?? '',
      retainUntil: record.retainUntil ?? '',
    },
  });
  if (protectedRes.status !== 'protected') {
    throw new OltpDomainError('PROJECTION_FAILED', 500, protectedRes.reasonCode);
  }
  const parsed = JSON.parse(Buffer.from(protectedRes.response.copyBytes()).toString('utf8')) as {
    status: VersionRetentionStatus;
    policyId: string;
    policyName: string;
    policyVersion: string;
    policySource: string;
    anchoredAt: string;
    retainUntil: string;
  };
  return {
    policyId: parsed.policyId || null,
    policyName: parsed.policyName || null,
    policyVersion: parsed.policyVersion || null,
    policySource: parsed.policySource
      ? (parsed.policySource as VersionRetentionPolicySource)
      : null,
    anchoredAt: parsed.anchoredAt || null,
    retainUntil: parsed.retainUntil || null,
    status: parsed.status,
  };
}

function toPurgeJobDto(row: {
  id: string;
  operation_id: string;
  job_kind: PurgeJobKind;
  status: PurgeJobStatus;
  dry_run: boolean;
  target_folder_id: string | null;
  total_count: number;
  purged_count: number;
  skipped_count: number;
  rejected_count: number;
  cursor_index: number;
  processed_item_ids: unknown;
  result_summary_json: unknown;
  requested_by: string | null;
  created_at: Date;
  updated_at: Date;
  completed_at: Date | null;
}): PurgeJobDto {
  return {
    id: row.id,
    operationId: row.operation_id,
    jobKind: row.job_kind,
    status: row.status,
    dryRun: row.dry_run,
    targetFolderId: row.target_folder_id,
    totalCount: row.total_count,
    purgedCount: row.purged_count,
    skippedCount: row.skipped_count,
    rejectedCount: row.rejected_count,
    cursorIndex: row.cursor_index,
    processedItemIds: Array.isArray(row.processed_item_ids)
      ? row.processed_item_ids.filter((v): v is string => typeof v === 'string')
      : [],
    resultSummary:
      row.result_summary_json &&
      typeof row.result_summary_json === 'object' &&
      !Array.isArray(row.result_summary_json)
        ? (row.result_summary_json as Record<string, unknown>)
        : {},
    requestedBy: row.requested_by,
    createdAt: row.created_at.toISOString(),
    updatedAt: row.updated_at.toISOString(),
    completedAt: row.completed_at ? row.completed_at.toISOString() : null,
  };
}

async function loadRetentionCandidatesInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string | null,
  classification: ClassificationLabel
): Promise<RetentionPolicyCandidate[]> {
  const rows = folderId
    ? await sql<{
        id: string;
        name: string;
        target_type: 'folder' | 'classification';
        retention_days: number;
        policy_version: string;
      }>`
        SELECT id, name, target_type, retention_days, policy_version::text AS policy_version
          FROM retention_policies
         WHERE tenant_id = ${tenantId}
           AND enabled = true
           AND (
             (target_type = 'classification' AND target_value = ${classification})
             OR (
               target_type = 'folder'
               AND target_value IN (
                 SELECT ancestor_id
                   FROM folder_closures
                  WHERE tenant_id = ${tenantId}
                    AND descendant_id = ${folderId}
               )
             )
           )
         ORDER BY retention_days DESC, created_at ASC
      `.execute(tx)
    : await sql<{
        id: string;
        name: string;
        target_type: 'folder' | 'classification';
        retention_days: number;
        policy_version: string;
      }>`
        SELECT id, name, target_type, retention_days, policy_version::text AS policy_version
          FROM retention_policies
         WHERE tenant_id = ${tenantId}
           AND enabled = true
           AND target_type = 'classification'
           AND target_value = ${classification}
         ORDER BY retention_days DESC, created_at ASC
      `.execute(tx);

  return rows.rows.map((r) => ({
    policyId: r.id,
    policyName: r.name,
    policyVersion: String(r.policy_version),
    policySource: r.target_type === 'folder' ? 'folder_policy' : 'classification_policy',
    retentionDays: r.retention_days,
  }));
}

/**
 * Anchors an immutable UTC retention snapshot onto a newly finalized file version.
 * Existing versions are never retroactively modified unless `explicitBackfill` is requested.
 */
export async function snapshotVersionRetentionInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    fileId: string;
    versionId: string;
    fileVersion: string;
    folderId: string | null;
    classification: ClassificationLabel;
    anchoredAt?: Date;
    explicitBackfill?: boolean;
  }
): Promise<VersionRetentionSummaryDto | null> {
  const candidates = await loadRetentionCandidatesInTx(
    tx,
    input.tenantId,
    input.folderId,
    input.classification
  );
  if (candidates.length === 0) {
    return null;
  }

  const existing = await tx
    .selectFrom('file_version_retentions')
    .select(['anchored_at', 'retain_until'])
    .where('tenant_id', '=', input.tenantId)
    .where('file_id', '=', input.fileId)
    .where('version_id', '=', input.versionId)
    .forUpdate()
    .executeTakeFirst();

  const anchoredAt = existing?.anchored_at ?? input.anchoredAt ?? new Date();
  const selected = selectStrictestRetentionSnapshot({
    anchoredAt,
    candidates,
    existingRetainUntil: existing?.retain_until ?? null,
    policySourceOverride: input.explicitBackfill ? 'explicit_backfill' : undefined,
  });
  if (!selected) {
    return null;
  }

  if (existing) {
    const updated = await tx
      .updateTable('file_version_retentions')
      .set({
        policy_id: selected.policyId,
        policy_name: selected.policyName,
        policy_version: selected.policyVersion,
        policy_source: selected.policySource,
        retain_until: selected.retainUntil,
      })
      .where('tenant_id', '=', input.tenantId)
      .where('file_id', '=', input.fileId)
      .where('version_id', '=', input.versionId)
      .returning(['anchored_at', 'retain_until'])
      .executeTakeFirst();
    if (!updated) return null;
    return {
      policyId: selected.policyId,
      policyName: selected.policyName,
      policyVersion: selected.policyVersion,
      policySource: selected.policySource,
      anchoredAt: updated.anchored_at.toISOString(),
      retainUntil: updated.retain_until.toISOString(),
      status: evaluateVersionRetentionStatus(updated.retain_until, anchoredAt),
    };
  }

  const inserted = await tx
    .insertInto('file_version_retentions')
    .values({
      tenant_id: input.tenantId,
      file_id: input.fileId,
      version_id: input.versionId,
      file_version: input.fileVersion,
      policy_id: selected.policyId,
      policy_name: selected.policyName,
      policy_version: selected.policyVersion,
      policy_source: selected.policySource,
      anchored_at: selected.anchoredAt,
      retain_until: selected.retainUntil,
    })
    .onConflict((oc) =>
      oc.columns(['tenant_id', 'file_id', 'version_id']).doNothing()
    )
    .returning(['anchored_at', 'retain_until'])
    .executeTakeFirst();

  if (!inserted) {
    return null;
  }

  return {
    policyId: selected.policyId,
    policyName: selected.policyName,
    policyVersion: selected.policyVersion,
    policySource: selected.policySource,
    anchoredAt: inserted.anchored_at.toISOString(),
    retainUntil: inserted.retain_until.toISOString(),
    status: evaluateVersionRetentionStatus(inserted.retain_until, anchoredAt),
  };
}

/**
 * Carries forward any retention snapshot from `sourceVersionId` onto `targetVersionId`
 * (used by move classification escalation, Draflow actions, rename, manual/AI classify)
 * and upgrades to the strictest currently applicable policy without ever shortening.
 */
export async function carryForwardOrSnapshotVersionRetentionInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    fileId: string;
    sourceVersionId: string;
    additionalSourceVersionIds?: readonly string[];
    targetVersionId: string;
    targetFileVersion: string;
    folderId: string | null;
    classification: ClassificationLabel;
    anchoredAt?: Date;
  }
): Promise<VersionRetentionSummaryDto | null> {
  const anchoredAt = input.anchoredAt ?? new Date();
  const sourceVersionIds = [
    ...new Set([
      input.sourceVersionId,
      ...(input.additionalSourceVersionIds ?? []),
    ].filter(Boolean)),
  ];
  const prevSnap = await tx
    .selectFrom('file_version_retentions')
    .select([
      'policy_id',
      'policy_name',
      'policy_version',
      'policy_source',
      'retain_until',
    ])
    .where('tenant_id', '=', input.tenantId)
    .where('file_id', '=', input.fileId)
    .where('version_id', 'in', sourceVersionIds)
    .orderBy('retain_until', 'desc')
    .executeTakeFirst();

  const candidates = await loadRetentionCandidatesInTx(
    tx,
    input.tenantId,
    input.folderId,
    input.classification
  );
  const dynamicSelected = selectStrictestRetentionSnapshot({
    anchoredAt,
    candidates,
    existingRetainUntil: prevSnap?.retain_until ?? null,
  });

  if (dynamicSelected) {
    const inserted = await tx
      .insertInto('file_version_retentions')
      .values({
        tenant_id: input.tenantId,
        file_id: input.fileId,
        version_id: input.targetVersionId,
        file_version: input.targetFileVersion,
        policy_id: dynamicSelected.policyId,
        policy_name: dynamicSelected.policyName,
        policy_version: dynamicSelected.policyVersion,
        policy_source: dynamicSelected.policySource,
        anchored_at: dynamicSelected.anchoredAt,
        retain_until: dynamicSelected.retainUntil,
      })
      .onConflict((oc) =>
        oc.columns(['tenant_id', 'file_id', 'version_id']).doNothing()
      )
      .returning(['anchored_at', 'retain_until'])
      .executeTakeFirst();
    if (!inserted) return null;
    return {
      policyId: dynamicSelected.policyId,
      policyName: dynamicSelected.policyName,
      policyVersion: dynamicSelected.policyVersion,
      policySource: dynamicSelected.policySource,
      anchoredAt: inserted.anchored_at.toISOString(),
      retainUntil: inserted.retain_until.toISOString(),
      status: evaluateVersionRetentionStatus(inserted.retain_until, anchoredAt),
    };
  }

  if (prevSnap && prevSnap.retain_until.getTime() > anchoredAt.getTime()) {
    const inserted = await tx
      .insertInto('file_version_retentions')
      .values({
        tenant_id: input.tenantId,
        file_id: input.fileId,
        version_id: input.targetVersionId,
        file_version: input.targetFileVersion,
        policy_id: prevSnap.policy_id,
        policy_name: prevSnap.policy_name,
        policy_version: String(prevSnap.policy_version),
        policy_source: prevSnap.policy_source,
        anchored_at: anchoredAt,
        retain_until: prevSnap.retain_until,
      })
      .onConflict((oc) =>
        oc.columns(['tenant_id', 'file_id', 'version_id']).doNothing()
      )
      .returning(['anchored_at', 'retain_until'])
      .executeTakeFirst();
    if (!inserted) return null;
    return {
      policyId: prevSnap.policy_id,
      policyName: prevSnap.policy_name,
      policyVersion: String(prevSnap.policy_version),
      policySource: prevSnap.policy_source,
      anchoredAt: inserted.anchored_at.toISOString(),
      retainUntil: inserted.retain_until.toISOString(),
      status: evaluateVersionRetentionStatus(inserted.retain_until, anchoredAt),
    };
  }

  return null;
}

export async function getRetentionGuarantees(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser
): Promise<RetentionGuaranteeScope> {
  assertNoApiToken(caller, 'retention guarantee read');
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id);
    if (user.userType === 'guest') {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Guest users cannot access tenant retention guarantee policies'
      );
    }
    const trashRetentionDays = await loadTrashRetentionDaysInTx(tx, caller.tenantId);
    return buildRetentionGuaranteeScope({ trashRetentionDays });
  });
}

export async function backfillVersionRetentions(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    fileIds?: string[];
    folderId?: string;
    actorIp?: string;
    correlationId?: string;
  },
  deps?: VersionRetentionDeps
): Promise<{ evaluatedVersions: number; snapshottedCount: number; skippedCount: number }> {
  assertNoApiToken(caller, 'version retention backfill');
  if (input.fileIds && input.fileIds.length > 0 && input.folderId) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'Specify either fileIds or folderId, not both'
    );
  }
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id);
    if (!isTenantAdmin(user)) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Tenant administrator role required for version retention backfill'
      );
    }

    await assertAuditCapacityAvailable(tx, user.tenantId, deps?.auditCapacityPolicy, 'retraced');
    await lockTenantFolderHierarchy(tx, user.tenantId);
    let query = tx
      .selectFrom('file_objects as fo')
      .innerJoin('files as fl', (join) =>
        join
          .onRef('fl.tenant_id', '=', 'fo.tenant_id')
          .onRef('fl.id', '=', 'fo.file_id')
      )
      .select([
        'fo.file_id',
        'fo.version_id',
        'fo.file_version',
        'fo.created_at',
        'fl.folder_id',
        'fl.classification',
      ])
      .where('fo.tenant_id', '=', user.tenantId);

    let rows: Array<{
      file_id: string;
      version_id: string;
      file_version: string;
      created_at: Date;
      folder_id: string | null;
      classification: ClassificationLabel;
    }>;
    if (input.fileIds !== undefined && input.fileIds.length === 0) {
      // Distinguish an explicitly empty selection (`[]`) from an omitted selector (`undefined`).
      rows = [];
    } else {
      if (input.fileIds !== undefined) {
        query = query.where('fo.file_id', 'in', input.fileIds);
      } else if (input.folderId) {
        query = query.where(
          sql<boolean>`fl.folder_id IN (
            SELECT ancestor_desc.descendant_id
              FROM folder_closures ancestor_desc
             WHERE ancestor_desc.tenant_id = ${user.tenantId}
               AND ancestor_desc.ancestor_id = ${input.folderId}
          )`
        );
      }
      rows = await query.orderBy('fo.created_at', 'asc').execute();
    }
    let snapshottedCount = 0;
    let skippedCount = 0;
    for (const row of rows) {
      const res = await snapshotVersionRetentionInTx(tx, {
        tenantId: user.tenantId,
        fileId: row.file_id,
        versionId: row.version_id,
        fileVersion: String(row.file_version),
        folderId: row.folder_id,
        classification: row.classification,
        anchoredAt: row.created_at,
        explicitBackfill: true,
      });
      if (res) {
        snapshottedCount += 1;
      } else {
        skippedCount += 1;
      }
    }

    const operationId = crypto.randomUUID();
    const now = deps?.now ?? new Date();
    const scopeSnapshot = {
      tenantId: user.tenantId,
      targetType: 'retention_policy',
      targetId: input.folderId ?? 'tenant',
      actorId: user.id,
      capturedAt: now.toISOString(),
    };
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: input.actorIp,
      action: 'version_retention.backfill',
      targetType: 'retention_policy',
      targetId: input.folderId ?? 'tenant',
      status: 'allowed',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        evaluatedVersions: rows.length,
        snapshottedCount,
        skippedCount,
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId,
        eventType: 'version_retention.backfilled',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: user.id,
          evaluatedVersions: rows.length,
          snapshottedCount,
          skippedCount,
        },
      },
      deps?.boss,
      { capacityPolicy: deps?.auditCapacityPolicy }
    );

    return {
      evaluatedVersions: rows.length,
      snapshottedCount,
      skippedCount,
    };
  });
}

interface VersionListCursor {
  versionNum: number;
  versionId: string;
  authzEpoch: string;
  principalHash: string;
}

const VERSION_CURSOR_HASH_RE = /^[0-9a-f]{32}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

function computeVersionCursorPrincipalHash(
  tenantId: string,
  userId: string,
  apiTokenId: string | null,
  fileId: string
): string {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify({ tenantId, userId, apiTokenId, fileId }), 'utf8')
    .digest('hex')
    .slice(0, 32);
}

function encodeVersionListCursor(cursor: VersionListCursor): string {
  const payloadB64 = Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url');
  return `${payloadB64}.${signOpaqueCursorPayload(payloadB64)}`;
}

function decodeVersionListCursor(raw: string): VersionListCursor | null {
  const dotIdx = raw.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== raw.lastIndexOf('.')) {
    return null;
  }
  const payloadB64 = raw.slice(0, dotIdx);
  const sig = raw.slice(dotIdx + 1);
  if (!verifyOpaqueCursorSignature(payloadB64, sig)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as Partial<VersionListCursor>;
    if (
      typeof parsed.versionNum !== 'number' ||
      !Number.isSafeInteger(parsed.versionNum) ||
      parsed.versionNum < 1 ||
      typeof parsed.versionId !== 'string' ||
      parsed.versionId.length === 0 ||
      typeof parsed.authzEpoch !== 'string' ||
      parsed.authzEpoch.length === 0 ||
      typeof parsed.principalHash !== 'string' ||
      !VERSION_CURSOR_HASH_RE.test(parsed.principalHash)
    ) {
      return null;
    }
    return {
      versionNum: parsed.versionNum,
      versionId: parsed.versionId,
      authzEpoch: parsed.authzEpoch,
      principalHash: parsed.principalHash,
    };
  } catch {
    return null;
  }
}

export async function listFileVersionsWithRetention(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  fileId: string,
  opts?: { now?: Date; limit?: number; cursor?: string }
): Promise<{
  fileId: string;
  currentVersion: number;
  currentVersionId: string | null;
  evaluatedAt: string;
  guaranteeScope: RetentionGuaranteeScope;
  versions: FileVersionWithRetentionDto[];
  nextCursor: string | null;
  accessEpoch: string;
}> {
  const now = opts?.now ?? new Date();
  const paginated = opts?.limit !== undefined || opts?.cursor !== undefined;
  const rawLimit = opts?.limit ?? 10;
  if (paginated && (!Number.isSafeInteger(rawLimit) || rawLimit < 1 || rawLimit > 50)) {
    throw new OltpDomainError('INVALID_LIMIT', 400, 'Invalid limit (1..50)');
  }
  const decodedCursor = opts?.cursor !== undefined ? decodeVersionListCursor(opts.cursor) : null;
  if (opts?.cursor !== undefined && !decodedCursor) {
    throw new OltpDomainError('INVALID_CURSOR', 400, 'Invalid version pagination cursor');
  }

  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLiveUserAndEpochInTx(
      tx,
      caller.tenantId,
      caller.id
    );
    const effectiveUser: OltpAuthUser = caller.apiToken
      ? { ...liveUser, apiToken: caller.apiToken }
      : liveUser;

    const fileRow = await tx
      .selectFrom('files')
      .select([
        'id',
        'folder_id',
        'classification',
        'version',
        'current_version_id',
        'deleted_at',
        'upload_state',
        'created_by',
      ])
      .where('tenant_id', '=', effectiveUser.tenantId)
      .where('id', '=', fileId)
      .executeTakeFirst();
    if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }

    if (effectiveUser.apiToken) {
      const liveToken = await verifyApiTokenLiveInTx(tx, {
        tenantId: effectiveUser.tenantId,
        tokenId: effectiveUser.apiToken.id,
        userId: effectiveUser.id,
        requiredScope: 'files:versions:read',
        folderId: fileRow.folder_id,
        lockMode: 'share',
      });
      if (!liveToken.ok) {
        if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
          throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
        }
        throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
      }
    }

    const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileId);
    if (!access || !access.exists || access.deletedAt !== null || access.accessMode !== 'full') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }
    if (!can(access.capabilities, 'item.preview')) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.preview required');
    }

    // Enforce AccessKit `version_retention_read` BEFORE iterating rows (handles 0-row files & guest confidential isolation).
    assertAccessKitVersionRetentionRead(liveUser, epoch, fileRow.classification, fileRow.id);

    const expectedPrincipalHash = computeVersionCursorPrincipalHash(
      effectiveUser.tenantId,
      effectiveUser.id,
      effectiveUser.apiToken?.id ?? null,
      fileRow.id
    );
    if (decodedCursor) {
      if (
        decodedCursor.authzEpoch !== epoch ||
        decodedCursor.principalHash !== expectedPrincipalHash
      ) {
        throw new OltpDomainError(
          'STALE_CURSOR',
          409,
          'Version pagination cursor is stale or does not match principal'
        );
      }
    }

    const canRestoreVersion =
      !effectiveUser.apiToken &&
      can(access.capabilities, 'item.upload_version') &&
      can(access.capabilities, 'item.edit_content');

    let query = tx
      .selectFrom('file_objects as fo')
      .leftJoin('file_version_retentions as fvr', (join) =>
        join
          .onRef('fvr.tenant_id', '=', 'fo.tenant_id')
          .onRef('fvr.file_id', '=', 'fo.file_id')
          .onRef('fvr.version_id', '=', 'fo.version_id')
      )
      .select([
        'fo.version_id',
        'fo.file_version',
        'fo.size_bytes',
        'fo.content_sha256',
        'fo.mime_type',
        'fo.restored_from_version_id',
        'fo.created_by',
        'fo.created_at',
        'fvr.policy_id',
        'fvr.policy_name',
        'fvr.policy_version',
        'fvr.policy_source',
        'fvr.anchored_at',
        'fvr.retain_until',
      ])
      .where('fo.tenant_id', '=', effectiveUser.tenantId)
      .where('fo.file_id', '=', fileId);

    if (decodedCursor) {
      query = query.where((eb) =>
        eb.or([
          eb('fo.file_version', '<', String(decodedCursor.versionNum)),
          eb.and([
            eb('fo.file_version', '=', String(decodedCursor.versionNum)),
            eb('fo.version_id', '<', decodedCursor.versionId),
          ]),
        ])
      );
    }

    query = query.orderBy('fo.file_version', 'desc').orderBy('fo.version_id', 'desc');
    if (paginated) {
      query = query.limit(rawLimit + 1);
    }

    const fetchedRows = await query.execute();
    const hasMore = paginated && fetchedRows.length > rawLimit;
    const rows = hasMore ? fetchedRows.slice(0, rawLimit) : fetchedRows;

    // Load active dynamic retention policies and legal holds once so reported status matches
    // `checkVersionPurgeProtectionInTx` without inventing a fake deadline for indefinite holds.
    const dynamicCandidates = await loadRetentionCandidatesInTx(
      tx,
      effectiveUser.tenantId,
      fileRow.folder_id,
      fileRow.classification
    );
    const legalHoldCoverage = await loadActiveVersionLegalHoldCoverageInTx(
      tx,
      effectiveUser.tenantId,
      fileRow,
      rows.map((r) => r.created_by)
    );

    const trashRetentionDays = await loadTrashRetentionDaysInTx(tx, effectiveUser.tenantId);
    const currentObj = rows.find((r) => String(r.file_version) === String(fileRow.version));
    const versions: FileVersionWithRetentionDto[] = rows.map((row) => {
      let policyId = row.policy_id ?? null;
      let policyName = row.policy_name ?? null;
      let policyVersion = row.policy_version ? String(row.policy_version) : null;
      let policySource: VersionRetentionPolicySource | null = row.policy_source ?? null;
      let anchoredAt = row.anchored_at ? row.anchored_at.toISOString() : null;
      let retainUntilDate = row.retain_until ?? null;

      if (dynamicCandidates.length > 0) {
        const dyn = selectStrictestRetentionSnapshot({
          anchoredAt: row.created_at,
          candidates: dynamicCandidates,
          existingRetainUntil: retainUntilDate,
        });
        if (dyn) {
          policyId = dyn.policyId;
          policyName = dyn.policyName;
          policyVersion = dyn.policyVersion;
          policySource = dyn.policySource;
          anchoredAt = dyn.anchoredAt.toISOString();
          retainUntilDate = dyn.retainUntil;
        }
      }

      const baseStatus = evaluateVersionRetentionStatus(retainUntilDate, now);
      const status =
        legalHoldCoverage.hasFileLevelHold || legalHoldCoverage.heldCreatorIds.has(row.created_by)
          ? 'protected'
          : baseStatus;
      const retention = protectVersionRetentionRecord(liveUser, epoch, fileRow.classification, {
        fileId: fileRow.id,
        versionId: row.version_id,
        versionNum: Number(row.file_version),
        status,
        policyId,
        policyName,
        policyVersion,
        policySource,
        anchoredAt,
        retainUntil: retainUntilDate ? retainUntilDate.toISOString() : null,
      });
      return {
        versionId: row.version_id,
        versionNum: Number(row.file_version),
        sizeBytes: Number(row.size_bytes),
        contentSha256: row.content_sha256,
        mimeType: row.mime_type ?? null,
        restoredFromVersionId: row.restored_from_version_id ?? null,
        createdBy: row.created_by,
        createdAt: row.created_at.toISOString(),
        isCurrent: String(row.file_version) === String(fileRow.version),
        restorable: canRestoreVersion,
        retention,
      };
    });

    const lastRow = rows[rows.length - 1];
    const nextCursor =
      hasMore && lastRow
        ? encodeVersionListCursor({
            versionNum: Number(lastRow.file_version),
            versionId: lastRow.version_id,
            authzEpoch: epoch,
            principalHash: expectedPrincipalHash,
          })
        : null;

    return {
      fileId: fileRow.id,
      currentVersion: Number(fileRow.version),
      currentVersionId: currentObj?.version_id ?? fileRow.current_version_id ?? null,
      evaluatedAt: now.toISOString(),
      guaranteeScope: buildRetentionGuaranteeScope({ trashRetentionDays }),
      versions,
      nextCursor,
      accessEpoch: epoch,
    };
  }, { isolationLevel: 'repeatable read' });
}

export interface FileVersionSingleMetadataDto {
  fileId: string;
  displayName: string;
  classification: ClassificationLabel;
  currentVersion: number;
  currentVersionId: string | null;
  evaluatedAt: string;
  accessEpoch: string;
  version: {
    versionId: string;
    versionNum: number;
    sizeBytes: number;
    mimeType: string | null;
    sha256Status: 'verified' | 'unknown';
    verifiedSha256: string | null;
    restoredFromVersionId: string | null;
    createdAt: string;
    isCurrent: boolean;
    retention: VersionRetentionSummaryDto;
  };
}

/**
 * Retrieve metadata for a specific immutable file version (`fileId`, `versionId`).
 * NEVER falls back to the latest version when `versionId` does not match.
 */
export async function getFileVersionMetadata(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: { fileId: string; versionId: string },
  opts?: { now?: Date }
): Promise<FileVersionSingleMetadataDto> {
  const now = opts?.now ?? new Date();
  const fileId = input.fileId.trim();
  const versionId = input.versionId.trim();
  if (!fileId || !versionId) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'fileId and versionId are required');
  }

  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLiveUserAndEpochInTx(
      tx,
      caller.tenantId,
      caller.id
    );
    const effectiveUser: OltpAuthUser = caller.apiToken
      ? { ...liveUser, apiToken: caller.apiToken }
      : liveUser;

    const fileRow = await tx
      .selectFrom('files')
      .select([
        'id',
        'folder_id',
        'name',
        'classification',
        'version',
        'current_version_id',
        'deleted_at',
        'upload_state',
        'created_by',
      ])
      .where('tenant_id', '=', effectiveUser.tenantId)
      .where('id', '=', fileId)
      .executeTakeFirst();
    if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }

    if (effectiveUser.apiToken) {
      const liveToken = await verifyApiTokenLiveInTx(tx, {
        tenantId: effectiveUser.tenantId,
        tokenId: effectiveUser.apiToken.id,
        userId: effectiveUser.id,
        requiredScope: 'files:versions:read',
        folderId: fileRow.folder_id,
        lockMode: 'share',
      });
      if (!liveToken.ok) {
        if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
          throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
        }
        throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
      }
    }

    const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileId);
    if (!access || !access.exists || access.deletedAt !== null || access.accessMode !== 'full') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }
    if (!can(access.capabilities, 'item.preview')) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.preview required');
    }

    assertAccessKitVersionRetentionRead(liveUser, epoch, fileRow.classification, fileRow.id);

    const row = await tx
      .selectFrom('file_objects as fo')
      .leftJoin('file_version_retentions as fvr', (join) =>
        join
          .onRef('fvr.tenant_id', '=', 'fo.tenant_id')
          .onRef('fvr.file_id', '=', 'fo.file_id')
          .onRef('fvr.version_id', '=', 'fo.version_id')
      )
      .select([
        'fo.version_id',
        'fo.file_version',
        'fo.size_bytes',
        'fo.content_sha256',
        'fo.mime_type',
        'fo.restored_from_version_id',
        'fo.created_by',
        'fo.created_at',
        'fvr.policy_id',
        'fvr.policy_name',
        'fvr.policy_version',
        'fvr.policy_source',
        'fvr.anchored_at',
        'fvr.retain_until',
      ])
      .where('fo.tenant_id', '=', effectiveUser.tenantId)
      .where('fo.file_id', '=', fileId)
      .where('fo.version_id', '=', versionId)
      .executeTakeFirst();

    if (!row) {
      throw new OltpDomainError('VERSION_NOT_FOUND', 404, 'File version not found');
    }

    const dynamicCandidates = await loadRetentionCandidatesInTx(
      tx,
      effectiveUser.tenantId,
      fileRow.folder_id,
      fileRow.classification
    );
    const legalHoldCoverage = await loadActiveVersionLegalHoldCoverageInTx(
      tx,
      effectiveUser.tenantId,
      fileRow,
      [row.created_by]
    );

    let policyId = row.policy_id ?? null;
    let policyName = row.policy_name ?? null;
    let policyVersion = row.policy_version ? String(row.policy_version) : null;
    let policySource: VersionRetentionPolicySource | null = row.policy_source ?? null;
    let anchoredAt = row.anchored_at ? row.anchored_at.toISOString() : null;
    let retainUntilDate = row.retain_until ?? null;

    if (dynamicCandidates.length > 0) {
      const dyn = selectStrictestRetentionSnapshot({
        anchoredAt: row.created_at,
        candidates: dynamicCandidates,
        existingRetainUntil: retainUntilDate,
      });
      if (dyn) {
        policyId = dyn.policyId;
        policyName = dyn.policyName;
        policyVersion = dyn.policyVersion;
        policySource = dyn.policySource;
        anchoredAt = dyn.anchoredAt.toISOString();
        retainUntilDate = dyn.retainUntil;
      }
    }

    const baseStatus = evaluateVersionRetentionStatus(retainUntilDate, now);
    const status =
      legalHoldCoverage.hasFileLevelHold || legalHoldCoverage.heldCreatorIds.has(row.created_by)
        ? 'protected'
        : baseStatus;
    const retention = protectVersionRetentionRecord(liveUser, epoch, fileRow.classification, {
      fileId: fileRow.id,
      versionId: row.version_id,
      versionNum: Number(row.file_version),
      status,
      policyId,
      policyName,
      policyVersion,
      policySource,
      anchoredAt,
      retainUntil: retainUntilDate ? retainUntilDate.toISOString() : null,
    });

    const rawSha = typeof row.content_sha256 === 'string' ? row.content_sha256.trim() : '';
    const hasVerifiedSha = SHA256_HEX_RE.test(rawSha);

    return {
      fileId: fileRow.id,
      displayName: fileRow.name,
      classification: fileRow.classification,
      currentVersion: Number(fileRow.version),
      currentVersionId: fileRow.current_version_id ?? null,
      evaluatedAt: now.toISOString(),
      accessEpoch: epoch,
      version: {
        versionId: row.version_id,
        versionNum: Number(row.file_version),
        sizeBytes: Number(row.size_bytes),
        mimeType: row.mime_type ?? null,
        sha256Status: hasVerifiedSha ? 'verified' : 'unknown',
        verifiedSha256: hasVerifiedSha ? rawSha.toLowerCase() : null,
        restoredFromVersionId: row.restored_from_version_id ?? null,
        createdAt: row.created_at.toISOString(),
        isCurrent: String(row.file_version) === String(fileRow.version),
        retention,
      },
    };
  }, { isolationLevel: 'repeatable read' });
}

export interface McpAuditAndVerifyInput {
  toolName: 'get_file_version' | 'list_file_versions' | 'find_files';
  expectedAccessEpoch: string;
  syntheticOnly: boolean;
  fileId?: string;
  versionId?: string;
  deliveredVersionIds?: string[];
  expectedCurrentVersionId?: string | null;
  folderId?: string;
  includeSubfolders?: boolean;
  deliveredFileIds?: string[];
  deliveredFileCurrentVersionIds?: Array<string | null>;
  resultCount: number;
  correlationId: string;
  actorIp?: string | null;
}

export type McpAuditAndVerifyResult =
  | { ok: true; accessEpoch: string }
  | {
      ok: false;
      status: 403 | 404 | 409;
      code: string;
      message: string;
      accessEpoch: string;
      auditRecorded?: true;
    };

export function resolveSyntheticAllowedTenantIds(
  explicit?: readonly string[]
): Set<string> {
  if (explicit !== undefined) {
    return new Set(explicit.map((t) => t.trim()).filter((t) => t.length > 0));
  }
  const raw = process.env.OLTP_MCP_SYNTHETIC_TENANT_IDS?.trim() ?? '';
  if (!raw) return new Set();
  return new Set(
    raw
      .split(',')
      .map((t) => t.trim())
      .filter((t) => t.length > 0)
  );
}

/**
 * Host-owned final freshness revalidation + durable fail-closed audit record for
 * external read-only MCP tool delivery (`SEC-01`, `SEC-08`, `DAT-03`, `OBS-01`, `AI-04`).
 * Never logs filenames, search queries, signed URLs, or API tokens.
 *
 * Lock order (deadlock-free with hierarchy & SCIM mutations):
 * 1. `lockTenantFolderHierarchyShared` (shared advisory lock on tenant hierarchy)
 * 2. `users FOR SHARE` then `tenants FOR SHARE`
 * 3. `api_tokens FOR SHARE`
 * 4. `folders FOR SHARE` (when applicable)
 * 5. `files FOR SHARE` (sorted ascending by `id`)
 * 6. `file_objects FOR SHARE` (sorted ascending by `version_id`)
 */
export async function verifyAndAuditMcpDelivery(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: McpAuditAndVerifyInput,
  deps?: VersionRetentionDeps
): Promise<McpAuditAndVerifyResult> {
  const getNow = () => (deps?.nowFn ? deps.nowFn() : (deps?.now ?? new Date()));
  if (!caller.apiToken) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'MCP audit-and-verify requires an API token principal'
    );
  }

  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    // 1. Serialize with concurrent folder hierarchy, ACL, and user/epoch mutations through audit commit.
    await lockTenantFolderHierarchyShared(tx, caller.tenantId);
    if (deps?.onAfterHierarchyLock) {
      await deps.onAfterHierarchyLock();
    }
    const postLockNow =
      deps?.nowFn || deps?.now ? getNow() : await readDbClockTimestampInTx(tx);
    const { user: liveUser, epoch } = await loadLiveUserAndEpochInTx(
      tx,
      caller.tenantId,
      caller.id,
      { lockUser: true, lockTenant: true, asOf: postLockNow }
    );
    const effectiveUser: OltpAuthUser = { ...liveUser, apiToken: caller.apiToken };
    const tokenId = caller.apiToken!.id;
    const operationId = `mcp-audit-${crypto.randomUUID()}`;
    // R3-P2-03: Never persist raw caller-supplied IDs before eligibility + DB authorization verification.
    let verifiedTargetId = 'mcp:unverified';
    const buildScopeSnapshot = () => ({
      tenantId: effectiveUser.tenantId,
      targetType: 'mcp_tool',
      targetId: verifiedTargetId,
      actorId: effectiveUser.id,
      capturedAt: getNow().toISOString(),
    });

    if (deps?.onAfterMcpVerifyLock) {
      await deps.onAfterMcpVerifyLock();
    }

    // Enforce durable audit capacity BEFORE writing or delivering metadata (fail closed -> 503).
    await assertAuditCapacityAvailable(
      tx,
      effectiveUser.tenantId,
      deps?.auditCapacityPolicy,
      'retraced'
    );

    const persistDenied = async (
      auditReasonCode: string,
      status: 403 | 404 | 409,
      publicCode: string,
      publicMessage: string
    ) => {
      const scopeSnapshot = buildScopeSnapshot();
      await recordAuditLog(tx, {
        tenantId: effectiveUser.tenantId,
        operationId,
        actorId: effectiveUser.id,
        actorEmail: effectiveUser.email,
        actorIp: input.actorIp ?? null,
        action: 'mcp.metadata_denied',
        targetType: 'mcp_tool',
        targetId: verifiedTargetId,
        status: 'blocked',
        scopeSnapshot,
        correlationId: input.correlationId,
        metadata: {
          toolName: input.toolName,
          apiTokenId: tokenId,
          policyProfile: 'readonly_mcp_synthetic_v1',
          syntheticOnly: input.syntheticOnly,
          reasonCode: auditReasonCode,
        },
      });
      await enqueueOutboxEvent(
        tx,
        {
          tenantId: effectiveUser.tenantId,
          operationId,
          eventType: 'mcp.metadata_denied',
          sink: 'retraced',
          scopeSnapshot,
          payload: {
            actorId: effectiveUser.id,
            toolName: input.toolName,
            apiTokenId: tokenId,
            policyProfile: 'readonly_mcp_synthetic_v1',
            syntheticOnly: input.syntheticOnly,
            reasonCode: auditReasonCode,
            status: 'blocked',
          },
        },
        deps?.boss,
        { capacityPolicy: deps?.auditCapacityPolicy }
      );
      return {
        ok: false as const,
        status,
        code: publicCode,
        message: publicMessage,
        accessEpoch: epoch,
        auditRecorded: true as const,
      };
    };

    // 2. Host-owned synthetic-only eligibility gate (default deny; never trust client assertion alone).
    if (!input.syntheticOnly) {
      return persistDenied(
        'MCP_SYNTHETIC_ONLY_REQUIRED',
        403,
        'MCP_SYNTHETIC_ONLY_REQUIRED',
        'Read-only MCP delivery requires synthetic-only mode'
      );
    }
    const allowedSyntheticTenants = resolveSyntheticAllowedTenantIds(
      deps?.mcpSyntheticAllowedTenantIds
    );
    if (!allowedSyntheticTenants.has(effectiveUser.tenantId)) {
      return persistDenied(
        'MCP_TENANT_NOT_SYNTHETIC_ELIGIBLE',
        403,
        'MCP_TENANT_NOT_SYNTHETIC_ELIGIBLE',
        'Tenant is not enabled for synthetic-only MCP delivery'
      );
    }

    // 3. Resource-independent live token FOR SHARE + tool-specific scope check FIRST.
    await sql`
      SELECT 1
        FROM api_tokens
       WHERE tenant_id = ${effectiveUser.tenantId}
         AND id = ${tokenId}
         AND user_id = ${effectiveUser.id}
         FOR SHARE
    `.execute(tx);
    const liveTokenRow = await tx
      .selectFrom('api_tokens as t')
      .innerJoin('users as u', (join) =>
        join.onRef('u.tenant_id', '=', 't.tenant_id').onRef('u.id', '=', 't.user_id')
      )
      .select(['t.revoked_at', 't.expires_at', 't.scopes', 'u.status as user_status', 'u.user_type'])
      .where('t.tenant_id', '=', effectiveUser.tenantId)
      .where('t.id', '=', tokenId)
      .where('t.user_id', '=', effectiveUser.id)
      .executeTakeFirst();
    const lockedTokenExpiresAtMs = liveTokenRow ? liveTokenRow.expires_at.getTime() : 0;
    if (!liveTokenRow || liveTokenRow.revoked_at !== null || lockedTokenExpiresAtMs <= getNow().getTime()) {
      return persistDenied(
        'TOKEN_EXPIRED_OR_REVOKED',
        403,
        'FORBIDDEN',
        'Access denied by policy'
      );
    }
    if (liveTokenRow.user_status !== 'active') {
      return persistDenied(
        'ACCOUNT_SUSPENDED',
        403,
        'FORBIDDEN',
        'Access denied by policy'
      );
    }
    if (liveTokenRow.user_type === 'guest') {
      return persistDenied(
        'GUEST_FORBIDDEN',
        403,
        'FORBIDDEN',
        'Access denied by policy'
      );
    }
    const storedScopes = parseStoredApiTokenScopes(liveTokenRow.scopes);
    const requiredScope =
      input.toolName === 'find_files' ? 'search:read' : 'files:versions:read';
    if (!tokenHasScope(storedScopes, requiredScope)) {
      return persistDenied(
        'TOKEN_SCOPE_INSUFFICIENT',
        403,
        'FORBIDDEN',
        'Access denied by policy'
      );
    }

    // 4. Epoch freshness check under locked users + tenants rows.
    if (epoch !== input.expectedAccessEpoch) {
      return persistDenied(
        'STALE_CONTEXT',
        409,
        'STALE_CONTEXT',
        'Authorization context changed before delivery'
      );
    }

    const RESOURCE_NOT_FOUND_MSG = 'Resource not found or inaccessible';
    const STALE_CONTEXT_MSG = 'Authorization context changed before delivery';
    const FORBIDDEN_MSG = 'Access denied by policy';

    if (input.toolName === 'get_file_version' || input.toolName === 'list_file_versions') {
      const fileId = input.fileId?.trim();
      if (!fileId) {
        throw new OltpDomainError('INVALID_REQUEST', 400, 'fileId is required');
      }
      const fileRow = await tx
        .selectFrom('files')
        .select(['id', 'folder_id', 'classification', 'deleted_at', 'upload_state', 'current_version_id'])
        .where('tenant_id', '=', effectiveUser.tenantId)
        .where('id', '=', fileId)
        .forShare()
        .executeTakeFirst();
      if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
        return persistDenied('FILE_MISSING_OR_INACTIVE', 404, 'RESOURCE_NOT_FOUND', RESOURCE_NOT_FOUND_MSG);
      }
      const liveToken = await verifyApiTokenLiveInTx(tx, {
        tenantId: effectiveUser.tenantId,
        tokenId,
        userId: effectiveUser.id,
        requiredScope: 'files:versions:read',
        folderId: fileRow.folder_id,
        lockMode: 'none',
      });
      if (!liveToken.ok) {
        return liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE'
          ? persistDenied('TOKEN_FOLDER_OUT_OF_SCOPE', 404, 'RESOURCE_NOT_FOUND', RESOURCE_NOT_FOUND_MSG)
          : persistDenied(liveToken.code, 403, 'FORBIDDEN', FORBIDDEN_MSG);
      }
      const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileRow.id, {
        asOf: postLockNow,
      });
      if (!access || !access.exists || access.deletedAt !== null || access.accessMode !== 'full') {
        return persistDenied('FILE_ACL_NO_VISIBILITY', 404, 'RESOURCE_NOT_FOUND', RESOURCE_NOT_FOUND_MSG);
      }
      if (!can(access.capabilities, 'item.preview')) {
        return persistDenied('ITEM_PREVIEW_REQUIRED', 403, 'FORBIDDEN', FORBIDDEN_MSG);
      }
      verifiedTargetId = fileRow.id;
      if (input.toolName === 'get_file_version') {
        const versionId = input.versionId?.trim();
        if (!versionId) {
          throw new OltpDomainError('INVALID_REQUEST', 400, 'versionId is required');
        }
        const bundle = compileTenantAccessKitBundle(effectiveUser.tenantId);
        const decision = authorize(bundle.compiled, {
          principal: toPrincipalSnapshot(liveUser, epoch),
          resource: {
            type: 'mcp_file_version_metadata',
            id: `${fileRow.id}:${versionId}`,
            tenantId: effectiveUser.tenantId,
            version: versionId,
            attributes: { classification: fileRow.classification },
          },
          action: 'mcp_file_version_read',
          expectedAccessEpoch: epoch,
        });
        if (decision.outcome !== 'allow') {
          return persistDenied(decision.reasonCode, 403, 'FORBIDDEN', FORBIDDEN_MSG);
        }
        const verRow = await tx
          .selectFrom('file_objects')
          .select('version_id')
          .where('tenant_id', '=', effectiveUser.tenantId)
          .where('file_id', '=', fileRow.id)
          .where('version_id', '=', versionId)
          .forShare()
          .executeTakeFirst();
        if (!verRow) {
          return persistDenied('VERSION_NOT_FOUND', 404, 'RESOURCE_NOT_FOUND', RESOURCE_NOT_FOUND_MSG);
        }
        // R3-P2-05: Bind single-version isCurrent metadata to the live current_version_id.
        if (
          input.expectedCurrentVersionId !== undefined &&
          input.expectedCurrentVersionId !== fileRow.current_version_id
        ) {
          return persistDenied('CURRENT_VERSION_CHANGED', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
        }
      } else {
        try {
          assertAccessKitVersionRetentionRead(liveUser, epoch, fileRow.classification, fileRow.id);
        } catch (err) {
          if (err instanceof OltpDomainError) {
            return persistDenied(err.code, 403, 'FORBIDDEN', FORBIDDEN_MSG);
          }
          throw err;
        }
        if (
          input.expectedCurrentVersionId !== undefined &&
          input.expectedCurrentVersionId !== fileRow.current_version_id
        ) {
          return persistDenied('CURRENT_VERSION_CHANGED', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
        }
        const sortedVersionIds = [...new Set((input.deliveredVersionIds ?? []).filter(Boolean))].sort();
        if (sortedVersionIds.length > 0) {
          const lockedVersions = await tx
            .selectFrom('file_objects')
            .select('version_id')
            .where('tenant_id', '=', effectiveUser.tenantId)
            .where('file_id', '=', fileRow.id)
            .where('version_id', 'in', sortedVersionIds)
            .orderBy('version_id', 'asc')
            .forShare()
            .execute();
          if (lockedVersions.length !== sortedVersionIds.length) {
            return persistDenied('DELIVERED_VERSION_PRUNED', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
          }
        }
      }
    } else if (input.toolName === 'find_files') {
      const folderId = input.folderId?.trim();
      if (!folderId) {
        throw new OltpDomainError('INVALID_REQUEST', 400, 'folderId is required');
      }
      const rawDeliveredIds = input.deliveredFileIds ?? [];
      const expectedCurrentByFileId = new Map<string, string | null>();
      if (input.deliveredFileCurrentVersionIds !== undefined) {
        for (let i = 0; i < rawDeliveredIds.length; i += 1) {
          const fid = rawDeliveredIds[i];
          if (fid) {
            expectedCurrentByFileId.set(fid, input.deliveredFileCurrentVersionIds[i] ?? null);
          }
        }
      }
      const deliveredIds = [...new Set(rawDeliveredIds.filter(Boolean))].sort();
      if (deliveredIds.length > 0) {
        // Non-empty branch: verify folder scope, lock folder + sorted files FOR SHARE,
        // and verify closure/direct membership + live token + full ACL before commit.
        // All failures return an indistinguishable 409 STALE_CONTEXT publicly.
        const liveToken = await verifyApiTokenLiveInTx(tx, {
          tenantId: effectiveUser.tenantId,
          tokenId,
          userId: effectiveUser.id,
          requiredScope: 'search:read',
          folderId,
          lockMode: 'none',
        });
        if (!liveToken.ok) {
          return persistDenied(liveToken.code, 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
        }
        const folderRow = await tx
          .selectFrom('folders')
          .select(['id', 'deleted_at'])
          .where('tenant_id', '=', effectiveUser.tenantId)
          .where('id', '=', folderId)
          .forShare()
          .executeTakeFirst();
        if (!folderRow || folderRow.deleted_at !== null) {
          return persistDenied('FOLDER_MISSING_OR_DELETED', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
        }
        verifiedTargetId = folderRow.id;
        const lockedFiles = await tx
          .selectFrom('files')
          .select(['id', 'folder_id', 'deleted_at', 'upload_state', 'current_version_id'])
          .where('tenant_id', '=', effectiveUser.tenantId)
          .where('id', 'in', deliveredIds)
          .orderBy('id', 'asc')
          .forShare()
          .execute();
        if (lockedFiles.length !== deliveredIds.length) {
          return persistDenied('LISTED_FILE_MISSING', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
        }
        for (const fRow of lockedFiles) {
          if (fRow.deleted_at !== null || fRow.upload_state !== 'active' || !fRow.folder_id) {
            return persistDenied('LISTED_FILE_CHANGED', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
          }
          // R3-P2-05: Ensure delivered currentVersionId matches the live file row.
          if (
            input.deliveredFileCurrentVersionIds !== undefined &&
            expectedCurrentByFileId.get(fRow.id) !== fRow.current_version_id
          ) {
            return persistDenied('LISTED_FILE_CURRENT_VERSION_CHANGED', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
          }
          const inFolderScope = input.includeSubfolders
            ? Boolean(
                await tx
                  .selectFrom('folder_closures')
                  .select('descendant_id')
                  .where('tenant_id', '=', effectiveUser.tenantId)
                  .where('ancestor_id', '=', folderId)
                  .where('descendant_id', '=', fRow.folder_id)
                  .executeTakeFirst()
              )
            : fRow.folder_id === folderId;
          if (!inFolderScope) {
            return persistDenied('LISTED_FILE_OUT_OF_SCOPE', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
          }
          const fToken = await verifyApiTokenLiveInTx(tx, {
            tenantId: effectiveUser.tenantId,
            tokenId,
            userId: effectiveUser.id,
            requiredScope: 'search:read',
            folderId: fRow.folder_id,
            lockMode: 'none',
          });
          if (!fToken.ok) {
            return persistDenied('LISTED_FILE_TOKEN_REVOKED', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
          }
          const access = await resolveTargetAccess(tx, effectiveUser, 'file', fRow.id, {
            asOf: postLockNow,
          });
          if (
            !access ||
            !access.exists ||
            access.deletedAt !== null ||
            access.accessMode !== 'full' ||
            !can(access.capabilities, 'item.preview')
          ) {
            return persistDenied('LISTED_FILE_ACL_REVOKED', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
          }
        }
      }
    }

    // 5. Final epoch reread FIRST, then token-expiry recheck BEFORE and AFTER allowed audit writes
    // using a savepoint so expiry during the audit/outbox writes rolls back cleanly (`R4-P1-02`).
    const finalNow =
      deps?.nowFn || deps?.now ? getNow() : await readDbClockTimestampInTx(tx);
    const { epoch: finalEpoch } = await loadLiveUserAndEpochInTx(
      tx,
      effectiveUser.tenantId,
      effectiveUser.id,
      { lockUser: false, lockTenant: false, asOf: finalNow }
    );
    if (finalEpoch !== input.expectedAccessEpoch) {
      return persistDenied('EPOCH_DRIFT_BEFORE_COMMIT', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
    }
    if (lockedTokenExpiresAtMs <= getNow().getTime()) {
      return persistDenied('TOKEN_EXPIRED_BEFORE_COMMIT', 403, 'FORBIDDEN', FORBIDDEN_MSG);
    }

    const scopeSnapshot = buildScopeSnapshot();
    const deliveredCount =
      input.toolName === 'find_files'
        ? (input.deliveredFileIds?.length ?? 0)
        : input.toolName === 'list_file_versions'
          ? (input.deliveredVersionIds?.length ?? 0)
          : input.resultCount;
    await sql`SAVEPOINT mcp_allowed_audit`.execute(tx);
    await recordAuditLog(tx, {
      tenantId: effectiveUser.tenantId,
      operationId,
      actorId: effectiveUser.id,
      actorEmail: effectiveUser.email,
      actorIp: input.actorIp ?? null,
      action: 'mcp.metadata_read',
      targetType: 'mcp_tool',
      targetId: verifiedTargetId,
      status: 'allowed',
      scopeSnapshot,
      correlationId: input.correlationId,
      metadata: {
        toolName: input.toolName,
        apiTokenId: tokenId,
        policyProfile: 'readonly_mcp_synthetic_v1',
        syntheticOnly: true,
        resultCount: input.resultCount,
        deliveredCount,
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: effectiveUser.tenantId,
        operationId,
        eventType: 'mcp.metadata_read',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: effectiveUser.id,
          toolName: input.toolName,
          apiTokenId: tokenId,
          policyProfile: 'readonly_mcp_synthetic_v1',
          syntheticOnly: true,
          resultCount: input.resultCount,
          deliveredCount,
          status: 'allowed',
        },
      },
      deps?.boss,
      { capacityPolicy: deps?.auditCapacityPolicy }
    );
    if (deps?.onAfterMcpAllowedAuditWrite) {
      await deps.onAfterMcpAllowedAuditWrite();
    }
    if (lockedTokenExpiresAtMs <= getNow().getTime()) {
      await sql`ROLLBACK TO SAVEPOINT mcp_allowed_audit`.execute(tx);
      await sql`RELEASE SAVEPOINT mcp_allowed_audit`.execute(tx);
      return persistDenied('TOKEN_EXPIRED_BEFORE_COMMIT', 403, 'FORBIDDEN', FORBIDDEN_MSG);
    }
    const postAuditNow =
      deps?.nowFn || deps?.now ? getNow() : await readDbClockTimestampInTx(tx);
    const { epoch: postAuditEpoch } = await loadLiveUserAndEpochInTx(
      tx,
      effectiveUser.tenantId,
      effectiveUser.id,
      { lockUser: false, lockTenant: false, asOf: postAuditNow }
    );
    if (postAuditEpoch !== input.expectedAccessEpoch) {
      await sql`ROLLBACK TO SAVEPOINT mcp_allowed_audit`.execute(tx);
      await sql`RELEASE SAVEPOINT mcp_allowed_audit`.execute(tx);
      return persistDenied('EPOCH_DRIFT_AFTER_AUDIT', 409, 'STALE_CONTEXT', STALE_CONTEXT_MSG);
    }
    await sql`RELEASE SAVEPOINT mcp_allowed_audit`.execute(tx);

    return { ok: true as const, accessEpoch: finalEpoch };
  });
}

async function loadFolderAccessScopeSummaryInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string,
  opts?: { fileId?: string; includeSubtreeShares?: boolean; now?: Date }
): Promise<{
  folderId: string;
  folderName: string;
  folderClassification: ClassificationLabel;
  inheritedAndDirectPermissionCount: number;
  activeShareLinkCount: number;
}> {
  const now = opts?.now ?? (await readDbClockTimestampInTx(tx));
  const folderRow = await tx
    .selectFrom('folders')
    .select(['id', 'name', 'classification'])
    .where('tenant_id', '=', tenantId)
    .where('id', '=', folderId)
    .executeTakeFirstOrThrow();

  const permCountRes = await sql<{ cnt: string }>`
    SELECT COUNT(*)::text AS cnt
      FROM permissions p
     WHERE p.tenant_id = ${tenantId}
       AND ${permissionNotExpiredSql('p', now)}
       AND (
         (
           p.target_type = 'folder'
           AND p.target_id IN (
             SELECT ancestor_id
               FROM folder_closures
              WHERE tenant_id = ${tenantId}
                AND descendant_id = ${folderId}
           )
         )
         ${opts?.fileId ? sql`OR (p.target_type = 'file' AND p.target_id = ${opts.fileId})` : sql``}
       )
  `.execute(tx);

  let activeShareLinkCount = 0;
  if (opts?.fileId) {
    const shareRes = await sql<{ cnt: string }>`
      SELECT COUNT(*)::text AS cnt
        FROM file_share_grants
       WHERE tenant_id = ${tenantId}
         AND file_id = ${opts.fileId}
         AND revoked_at IS NULL
         AND (expires_at IS NULL OR expires_at > ${now})
    `.execute(tx);
    activeShareLinkCount = Number(shareRes.rows[0]?.cnt ?? 0);
  } else if (opts?.includeSubtreeShares) {
    const shareRes = await sql<{ cnt: string }>`
      SELECT COUNT(*)::text AS cnt
        FROM file_share_grants sg
        JOIN files fl
          ON fl.tenant_id = sg.tenant_id
         AND fl.id = sg.file_id
        JOIN folder_closures fc
          ON fc.tenant_id = fl.tenant_id
         AND fc.descendant_id = fl.folder_id
       WHERE sg.tenant_id = ${tenantId}
         AND fc.ancestor_id = ${folderId}
         AND sg.revoked_at IS NULL
         AND (sg.expires_at IS NULL OR sg.expires_at > ${now})
    `.execute(tx);
    activeShareLinkCount = Number(shareRes.rows[0]?.cnt ?? 0);
  }

  return {
    folderId: folderRow.id,
    folderName: folderRow.name,
    folderClassification: folderRow.classification,
    inheritedAndDirectPermissionCount: Number(permCountRes.rows[0]?.cnt ?? 0),
    activeShareLinkCount,
  };
}

async function loadActiveVersionLegalHoldCoverageInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  file: { id: string; folder_id: string | null; created_by: string },
  versionCreatorIds: readonly string[]
): Promise<{ hasFileLevelHold: boolean; heldCreatorIds: Set<string> }> {
  const fileHoldRes = await sql<{ found: boolean }>`
    SELECT EXISTS (
      SELECT 1
        FROM legal_holds lh
       WHERE lh.tenant_id = ${tenantId}
         AND lh.status = 'active'
         AND (
           (lh.target_type = 'file' AND lh.target_id = ${file.id})
           OR (
             lh.target_type = 'folder'
             AND ${file.folder_id}::text IS NOT NULL
             AND lh.target_id IN (
               SELECT ancestor_id
                 FROM folder_closures
                WHERE tenant_id = ${tenantId}
                  AND descendant_id = ${file.folder_id ?? ''}
             )
           )
           OR (lh.target_type = 'user' AND lh.target_id = ${file.created_by})
         )
    ) AS found
  `.execute(tx);
  const hasFileLevelHold = Boolean(fileHoldRes.rows[0]?.found);
  const heldCreatorIds = new Set<string>();
  const uniqueCreatorIds = [...new Set(versionCreatorIds.filter(Boolean))];
  if (!hasFileLevelHold && uniqueCreatorIds.length > 0) {
    const heldRows = await tx
      .selectFrom('legal_holds')
      .select('target_id')
      .where('tenant_id', '=', tenantId)
      .where('status', '=', 'active')
      .where('target_type', '=', 'user')
      .where('target_id', 'in', uniqueCreatorIds)
      .execute();
    for (const hr of heldRows) {
      heldCreatorIds.add(hr.target_id);
    }
  }
  return { hasFileLevelHold, heldCreatorIds };
}

async function computeExpandsSharingScopeInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string | null,
  trashedAt: Date | null,
  fileId?: string,
  options?: { includeSubtree?: boolean; now?: Date }
): Promise<boolean> {
  if (!trashedAt || (!folderId && !fileId)) return false;
  const includeSubtree = Boolean(folderId && options?.includeSubtree);
  const refNow = options?.now ?? (await readDbClockTimestampInTx(tx));
  const newerAccess = await sql<{ found: boolean }>`
    SELECT EXISTS (
      SELECT 1
        FROM permissions p
       WHERE p.tenant_id = ${tenantId}
         AND ${permissionNotExpiredSql('p', refNow)}
         AND (
           ${
             folderId
               ? sql`(
                   p.target_type = 'folder'
                   AND (
                     p.target_id IN (
                       SELECT ancestor_id
                         FROM folder_closures
                        WHERE tenant_id = ${tenantId}
                          AND descendant_id = ${folderId}
                     )
                     ${
                       includeSubtree
                         ? sql`OR p.target_id IN (
                             SELECT fc_desc.descendant_id
                               FROM folder_closures fc_desc
                              WHERE fc_desc.tenant_id = ${tenantId}
                                AND fc_desc.ancestor_id = ${folderId}
                                AND NOT EXISTS (
                                  SELECT 1
                                    FROM folder_closures fc_mid
                                    JOIN folder_closures fc_under
                                      ON fc_under.tenant_id = fc_mid.tenant_id
                                     AND fc_under.ancestor_id = ${folderId}
                                     AND fc_under.descendant_id = fc_mid.ancestor_id
                                    JOIN folders f_mid
                                      ON f_mid.tenant_id = fc_mid.tenant_id
                                     AND f_mid.id = fc_mid.ancestor_id
                                   WHERE fc_mid.tenant_id = fc_desc.tenant_id
                                     AND fc_mid.descendant_id = fc_desc.descendant_id
                                     AND fc_mid.ancestor_id <> ${folderId}
                                     AND f_mid.deleted_at IS NOT NULL
                                )
                           )`
                         : sql``
                     }
                   )
                 )`
               : sql`false`
           }
           ${fileId ? sql`OR (p.target_type = 'file' AND p.target_id = ${fileId})` : sql``}
           ${
             includeSubtree && folderId
               ? sql`OR (
                   p.target_type = 'file'
                   AND p.target_id IN (
                     SELECT fl.id
                       FROM files fl
                       JOIN folder_closures fc_desc
                         ON fc_desc.tenant_id = fl.tenant_id
                        AND fc_desc.descendant_id = fl.folder_id
                      WHERE fl.tenant_id = ${tenantId}
                        AND fc_desc.ancestor_id = ${folderId}
                        AND fl.deleted_at IS NULL
                        AND NOT EXISTS (
                          SELECT 1
                            FROM folder_closures fc_mid
                            JOIN folder_closures fc_under
                              ON fc_under.tenant_id = fc_mid.tenant_id
                             AND fc_under.ancestor_id = ${folderId}
                             AND fc_under.descendant_id = fc_mid.ancestor_id
                            JOIN folders f_mid
                              ON f_mid.tenant_id = fc_mid.tenant_id
                             AND f_mid.id = fc_mid.ancestor_id
                           WHERE fc_mid.tenant_id = fc_desc.tenant_id
                             AND fc_mid.descendant_id = fc_desc.descendant_id
                             AND fc_mid.ancestor_id <> ${folderId}
                             AND f_mid.deleted_at IS NOT NULL
                        )
                   )
                 )`
               : sql``
           }
         )
         AND (
           p.created_at > ${trashedAt}
           OR (p.reactivated_at IS NOT NULL AND p.reactivated_at > ${trashedAt})
           OR (
             p.grantee_type = 'group'
             AND EXISTS (
               SELECT 1
                 FROM group_members gm
                WHERE gm.tenant_id = p.tenant_id
                  AND gm.group_id = p.grantee_id
                  AND gm.created_at > ${trashedAt}
             )
           )
         )
    ) AS found
  `.execute(tx);
  if (Boolean(newerAccess.rows[0]?.found)) {
    return true;
  }
  // Detect newly inherited audience when an ancestor folder (or the folder itself) was moved
  // beneath a pre-existing shared ancestor after the item was trashed.
  if (folderId) {
    const movedUnderSharedAncestor = await sql<{ found: boolean }>`
      SELECT EXISTS (
        SELECT 1
          FROM folder_closures fc_item
          JOIN audit_logs al
            ON al.tenant_id = fc_item.tenant_id
           AND al.action = 'folder.move'
           AND al.target_type = 'folder'
           AND al.target_id = fc_item.ancestor_id
           AND al.status = 'allowed'
           AND al.created_at > ${trashedAt}
          JOIN folder_closures fc_above
            ON fc_above.tenant_id = al.tenant_id
           AND fc_above.descendant_id = al.target_id
           AND fc_above.depth > 0
          JOIN permissions p
            ON p.tenant_id = fc_above.tenant_id
           AND p.target_type = 'folder'
           AND p.target_id = fc_above.ancestor_id
           AND ${permissionNotExpiredSql('p', refNow)}
         WHERE fc_item.tenant_id = ${tenantId}
           AND fc_item.descendant_id = ${folderId}
      ) AS found
    `.execute(tx);
    if (movedUnderSharedAncestor.rows[0]?.found) {
      return true;
    }
  }
  return false;
}

export async function previewFileVersionRestore(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: { fileId: string; versionId: string },
  opts?: { now?: Date }
) {
  assertNoApiToken(caller, 'version restore preview');
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const now = opts?.now ?? (await readDbClockTimestampInTx(tx));
    const { user, epoch } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id);
    const fileRow = await tx
      .selectFrom('files')
      .select([
        'id',
        'name',
        'folder_id',
        'classification',
        'version',
        'current_version_id',
        'deleted_at',
        'upload_state',
        'created_by',
      ])
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', input.fileId)
      .executeTakeFirst();
    if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }

    const access = await resolveTargetAccess(tx, user, 'file', fileRow.id, { asOf: now });
    if (!access || !access.exists || access.deletedAt !== null || access.accessMode !== 'full') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }
    if (!can(access.capabilities, 'item.upload_version') || !can(access.capabilities, 'item.edit_content')) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Forbidden: item.upload_version and item.edit_content required'
      );
    }

    assertAccessKitVersionRetentionRead(user, epoch, fileRow.classification, fileRow.id);

    if (!isTenantAdmin(user) && (await isFileQuarantinedInTx(tx, user.tenantId, fileRow.id))) {
      throw new OltpDomainError('FILE_QUARANTINED', 403, 'Quarantined files cannot be restored');
    }

    const sourceObj = await tx
      .selectFrom('file_objects as fo')
      .leftJoin('file_version_retentions as fvr', (join) =>
        join
          .onRef('fvr.tenant_id', '=', 'fo.tenant_id')
          .onRef('fvr.file_id', '=', 'fo.file_id')
          .onRef('fvr.version_id', '=', 'fo.version_id')
      )
      .select([
        'fo.version_id',
        'fo.file_version',
        'fo.size_bytes',
        'fo.content_sha256',
        'fo.created_at',
        'fo.created_by',
        'fvr.retain_until',
      ])
      .where('fo.tenant_id', '=', user.tenantId)
      .where('fo.file_id', '=', fileRow.id)
      .where('fo.version_id', '=', input.versionId)
      .executeTakeFirst();
    if (!sourceObj) {
      throw new OltpDomainError('VERSION_NOT_FOUND', 404, 'Source version not found');
    }

    // Match `listFileVersionsWithRetention` / `checkVersionPurgeProtectionInTx`: combine the
    // immutable snapshot (if any) with active dynamic retention policies and active legal holds,
    // without inventing a fake deadline for indefinite holds.
    const dynamicCandidates = await loadRetentionCandidatesInTx(
      tx,
      user.tenantId,
      fileRow.folder_id,
      fileRow.classification
    );
    let effectiveRetainUntil = sourceObj.retain_until ?? null;
    if (dynamicCandidates.length > 0) {
      const dyn = selectStrictestRetentionSnapshot({
        anchoredAt: sourceObj.created_at,
        candidates: dynamicCandidates,
        existingRetainUntil: effectiveRetainUntil,
      });
      if (dyn) {
        effectiveRetainUntil = dyn.retainUntil;
      }
    }
    const legalHoldCoverage = await loadActiveVersionLegalHoldCoverageInTx(
      tx,
      user.tenantId,
      fileRow,
      [sourceObj.created_by]
    );
    const sourceRetentionStatus =
      legalHoldCoverage.hasFileLevelHold || legalHoldCoverage.heldCreatorIds.has(sourceObj.created_by)
        ? 'protected'
        : evaluateVersionRetentionStatus(effectiveRetainUntil, now);

    const accessScope = fileRow.folder_id
      ? await loadFolderAccessScopeSummaryInTx(tx, user.tenantId, fileRow.folder_id, {
          fileId: fileRow.id,
          now,
        })
      : null;
    const trashRetentionDays = await loadTrashRetentionDaysInTx(tx, user.tenantId);

    return {
      fileId: fileRow.id,
      fileName: fileRow.name,
      sourceVersionId: sourceObj.version_id,
      sourceVersionNum: Number(sourceObj.file_version),
      sourceSha256: sourceObj.content_sha256,
      sourceSizeBytes: Number(sourceObj.size_bytes),
      sourceRetentionStatus,
      sourceRetainUntil: effectiveRetainUntil ? effectiveRetainUntil.toISOString() : null,
      currentVersionId: fileRow.current_version_id,
      currentVersionNum: Number(fileRow.version),
      nextVersionNum: Number(fileRow.version) + 1,
      hasSameNameConflict: false,
      targetScope: accessScope,
      guaranteeScope: buildRetentionGuaranteeScope({ trashRetentionDays }),
    };
  });
}

export async function restoreFileVersion(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    fileId: string;
    versionId: string;
    expectedVersion?: number;
    expectedCurrentVersionId?: string;
    requireExpectedVersion?: boolean;
    reason?: string;
    actorIp?: string;
    correlationId?: string;
  },
  deps: VersionRetentionDeps
): Promise<
  | {
      ok: true;
      fileId: string;
      sourceVersionId: string;
      previousCurrentVersionId: string | null;
      restoredVersionId: string;
      restoredVersionNum: number;
      sha256Verified: true;
      contentSha256: string;
      retention: VersionRetentionSummaryDto | null;
    }
  | {
      ok: false;
      status: 409 | 422;
      code: 'VERSION_OBJECT_MISSING' | 'VERSION_HASH_MISMATCH';
      message: string;
      incidentId: string;
    }
> {
  assertNoApiToken(caller, 'version restore');
  if (!deps.syncObjectStore) {
    throw new OltpDomainError(
      'SYNC_STORE_UNAVAILABLE',
      503,
      'Object store is required to verify and restore file versions'
    );
  }
  const store = deps.syncObjectStore;
  const now = deps.now ?? new Date();

  const pre = await withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user, epoch } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id);
    const fileRow = await tx
      .selectFrom('files')
      .select([
        'id',
        'folder_id',
        'classification',
        'version',
        'current_version_id',
        'deleted_at',
        'upload_state',
        'created_by',
      ])
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', input.fileId)
      .executeTakeFirst();
    if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }

    const access = await resolveTargetAccess(tx, user, 'file', fileRow.id);
    if (!access || !access.exists || access.deletedAt !== null || access.accessMode !== 'full') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }
    if (!can(access.capabilities, 'item.upload_version') || !can(access.capabilities, 'item.edit_content')) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Forbidden: item.upload_version and item.edit_content required'
      );
    }

    assertAccessKitVersionRetentionRead(user, epoch, fileRow.classification, fileRow.id);

    if (!isTenantAdmin(user) && (await isFileQuarantinedInTx(tx, user.tenantId, fileRow.id))) {
      throw new OltpDomainError('FILE_QUARANTINED', 403, 'Quarantined files cannot be restored');
    }

    const sourceObj = await tx
      .selectFrom('file_objects')
      .select([
        'version_id',
        'file_version',
        'object_key',
        'content_sha256',
        'blob_sha256',
        'size_bytes',
        'mime_type',
      ])
      .where('tenant_id', '=', user.tenantId)
      .where('file_id', '=', fileRow.id)
      .where('version_id', '=', input.versionId)
      .executeTakeFirst();
    if (!sourceObj) {
      throw new OltpDomainError('VERSION_NOT_FOUND', 404, 'Source version not found');
    }

    if (
      input.requireExpectedVersion &&
      input.expectedVersion === undefined &&
      input.expectedCurrentVersionId === undefined
    ) {
      throw new OltpDomainError(
        'EXPECTED_VERSION_REQUIRED',
        400,
        'expectedVersion or expectedCurrentVersionId is required'
      );
    }
    if (
      input.expectedVersion !== undefined &&
      Number(fileRow.version) !== input.expectedVersion
    ) {
      throw new OltpDomainError('VERSION_CONFLICT', 409, 'File version conflict', {
        details: {
          currentVersion: Number(fileRow.version),
          currentVersionId: fileRow.current_version_id,
        },
      });
    }
    if (
      input.expectedCurrentVersionId !== undefined &&
      fileRow.current_version_id !== input.expectedCurrentVersionId
    ) {
      throw new OltpDomainError('VERSION_CONFLICT', 409, 'File currentVersionId conflict', {
        details: {
          currentVersion: Number(fileRow.version),
          currentVersionId: fileRow.current_version_id,
        },
      });
    }

    // Fail fast before expensive storage reads if audit capacity is halted.
    await assertAuditCapacityAvailable(tx, user.tenantId, deps.auditCapacityPolicy, 'retraced');
    return { user, fileRow, sourceObj };
  });

  // Read & verify the exact source object bytes BEFORE mutating the file.
  // Always request `expectedSize + 1` (at least 1 sentinel byte for 0-byte objects)
  // so both truncation AND trailing/appended-byte corruption fail closed (Issue #4 AC #4).
  const expectedSize = Number(pre.sourceObj.size_bytes);
  const readLength = expectedSize + 1;
  const bytes = await store.getObjectSlice(pre.sourceObj.object_key, 0, readLength);
  if (!bytes || bytes.byteLength < expectedSize) {
    const incidentId = `inc-${crypto.randomUUID()}`;
    await withTenantTransaction(db, caller.tenantId, async (tx) => {
      const scopeSnapshot = {
        tenantId: pre.user.tenantId,
        targetType: 'file',
        targetId: pre.fileRow.id,
        actorId: pre.user.id,
        capturedAt: now.toISOString(),
      };
      await recordAuditLog(tx, {
        tenantId: pre.user.tenantId,
        operationId: incidentId,
        actorId: pre.user.id,
        actorEmail: pre.user.email,
        actorIp: input.actorIp,
        action: 'file.version_restore_failed',
        targetType: 'file',
        targetId: pre.fileRow.id,
        status: 'failed',
        scopeSnapshot,
        correlationId: input.correlationId ?? null,
        metadata: {
          incidentId,
          code: 'VERSION_OBJECT_MISSING',
          sourceVersionId: pre.sourceObj.version_id,
          expectedSizeBytes: expectedSize,
          actualSizeBytes: bytes ? bytes.byteLength : null,
          reason: input.reason ?? null,
        },
      });
      await enqueueOutboxEvent(
        tx,
        {
          tenantId: pre.user.tenantId,
          operationId: incidentId,
          eventType: 'file.version_restore_failed',
          sink: 'retraced',
          scopeSnapshot,
          payload: {
            actorId: pre.user.id,
            fileId: pre.fileRow.id,
            sourceVersionId: pre.sourceObj.version_id,
            incidentId,
            code: 'VERSION_OBJECT_MISSING',
            status: 'failed',
          },
        },
        deps.boss,
        { capacityPolicy: deps.auditCapacityPolicy }
      );
    });
    return {
      ok: false,
      status: 409,
      code: 'VERSION_OBJECT_MISSING',
      message: 'Source version object is missing or truncated; restore aborted without substitution',
      incidentId,
    };
  }

  if (bytes.byteLength > expectedSize) {
    const incidentId = `inc-${crypto.randomUUID()}`;
    await withTenantTransaction(db, caller.tenantId, async (tx) => {
      const scopeSnapshot = {
        tenantId: pre.user.tenantId,
        targetType: 'file',
        targetId: pre.fileRow.id,
        actorId: pre.user.id,
        capturedAt: now.toISOString(),
      };
      await recordAuditLog(tx, {
        tenantId: pre.user.tenantId,
        operationId: incidentId,
        actorId: pre.user.id,
        actorEmail: pre.user.email,
        actorIp: input.actorIp,
        action: 'file.version_restore_failed',
        targetType: 'file',
        targetId: pre.fileRow.id,
        status: 'failed',
        scopeSnapshot,
        correlationId: input.correlationId ?? null,
        metadata: {
          incidentId,
          code: 'VERSION_HASH_MISMATCH',
          sourceVersionId: pre.sourceObj.version_id,
          expectedSizeBytes: expectedSize,
          actualSizeBytes: bytes.byteLength,
          reason: input.reason ?? null,
        },
      });
      await enqueueOutboxEvent(
        tx,
        {
          tenantId: pre.user.tenantId,
          operationId: incidentId,
          eventType: 'file.version_restore_failed',
          sink: 'retraced',
          scopeSnapshot,
          payload: {
            actorId: pre.user.id,
            fileId: pre.fileRow.id,
            sourceVersionId: pre.sourceObj.version_id,
            incidentId,
            code: 'VERSION_HASH_MISMATCH',
            status: 'failed',
          },
        },
        deps.boss,
        { capacityPolicy: deps.auditCapacityPolicy }
      );
    });
    return {
      ok: false,
      status: 422,
      code: 'VERSION_HASH_MISMATCH',
      message: 'Source version object exceeds recorded size; restore aborted without substitution',
      incidentId,
    };
  }

  const actualSha = crypto.createHash('sha256').update(bytes).digest('hex');
  if (!sha256EqualsConstantTime(actualSha, pre.sourceObj.content_sha256)) {
    const incidentId = `inc-${crypto.randomUUID()}`;
    await withTenantTransaction(db, caller.tenantId, async (tx) => {
      const scopeSnapshot = {
        tenantId: pre.user.tenantId,
        targetType: 'file',
        targetId: pre.fileRow.id,
        actorId: pre.user.id,
        capturedAt: now.toISOString(),
      };
      await recordAuditLog(tx, {
        tenantId: pre.user.tenantId,
        operationId: incidentId,
        actorId: pre.user.id,
        actorEmail: pre.user.email,
        actorIp: input.actorIp,
        action: 'file.version_restore_failed',
        targetType: 'file',
        targetId: pre.fileRow.id,
        status: 'failed',
        scopeSnapshot,
        correlationId: input.correlationId ?? null,
        metadata: {
          incidentId,
          code: 'VERSION_HASH_MISMATCH',
          sourceVersionId: pre.sourceObj.version_id,
          expectedSha256: pre.sourceObj.content_sha256,
          actualSha256: actualSha,
          reason: input.reason ?? null,
        },
      });
      await enqueueOutboxEvent(
        tx,
        {
          tenantId: pre.user.tenantId,
          operationId: incidentId,
          eventType: 'file.version_restore_failed',
          sink: 'retraced',
          scopeSnapshot,
          payload: {
            actorId: pre.user.id,
            fileId: pre.fileRow.id,
            sourceVersionId: pre.sourceObj.version_id,
            incidentId,
            code: 'VERSION_HASH_MISMATCH',
            status: 'failed',
          },
        },
        deps.boss,
        { capacityPolicy: deps.auditCapacityPolicy }
      );
    });
    return {
      ok: false,
      status: 422,
      code: 'VERSION_HASH_MISMATCH',
      message: 'Source version SHA-256 verification failed; restore aborted without substitution',
      incidentId,
    };
  }

  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    // Acquire hierarchy lock BEFORE locking `users FOR SHARE` to match ACL update lock ordering.
    await lockTenantFolderHierarchy(tx, caller.tenantId);
    const { user, epoch } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id, {
      lockUser: true,
    });

    const fileNow = await tx
      .selectFrom('files')
      .select([
        'id',
        'folder_id',
        'classification',
        'mime_type',
        'version',
        'current_version_id',
        'deleted_at',
        'upload_state',
      ])
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', input.fileId)
      .forUpdate()
      .executeTakeFirst();
    if (!fileNow || fileNow.deleted_at !== null || fileNow.upload_state !== 'active') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }

    const postLockNow = deps?.now ?? (await readDbClockTimestampInTx(tx));
    const accessNow = await resolveTargetAccess(tx, user, 'file', fileNow.id, {
      asOf: postLockNow,
    });
    if (!accessNow || !accessNow.exists || accessNow.deletedAt !== null || accessNow.accessMode !== 'full') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }
    if (!can(accessNow.capabilities, 'item.upload_version') || !can(accessNow.capabilities, 'item.edit_content')) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Forbidden: item.upload_version and item.edit_content required'
      );
    }

    assertAccessKitVersionRetentionRead(user, epoch, fileNow.classification, fileNow.id);

    if (!isTenantAdmin(user) && (await isFileQuarantinedInTx(tx, user.tenantId, fileNow.id))) {
      throw new OltpDomainError('FILE_QUARANTINED', 403, 'Quarantined files cannot be restored');
    }

    if (
      String(fileNow.version) !== String(pre.fileRow.version) ||
      (input.expectedVersion !== undefined && Number(fileNow.version) !== input.expectedVersion) ||
      (input.expectedCurrentVersionId !== undefined &&
        fileNow.current_version_id !== input.expectedCurrentVersionId)
    ) {
      throw new OltpDomainError(
        'VERSION_CONFLICT',
        409,
        'File was modified concurrently during restore verification',
        {
          details: {
            currentVersion: Number(fileNow.version),
            currentVersionId: fileNow.current_version_id,
          },
        }
      );
    }

    const recordCommitRevalidationFailure = async (message: string, failureCause: string) => {
      const incidentId = `inc-${crypto.randomUUID()}`;
      const scopeSnapshot = {
        tenantId: user.tenantId,
        targetType: 'file',
        targetId: fileNow.id,
        actorId: user.id,
        classification: fileNow.classification,
        capturedAt: now.toISOString(),
      };
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        operationId: incidentId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: input.actorIp,
        action: 'file.version_restore_failed',
        targetType: 'file',
        targetId: fileNow.id,
        status: 'failed',
        scopeSnapshot,
        correlationId: input.correlationId ?? null,
        metadata: {
          incidentId,
          code: 'VERSION_OBJECT_MISSING',
          failureCause,
          sourceVersionId: pre.sourceObj.version_id,
          expectedSizeBytes: expectedSize,
          reason: input.reason ?? null,
        },
      });
      await enqueueOutboxEvent(
        tx,
        {
          tenantId: user.tenantId,
          operationId: incidentId,
          eventType: 'file.version_restore_failed',
          sink: 'retraced',
          scopeSnapshot,
          payload: {
            actorId: user.id,
            fileId: fileNow.id,
            sourceVersionId: pre.sourceObj.version_id,
            incidentId,
            code: 'VERSION_OBJECT_MISSING',
            status: 'failed',
          },
        },
        deps.boss,
        { capacityPolicy: deps.auditCapacityPolicy }
      );
      return {
        ok: false as const,
        status: 409 as const,
        code: 'VERSION_OBJECT_MISSING' as const,
        message,
        incidentId,
      };
    };

    // Re-lock source file_objects row and guard against concurrent prune / CAS GC / legacy tombstone (C-3).
    const sourceNow = await tx
      .selectFrom('file_objects')
      .select([
        'version_id',
        'file_version',
        'object_key',
        'content_sha256',
        'blob_sha256',
        'size_bytes',
        'mime_type',
      ])
      .where('tenant_id', '=', user.tenantId)
      .where('file_id', '=', fileNow.id)
      .where('version_id', '=', pre.sourceObj.version_id)
      .forUpdate()
      .executeTakeFirst();
    if (!sourceNow || sourceNow.object_key !== pre.sourceObj.object_key) {
      return recordCommitRevalidationFailure(
        'Source version was removed concurrently before restore commit',
        'source_version_removed'
      );
    }

    if (sourceNow.blob_sha256 !== null) {
      const blobRow = await tx
        .selectFrom('storage_blobs')
        .select(['sha256'])
        .where('tenant_id', '=', user.tenantId)
        .where('sha256', '=', sourceNow.blob_sha256)
        .forUpdate()
        .executeTakeFirst();
      if (!blobRow) {
        return recordCommitRevalidationFailure(
          'Source CAS blob was reclaimed concurrently before restore commit',
          'cas_blob_missing'
        );
      }
      await tx
        .updateTable('storage_blobs')
        .set({ gc_eligible_at: null, updated_at: now })
        .where('tenant_id', '=', user.tenantId)
        .where('sha256', '=', sourceNow.blob_sha256)
        .execute();
    } else {
      const tombstone = await tx
        .selectFrom('storage_blob_deletions')
        .select(['id'])
        .where('tenant_id', '=', user.tenantId)
        .where('object_key', '=', sourceNow.object_key)
        .forUpdate()
        .executeTakeFirst();
      if (tombstone) {
        return recordCommitRevalidationFailure(
          'Source legacy object is scheduled for deletion; restore aborted',
          'legacy_tombstone_present'
        );
      }
    }

    await assertAuditCapacityAvailable(tx, user.tenantId, deps.auditCapacityPolicy, 'retraced');

    const previousCurrentVersionId = fileNow.current_version_id;
    const restoredVersionNum = Number(fileNow.version) + 1;
    const restoredVersionStr = String(restoredVersionNum);
    const restoredVersionId = crypto.randomUUID();

    // CoW insert: reuse immutable source object_key / blob_sha256 (CAS trigger increments ref_count).
    await tx
      .insertInto('file_objects')
      .values({
        tenant_id: user.tenantId,
        file_id: fileNow.id,
        file_version: restoredVersionStr,
        version_id: restoredVersionId,
        mime_type: sourceNow.mime_type,
        object_key: sourceNow.object_key,
        content_sha256: sourceNow.content_sha256,
        blob_sha256: sourceNow.blob_sha256,
        restored_from_version_id: sourceNow.version_id,
        size_bytes: sourceNow.size_bytes,
        created_by: user.id,
        created_at: now,
      })
      .execute();

    await tx
      .updateTable('files')
      .set({
        version: restoredVersionStr,
        current_version_id: restoredVersionId,
        size_bytes: sourceNow.size_bytes,
        ...(sourceNow.mime_type ? { mime_type: sourceNow.mime_type } : {}),
        updated_by: user.id,
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', fileNow.id)
      .execute();

    const retention = await carryForwardOrSnapshotVersionRetentionInTx(tx, {
      tenantId: user.tenantId,
      fileId: fileNow.id,
      sourceVersionId: sourceNow.version_id,
      additionalSourceVersionIds: previousCurrentVersionId
        ? [previousCurrentVersionId]
        : undefined,
      targetVersionId: restoredVersionId,
      targetFileVersion: restoredVersionStr,
      folderId: fileNow.folder_id,
      classification: fileNow.classification,
      anchoredAt: now,
    });

    await lockTenantSyncFeed(tx, user.tenantId);
    await tx
      .insertInto('sync_changes')
      .values({
        tenant_id: user.tenantId,
        entity_type: 'file',
        entity_id: fileNow.id,
        folder_id: fileNow.folder_id,
        action: 'file.version_restored',
        payload_json: {
          folderId: fileNow.folder_id,
          sizeBytes: Number(sourceNow.size_bytes),
          mimeType: sourceNow.mime_type ?? fileNow.mime_type ?? null,
          currentVersionNum: restoredVersionNum,
          metaVersion: restoredVersionNum,
          updatedAt: now.toISOString(),
          sourceVersionId: sourceNow.version_id,
          previousCurrentVersionId,
          restoredVersionId,
          restoredVersionNum,
          sha256Verified: true,
        },
      })
      .execute();

    const operationId = crypto.randomUUID();
    const scopeSnapshot = {
      tenantId: user.tenantId,
      targetType: 'file',
      targetId: fileNow.id,
      actorId: user.id,
      classification: fileNow.classification,
      capturedAt: now.toISOString(),
    };
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: input.actorIp,
      action: 'file.version_restored',
      targetType: 'file',
      targetId: fileNow.id,
      status: 'allowed',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        sourceVersionId: sourceNow.version_id,
        previousCurrentVersionId,
        restoredVersionId,
        restoredVersionNum,
        contentSha256: sourceNow.content_sha256,
        sha256Verified: true,
        reason: input.reason ?? null,
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId,
        eventType: 'file.version_restored',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: user.id,
          fileId: fileNow.id,
          sourceVersionId: sourceNow.version_id,
          previousCurrentVersionId,
          restoredVersionId,
          sha256Verified: true,
          status: 'allowed',
        },
      },
      deps.boss,
      { capacityPolicy: deps.auditCapacityPolicy }
    );

    return {
      ok: true,
      fileId: fileNow.id,
      sourceVersionId: sourceNow.version_id,
      previousCurrentVersionId,
      restoredVersionId,
      restoredVersionNum,
      sha256Verified: true,
      contentSha256: sourceNow.content_sha256,
      retention,
    };
  });
}

export async function hasTrashedTrashRestoreGrantInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  target: { targetType: 'file' | 'folder'; targetId: string; folderId: string | null },
  asOf?: Date
): Promise<boolean> {
  if (target.targetType === 'file') {
    const directFile = await sql<{ allowed: boolean }>`
      SELECT EXISTS (
        SELECT 1
          FROM permissions p
         WHERE p.tenant_id = ${tenantId}
           AND p.target_type = 'file'
           AND p.target_id = ${target.targetId}
           AND p.role IN ('owner', 'co_owner', 'editor')
           AND ${permissionNotExpiredSql('p', asOf)}
           AND (
             (p.grantee_type = 'user' AND p.grantee_id = ${userId})
             OR (
               p.grantee_type = 'group'
               AND EXISTS (
                 SELECT 1
                   FROM group_members gm
                  WHERE gm.tenant_id = p.tenant_id
                    AND gm.group_id = p.grantee_id
                    AND gm.user_id = ${userId}
               )
             )
           )
      ) AS allowed
    `.execute(tx);
    if (directFile.rows[0]?.allowed) {
      return true;
    }
  }
  const lookupFolderId = target.targetType === 'folder' ? target.targetId : target.folderId;
  if (!lookupFolderId) return false;
  const res = await sql<{ allowed: boolean }>`
    SELECT EXISTS (
      SELECT 1
        FROM folder_closures fc
        JOIN permissions p
          ON p.tenant_id = fc.tenant_id
         AND p.target_type = 'folder'
         AND p.target_id = fc.ancestor_id
       WHERE fc.tenant_id = ${tenantId}
         AND fc.descendant_id = ${lookupFolderId}
         AND p.role IN ('owner', 'co_owner', 'editor')
         AND ${permissionNotExpiredSql('p', asOf)}
         AND (
           (p.grantee_type = 'user' AND p.grantee_id = ${userId})
           OR (
             p.grantee_type = 'group'
             AND EXISTS (
               SELECT 1
                 FROM group_members gm
                WHERE gm.tenant_id = fc.tenant_id
                  AND gm.group_id = p.grantee_id
                  AND gm.user_id = ${userId}
             )
           )
         )
    ) AS allowed
  `.execute(tx);
  return Boolean(res.rows[0]?.allowed);
}

async function hasDeletedStrictAncestorInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string | null,
  includeSelf: boolean
): Promise<boolean> {
  if (!folderId) return false;
  const minDepth = includeSelf ? 0 : 1;
  const res = await sql<{ id: string }>`
    SELECT f.id
      FROM folder_closures fc
      JOIN folders f
        ON f.tenant_id = fc.tenant_id
       AND f.id = fc.ancestor_id
     WHERE fc.tenant_id = ${tenantId}
       AND fc.descendant_id = ${folderId}
       AND fc.depth >= ${minDepth}
       AND f.deleted_at IS NOT NULL
     LIMIT 1
  `.execute(tx);
  return Boolean(res.rows[0]);
}

export async function previewTrashRestore(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    targetType: 'file' | 'folder';
    targetId: string;
    destinationFolderId?: string | null;
  },
  opts?: { now?: Date }
) {
  assertNoApiToken(caller, 'trash restore preview');
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const now = opts?.now ?? (await readDbClockTimestampInTx(tx));
    const { user } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id);
    const isAdmin = isTenantAdmin(user);

    if (input.targetType === 'file') {
      const fileRow = await tx
        .selectFrom('files')
        .select(['id', 'name', 'folder_id', 'deleted_at', 'classification', 'upload_state'])
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', input.targetId)
        .executeTakeFirst();
      if (!fileRow) {
        throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
      }
      const allowed =
        isAdmin ||
        (await hasTrashedTrashRestoreGrantInTx(
          tx,
          user.tenantId,
          user.id,
          {
            targetType: 'file',
            targetId: fileRow.id,
            folderId: fileRow.folder_id,
          },
          now
        ));
      if (!allowed) {
        // Return 404 before checking trash state to avoid existence oracles (`SEC-01`).
        throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
      }
      if (
        input.destinationFolderId !== undefined &&
        input.destinationFolderId !== fileRow.folder_id
      ) {
        throw new OltpDomainError(
          'INVALID_REQUEST',
          400,
          'Cross-folder destinationFolderId is not permitted for trash restore preview'
        );
      }
      if (fileRow.deleted_at === null || fileRow.upload_state !== 'active') {
        throw new OltpDomainError('NOT_IN_TRASH', 409, 'File is not in trash');
      }
      const destFolderId = fileRow.folder_id;
      const parentDeleted = destFolderId
        ? await hasDeletedStrictAncestorInTx(tx, user.tenantId, destFolderId, true)
        : false;
      const conflictRow =
        !parentDeleted && destFolderId
          ? await tx
              .selectFrom('files')
              .select('id')
              .where('tenant_id', '=', user.tenantId)
              .where('folder_id', '=', destFolderId)
              .where(sql<boolean>`lower(name) = lower(${fileRow.name})`)
              .where('deleted_at', 'is', null)
              .where('upload_state', '=', 'active')
              .executeTakeFirst()
          : undefined;
      const targetScope =
        !parentDeleted && destFolderId
          ? await loadFolderAccessScopeSummaryInTx(tx, user.tenantId, destFolderId, {
              fileId: fileRow.id,
              now,
            })
          : null;
      const expandsSharingScope = await computeExpandsSharingScopeInTx(
        tx,
        user.tenantId,
        destFolderId,
        fileRow.deleted_at,
        fileRow.id,
        { now }
      );
      return {
        targetType: 'file' as const,
        targetId: fileRow.id,
        name: fileRow.name,
        originFolderId: fileRow.folder_id,
        destinationFolderId: destFolderId,
        parentDeleted,
        hasSameNameConflict: Boolean(conflictRow),
        targetScope,
        expandsSharingScope,
      };
    }

    const folderRow = await tx
      .selectFrom('folders')
      .select(['id', 'name', 'parent_id', 'deleted_at'])
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', input.targetId)
      .executeTakeFirst();
    if (!folderRow) {
      throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
    }
    const allowed =
      isAdmin ||
      (await hasTrashedTrashRestoreGrantInTx(
        tx,
        user.tenantId,
        user.id,
        {
          targetType: 'folder',
          targetId: folderRow.id,
          folderId: folderRow.id,
        },
        now
      ));
    if (!allowed) {
      throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
    }
    if (
      input.destinationFolderId !== undefined &&
      input.destinationFolderId !== folderRow.parent_id
    ) {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        'Cross-folder destinationFolderId is not permitted for trash restore preview'
      );
    }
    if (folderRow.deleted_at === null) {
      throw new OltpDomainError('NOT_IN_TRASH', 409, 'Folder is not in trash');
    }
    const destParentId = folderRow.parent_id;
    const parentDeleted = destParentId
      ? await hasDeletedStrictAncestorInTx(tx, user.tenantId, destParentId, true)
      : false;
    const targetScope =
      destParentId && !parentDeleted
        ? await loadFolderAccessScopeSummaryInTx(tx, user.tenantId, destParentId, {
            includeSubtreeShares: true,
            now,
          })
        : null;
    const conflictFolder = !parentDeleted
      ? await tx
          .selectFrom('folders')
          .select('id')
          .where('tenant_id', '=', user.tenantId)
          .where((eb) =>
            destParentId ? eb('parent_id', '=', destParentId) : eb('parent_id', 'is', null)
          )
          .where(sql<boolean>`lower(name) = lower(${folderRow.name})`)
          .where('deleted_at', 'is', null)
          .executeTakeFirst()
      : undefined;
    const expandsSharingScope = await computeExpandsSharingScopeInTx(
      tx,
      user.tenantId,
      folderRow.id,
      folderRow.deleted_at,
      undefined,
      { includeSubtree: true, now }
    );
    return {
      targetType: 'folder' as const,
      targetId: folderRow.id,
      name: folderRow.name,
      originParentId: folderRow.parent_id,
      destinationFolderId: destParentId,
      parentDeleted,
      hasSameNameConflict: Boolean(conflictFolder),
      targetScope,
      expandsSharingScope,
    };
  });
}

export async function restoreFromTrash(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    targetType: 'file' | 'folder';
    targetId: string;
    conflictStrategy?: 'fail' | 'rename';
    reason?: string;
    actorIp?: string;
    correlationId?: string;
  },
  deps?: VersionRetentionDeps
): Promise<{
  targetType: 'file' | 'folder';
  targetId: string;
  restoredName: string;
  folderId: string | null;
  expandsSharingScope: boolean;
}> {
  assertNoApiToken(caller, 'trash restore');
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    // Acquire hierarchy lock BEFORE locking `users FOR SHARE` to match ACL update lock ordering.
    await lockTenantFolderHierarchy(tx, caller.tenantId);
    const { user } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id, {
      lockUser: true,
    });
    const isAdmin = isTenantAdmin(user);

    if (input.targetType === 'file') {
      const fileRow = await tx
        .selectFrom('files')
        .select([
          'id',
          'name',
          'folder_id',
          'deleted_at',
          'classification',
          'upload_state',
          'version',
          'current_version_id',
          'created_at',
        ])
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', input.targetId)
        .forUpdate()
        .executeTakeFirst();
      if (!fileRow) {
        throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
      }
      const now = deps?.now ?? (await readDbClockTimestampInTx(tx));
      const allowed =
        isAdmin ||
        (await hasTrashedTrashRestoreGrantInTx(
          tx,
          user.tenantId,
          user.id,
          {
            targetType: 'file',
            targetId: fileRow.id,
            folderId: fileRow.folder_id,
          },
          now
        ));
      if (!allowed) {
        throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
      }
      if (fileRow.deleted_at === null || fileRow.upload_state !== 'active') {
        throw new OltpDomainError('NOT_IN_TRASH', 409, 'File is not in trash');
      }
      if (!isAdmin && (await isFileQuarantinedInTx(tx, user.tenantId, fileRow.id))) {
        throw new OltpDomainError(
          'FILE_QUARANTINED',
          403,
          'Quarantined files cannot be restored by non-administrators'
        );
      }

      if (await hasDeletedStrictAncestorInTx(tx, user.tenantId, fileRow.folder_id, true)) {
        throw new OltpDomainError(
          'PARENT_FOLDER_DELETED',
          409,
          'Restore the deleted parent folder before restoring this file'
        );
      }

      let restoredName = fileRow.name;
      const conflict = fileRow.folder_id
        ? await tx
            .selectFrom('files')
            .select('id')
            .where('tenant_id', '=', user.tenantId)
            .where('folder_id', '=', fileRow.folder_id)
            .where(sql<boolean>`lower(name) = lower(${restoredName})`)
            .where('deleted_at', 'is', null)
            .where('upload_state', '=', 'active')
            .executeTakeFirst()
        : undefined;
      if (conflict) {
        if ((input.conflictStrategy ?? 'fail') === 'rename') {
          restoredName = buildConflictRenamedFileName(fileRow.name);
        } else {
          throw new OltpDomainError(
            'NAME_CONFLICT',
            409,
            'An active file with the same name already exists in the destination folder'
          );
        }
      }

      await assertAuditCapacityAvailable(tx, user.tenantId, deps?.auditCapacityPolicy, 'retraced');

      // Enforce parent folder classification floor on restore (H-7).
      const parentFloor = await computeAncestorClassificationFloorInTx(
        tx,
        user.tenantId,
        fileRow.folder_id
      );
      const nextClassification = pickStricterClassification(fileRow.classification, parentFloor);
      if (nextClassification !== fileRow.classification) {
        // Guard against detaching an active classification-scoped dynamic retention policy when
        // restoring into a folder whose classification floor escalated while the file was trashed.
        const detachedRetention = await checkDetachedClassificationRetentionInTx(
          tx,
          user.tenantId,
          {
            fromClassification: fileRow.classification,
            toClassification: nextClassification,
            createdAt: fileRow.created_at,
            fileId: fileRow.id,
            now,
          }
        );
        if (detachedRetention.blocked) {
          throw new OltpDomainError(
            'RETENTION_POLICY_ACTIVE',
            423,
            formatPurgeProtectionMessage(detachedRetention)
          );
        }
      }
      const dotIdx = restoredName.lastIndexOf('.');
      const nextExtension = dotIdx > 0 && dotIdx < restoredName.length - 1
        ? restoredName.slice(dotIdx + 1).toLowerCase()
        : null;

      // Auto-repair missing `file_objects` row for `files.version` caused by legacy soft-deletes (H-4).
      let currentObj = await tx
        .selectFrom('file_objects')
        .select(['version_id'])
        .where('tenant_id', '=', user.tenantId)
        .where('file_id', '=', fileRow.id)
        .where('file_version', '=', String(fileRow.version))
        .executeTakeFirst();
      if (!currentObj) {
        const latestObj = await tx
          .selectFrom('file_objects')
          .select([
            'version_id',
            'object_key',
            'content_sha256',
            'blob_sha256',
            'size_bytes',
            'mime_type',
          ])
          .where('tenant_id', '=', user.tenantId)
          .where('file_id', '=', fileRow.id)
          .orderBy('file_version', 'desc')
          .executeTakeFirst();
        if (latestObj) {
          const repairedVersionId = crypto.randomUUID();
          await tx
            .insertInto('file_objects')
            .values({
              tenant_id: user.tenantId,
              file_id: fileRow.id,
              file_version: String(fileRow.version),
              version_id: repairedVersionId,
              mime_type: latestObj.mime_type,
              object_key: latestObj.object_key,
              content_sha256: latestObj.content_sha256,
              blob_sha256: latestObj.blob_sha256,
              size_bytes: latestObj.size_bytes,
              created_by: user.id,
              created_at: now,
            })
            .onConflict((oc) =>
              oc.columns(['tenant_id', 'file_id', 'file_version']).doNothing()
            )
            .execute();
          await carryForwardOrSnapshotVersionRetentionInTx(tx, {
            tenantId: user.tenantId,
            fileId: fileRow.id,
            sourceVersionId: latestObj.version_id,
            targetVersionId: repairedVersionId,
            targetFileVersion: String(fileRow.version),
            folderId: fileRow.folder_id,
            classification: nextClassification,
            anchoredAt: now,
          });
          currentObj = { version_id: repairedVersionId };
        }
      }

      const expandsSharingScope = await computeExpandsSharingScopeInTx(
        tx,
        user.tenantId,
        fileRow.folder_id,
        fileRow.deleted_at,
        fileRow.id,
        { now }
      );

      await tx
        .updateTable('files')
        .set({
          deleted_at: null,
          name: restoredName,
          ...(nextExtension !== null ? { extension: nextExtension } : {}),
          classification: nextClassification,
          ...(currentObj ? { current_version_id: currentObj.version_id } : {}),
          updated_by: user.id,
          updated_at: now,
        })
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', fileRow.id)
        .execute();

      await lockTenantSyncFeed(tx, user.tenantId);
      await tx
        .insertInto('sync_changes')
        .values({
          tenant_id: user.tenantId,
          entity_type: 'file',
          entity_id: fileRow.id,
          folder_id: fileRow.folder_id,
          action: 'file.restore',
          payload_json: { restoredName, expandsSharingScope },
        })
        .execute();

      const operationId = crypto.randomUUID();
      const scopeSnapshot = {
        tenantId: user.tenantId,
        targetType: 'file',
        targetId: fileRow.id,
        actorId: user.id,
        classification: nextClassification,
        capturedAt: now.toISOString(),
      };
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        operationId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: input.actorIp,
        action: 'trash.restore',
        targetType: 'file',
        targetId: fileRow.id,
        status: 'allowed',
        scopeSnapshot,
        correlationId: input.correlationId ?? null,
        metadata: {
          targetType: 'file',
          restoredName,
          folderId: fileRow.folder_id,
          reason: input.reason ?? null,
          expandsSharingScope,
        },
      });
      await enqueueOutboxEvent(
        tx,
        {
          tenantId: user.tenantId,
          operationId,
          eventType: 'trash.restored',
          sink: 'retraced',
          scopeSnapshot,
          payload: {
            actorId: user.id,
            targetType: 'file',
            targetId: fileRow.id,
            expandsSharingScope,
            status: 'allowed',
          },
        },
        deps?.boss,
        { capacityPolicy: deps?.auditCapacityPolicy }
      );

      return {
        targetType: 'file',
        targetId: fileRow.id,
        restoredName,
        folderId: fileRow.folder_id,
        expandsSharingScope,
      };
    }

    const folderRow = await tx
      .selectFrom('folders')
      .select(['id', 'name', 'parent_id', 'deleted_at', 'classification', 'created_at'])
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', input.targetId)
      .forUpdate()
      .executeTakeFirst();
    if (!folderRow) {
      throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
    }
    const now = deps?.now ?? (await readDbClockTimestampInTx(tx));
    const allowed =
      isAdmin ||
      (await hasTrashedTrashRestoreGrantInTx(
        tx,
        user.tenantId,
        user.id,
        {
          targetType: 'folder',
          targetId: folderRow.id,
          folderId: folderRow.id,
        },
        now
      ));
    if (!allowed) {
      throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
    }
    if (folderRow.deleted_at === null) {
      throw new OltpDomainError('NOT_IN_TRASH', 409, 'Folder is not in trash');
    }
    if (folderRow.parent_id && (await hasDeletedStrictAncestorInTx(tx, user.tenantId, folderRow.parent_id, true))) {
      throw new OltpDomainError(
        'PARENT_FOLDER_DELETED',
        409,
        'Restore the deleted parent folder before restoring this folder'
      );
    }

    let restoredName = folderRow.name;
    const conflict = await tx
      .selectFrom('folders')
      .select('id')
      .where('tenant_id', '=', user.tenantId)
      .where((eb) =>
        folderRow.parent_id ? eb('parent_id', '=', folderRow.parent_id) : eb('parent_id', 'is', null)
      )
      .where(sql<boolean>`lower(name) = lower(${restoredName})`)
      .where('deleted_at', 'is', null)
      .executeTakeFirst();
    if (conflict) {
      if ((input.conflictStrategy ?? 'fail') === 'rename') {
        const suffix = ` (restored-${crypto.randomUUID().slice(0, 6)})`;
        restoredName = `${folderRow.name.slice(0, Math.max(1, 255 - suffix.length))}${suffix}`;
      } else {
        throw new OltpDomainError(
          'NAME_CONFLICT',
          409,
          'An active folder with the same name already exists in the destination'
        );
      }
    }

    await assertAuditCapacityAvailable(tx, user.tenantId, deps?.auditCapacityPolicy, 'retraced');

    const parentFloor = await computeAncestorClassificationFloorInTx(
      tx,
      user.tenantId,
      folderRow.parent_id
    );
    const nextClassification = pickStricterClassification(folderRow.classification, parentFloor);
    if (nextClassification !== folderRow.classification) {
      const detachedFolderRetention = await checkDetachedClassificationRetentionInTx(
        tx,
        user.tenantId,
        {
          fromClassification: folderRow.classification,
          toClassification: nextClassification,
          createdAt: folderRow.created_at,
          now,
        }
      );
      if (detachedFolderRetention.blocked) {
        throw new OltpDomainError(
          'RETENTION_POLICY_ACTIVE',
          423,
          formatPurgeProtectionMessage(detachedFolderRetention)
        );
      }
    }
    const expandsSharingScope = await computeExpandsSharingScopeInTx(
      tx,
      user.tenantId,
      folderRow.id,
      folderRow.deleted_at,
      undefined,
      { includeSubtree: true, now }
    );

    try {
      await tx
        .updateTable('folders')
        .set({
          deleted_at: null,
          name: restoredName,
          classification: nextClassification,
          updated_at: now,
        })
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', folderRow.id)
        .execute();
    } catch (err) {
      if (isPgErrorCode(err, '23505')) {
        throw new OltpDomainError(
          'NAME_CONFLICT',
          409,
          'An active folder with the same name already exists in the destination'
        );
      }
      throw err;
    }

    // Bump tenant authz_epoch so cached folder trees/cursors refresh cleanly.
    await tx
      .updateTable('tenants')
      .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
      .where('id', '=', user.tenantId)
      .execute();

    await lockTenantSyncFeed(tx, user.tenantId);
    await tx
      .insertInto('sync_changes')
      .values({
        tenant_id: user.tenantId,
        entity_type: 'folder',
        entity_id: folderRow.id,
        folder_id: folderRow.parent_id,
        action: 'folder.restore',
        payload_json: { restoredName, expandsSharingScope },
      })
      .execute();

    const operationId = crypto.randomUUID();
    const scopeSnapshot = {
      tenantId: user.tenantId,
      targetType: 'folder',
      targetId: folderRow.id,
      actorId: user.id,
      classification: nextClassification,
      capturedAt: now.toISOString(),
    };
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: input.actorIp,
      action: 'trash.restore',
      targetType: 'folder',
      targetId: folderRow.id,
      status: 'allowed',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        targetType: 'folder',
        restoredName,
        parentId: folderRow.parent_id,
        reason: input.reason ?? null,
        expandsSharingScope,
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId,
        eventType: 'trash.restored',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: user.id,
          targetType: 'folder',
          targetId: folderRow.id,
          expandsSharingScope,
          status: 'allowed',
        },
      },
      deps?.boss,
      { capacityPolicy: deps?.auditCapacityPolicy }
    );

    return {
      targetType: 'folder',
      targetId: folderRow.id,
      restoredName,
      folderId: folderRow.parent_id,
      expandsSharingScope,
    };
  });
}

export async function pruneOldFileVersions(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    fileId: string;
    versionIds?: string[];
    keepLatest?: number;
    dryRun?: boolean;
    actorIp?: string;
    correlationId?: string;
  },
  deps?: VersionRetentionDeps
): Promise<{
  fileId: string;
  dryRun: boolean;
  prunedVersionIds: string[];
  skipped: Array<{ versionId: string; reason: string; retainUntil?: string }>;
  prunedCount: number;
  skippedCount: number;
}> {
  assertNoApiToken(caller, 'version prune');
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    // Acquire hierarchy lock BEFORE locking `users FOR SHARE` to match ACL update lock ordering.
    await lockTenantFolderHierarchy(tx, caller.tenantId);
    const { user } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id, {
      lockUser: true,
    });
    const fileRow = await tx
      .selectFrom('files')
      .select([
        'id',
        'folder_id',
        'version',
        'current_version_id',
        'deleted_at',
        'classification',
        'upload_state',
      ])
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', input.fileId)
      .forUpdate()
      .executeTakeFirst();
    if (!fileRow || fileRow.upload_state !== 'active') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }

    const now = deps?.now ?? (await readDbClockTimestampInTx(tx));
    const access = await resolveTargetAccess(tx, user, 'file', fileRow.id, { asOf: now });
    const isAdmin = isTenantAdmin(user);
    const isTrashed = fileRow.deleted_at !== null || (access?.deletedAt ?? null) !== null;
    const hasFolderTrashPurge =
      isTrashed && !isAdmin && fileRow.folder_id !== null
        ? await hasTrashedFolderPurgeGrantInTx(tx, user.tenantId, user.id, fileRow.folder_id, now)
        : false;
    const hasVisibility = isAdmin || access?.accessMode === 'full' || hasFolderTrashPurge;
    if (!hasVisibility) {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }

    const canPurge =
      isAdmin ||
      (access?.accessMode === 'full' && can(access.capabilities, 'trash.purge')) ||
      hasFolderTrashPurge;
    if (!canPurge) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: trash.purge capability required');
    }

    if (!isAdmin && (await isFileQuarantinedInTx(tx, user.tenantId, fileRow.id))) {
      throw new OltpDomainError(
        'FILE_QUARANTINED',
        403,
        'Quarantined file versions can only be pruned by a tenant administrator'
      );
    }

    if (!input.dryRun) {
      await assertAuditCapacityAvailable(tx, user.tenantId, deps?.auditCapacityPolicy, 'retraced');
    }

    const versions = await tx
      .selectFrom('file_objects')
      .select(['version_id', 'file_version', 'object_key', 'blob_sha256', 'content_sha256', 'size_bytes'])
      .where('tenant_id', '=', user.tenantId)
      .where('file_id', '=', fileRow.id)
      .orderBy('file_version', 'desc')
      .execute();

    const keepLatest = Math.max(1, input.keepLatest ?? 1);
    const explicitSet =
      input.versionIds !== undefined ? new Set(input.versionIds) : null;

    const prunedVersionIds: string[] = [];
    const skipped: Array<{ versionId: string; reason: string; retainUntil?: string }> = [];
    const dereferencedBlobSha256s: string[] = [];
    let legacyTombstonesCreated = 0;

    for (let i = 0; i < versions.length; i += 1) {
      const ver = versions[i]!;
      if (explicitSet && !explicitSet.has(ver.version_id)) {
        continue;
      }
      if (
        String(ver.file_version) === String(fileRow.version) ||
        ver.version_id === fileRow.current_version_id ||
        (!explicitSet && i < keepLatest)
      ) {
        skipped.push({ versionId: ver.version_id, reason: 'current_or_retained_latest' });
        continue;
      }

      const protection = await checkVersionPurgeProtectionInTx(
        tx,
        user.tenantId,
        fileRow.id,
        ver.version_id,
        { now }
      );
      if (protection.blocked) {
        skipped.push({
          versionId: ver.version_id,
          reason: protection.reason ?? 'protected',
          ...(protection.retainUntil ? { retainUntil: protection.retainUntil } : {}),
        });
        continue;
      }

      if (!input.dryRun) {
        await tx
          .deleteFrom('file_objects')
          .where('tenant_id', '=', user.tenantId)
          .where('file_id', '=', fileRow.id)
          .where('version_id', '=', ver.version_id)
          .execute();
        if (ver.blob_sha256 !== null) {
          dereferencedBlobSha256s.push(ver.blob_sha256);
        } else {
          const stillUsed = await tx
            .selectFrom('file_objects')
            .select('object_key')
            .where('tenant_id', '=', user.tenantId)
            .where('blob_sha256', 'is', null)
            .where('object_key', '=', ver.object_key)
            .executeTakeFirst();
          if (!stillUsed) {
            await tx
              .insertInto('storage_blob_deletions')
              .values({
                id: crypto.randomUUID(),
                tenant_id: user.tenantId,
                store_kind: 'sync',
                sha256: /^[0-9a-f]{64}$/.test(ver.content_sha256.toLowerCase())
                  ? ver.content_sha256.toLowerCase()
                  : '0'.repeat(64),
                object_key: ver.object_key,
                size_bytes: String(ver.size_bytes),
                status: 'pending',
                attempts: 0,
                lease_token: null,
                lease_expires_at: null,
                last_error: null,
                deleted_at: null,
              })
              .onConflict((oc) => oc.column('object_key').doNothing())
              .execute();
            legacyTombstonesCreated += 1;
          }
        }
      }
      prunedVersionIds.push(ver.version_id);
    }

    if (!input.dryRun && deps?.boss) {
      let casEligibleCount = 0;
      if (dereferencedBlobSha256s.length > 0) {
        const eligibleNow = await tx
          .selectFrom('storage_blobs')
          .select('sha256')
          .where('tenant_id', '=', user.tenantId)
          .where('sha256', 'in', [...new Set(dereferencedBlobSha256s)])
          .where('ref_count', '=', '0')
          .execute();
        casEligibleCount = eligibleNow.length;
      }
      if (casEligibleCount > 0 || legacyTombstonesCreated > 0) {
        let startAfter = 0;
        if (legacyTombstonesCreated === 0) {
          const policy = await tx
            .selectFrom('tenant_policies')
            .select('cas_gc_grace_seconds')
            .where('tenant_id', '=', user.tenantId)
            .executeTakeFirst();
          startAfter = Math.max(0, policy?.cas_gc_grace_seconds ?? DEFAULT_CAS_GC_GRACE_SECONDS);
        }
        await deps.boss.send(
          OLTP_CAS_GC_QUEUE,
          { tenantId: user.tenantId },
          {
            db: kyselyTxAsBossDb(tx),
            startAfter,
            singletonKey: `cas-gc:${user.tenantId}`,
            retryLimit: 3,
            expireInSeconds: 120,
          }
        );
      }
    }

    if (!input.dryRun && (prunedVersionIds.length > 0 || skipped.length > 0)) {
      const operationId = crypto.randomUUID();
      const scopeSnapshot = {
        tenantId: user.tenantId,
        targetType: 'file',
        targetId: fileRow.id,
        actorId: user.id,
        classification: fileRow.classification,
        capturedAt: now.toISOString(),
      };
      const isBlockedOnly = prunedVersionIds.length === 0;
      const action = isBlockedOnly ? 'file.prune_blocked' : 'file.versions_pruned';
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        operationId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: input.actorIp,
        action,
        targetType: 'file',
        targetId: fileRow.id,
        status: isBlockedOnly ? 'blocked' : 'allowed',
        scopeSnapshot,
        correlationId: input.correlationId ?? null,
        metadata: {
          prunedCount: prunedVersionIds.length,
          skippedCount: skipped.length,
        },
      });
      await enqueueOutboxEvent(
        tx,
        {
          tenantId: user.tenantId,
          operationId,
          eventType: action,
          sink: 'retraced',
          scopeSnapshot,
          payload: {
            actorId: user.id,
            fileId: fileRow.id,
            prunedCount: prunedVersionIds.length,
            skippedCount: skipped.length,
            status: isBlockedOnly ? 'blocked' : 'allowed',
          },
        },
        deps?.boss,
        { capacityPolicy: deps?.auditCapacityPolicy }
      );
    }

    return {
      fileId: fileRow.id,
      dryRun: Boolean(input.dryRun),
      prunedVersionIds,
      skipped,
      prunedCount: prunedVersionIds.length,
      skippedCount: skipped.length,
    };
  });
}

export async function getPurgeJob(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  jobId: string
): Promise<PurgeJobDto> {
  assertNoApiToken(caller, 'purge job read');
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id);
    if (!isTenantAdmin(user)) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Tenant administrator role required');
    }
    const row = await tx
      .selectFrom('purge_jobs')
      .selectAll()
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', jobId)
      .executeTakeFirst();
    if (!row) {
      throw new OltpDomainError('PURGE_JOB_NOT_FOUND', 404, 'Purge job not found');
    }
    return toPurgeJobDto(row);
  });
}

export async function executeBulkOrFolderPurge(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    operationId: string;
    jobKind: 'folder_purge' | 'bulk_purge' | 'scheduled_trash_purge';
    targetFolderId?: string;
    fileIds?: string[];
    dryRun?: boolean;
    enforceTrashExpiry?: boolean;
    requireTenantAdmin?: boolean;
    maxItemsPerPass?: number;
    actorIp?: string;
    correlationId?: string;
  },
  deps?: VersionRetentionDeps
): Promise<PurgeJobDto> {
  assertNoApiToken(caller, 'bulk/folder purge');
  const opId = input.operationId.trim();
  if (!opId || opId.length > 128) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'operationId must be 1..128 characters');
  }
  const dryRun = Boolean(input.dryRun);
  const maxItemsPerPass =
    input.maxItemsPerPass && input.maxItemsPerPass > 0
      ? Math.min(input.maxItemsPerPass, 500)
      : 500;

  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    // Acquire hierarchy lock BEFORE locking `users FOR SHARE` to match ACL update lock ordering.
    await lockTenantFolderHierarchy(tx, caller.tenantId);
    const { user } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id, {
      lockUser: true,
    });
    const now = deps?.now ?? (await readDbClockTimestampInTx(tx));
    const isAdmin = isTenantAdmin(user);
    if ((input.jobKind === 'scheduled_trash_purge' || input.requireTenantAdmin) && !isAdmin) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Tenant administrator role required');
    }

    const normalizedInputFileIds = [
      ...new Set((input.fileIds ?? []).map((id) => id.trim()).filter(Boolean)),
    ].sort();
    const requestPayloadHash = computePurgePayloadHash({
      jobKind: input.jobKind,
      targetFolderId: input.targetFolderId ?? null,
      fileIds: normalizedInputFileIds,
    });

    if (input.jobKind === 'folder_purge' && !input.targetFolderId) {
      throw new OltpDomainError('INVALID_REQUEST', 400, 'targetFolderId is required');
    }

    // `dryRun: true` NEVER persists to `purge_jobs` (prevents blocking subsequent real runs, C-5).
    // Check persisted idempotency record BEFORE requiring a purged folder to still exist so
    // completed `folder_purge` replays return the saved outcome instead of 404.
    const existingJob = !dryRun
      ? await tx
          .selectFrom('purge_jobs')
          .selectAll()
          .where('tenant_id', '=', user.tenantId)
          .where('operation_id', '=', opId)
          .forUpdate()
          .executeTakeFirst()
      : undefined;

    if (existingJob) {
      if (!isAdmin && existingJob.requested_by !== user.id) {
        throw new OltpDomainError(
          'IDEMPOTENCY_CONFLICT',
          409,
          'operationId is already in use by another principal'
        );
      }
      const storedSummary =
        existingJob.result_summary_json &&
        typeof existingJob.result_summary_json === 'object' &&
        !Array.isArray(existingJob.result_summary_json)
          ? (existingJob.result_summary_json as Record<string, unknown>)
          : {};
      if (
        existingJob.job_kind !== input.jobKind ||
        existingJob.dry_run !== false ||
        (typeof storedSummary.payloadHash === 'string' &&
          storedSummary.payloadHash !== requestPayloadHash)
      ) {
        throw new OltpDomainError(
          'IDEMPOTENCY_CONFLICT',
          409,
          'operationId was already used with different purge parameters'
        );
      }
      if (existingJob.status === 'completed') {
        return toPurgeJobDto(existingJob);
      }
    }

    const shouldEnforceTrashExpiry =
      input.jobKind === 'scheduled_trash_purge' || Boolean(input.enforceTrashExpiry);
    const effectiveTrashCutoff = shouldEnforceTrashExpiry
      ? new Date(
          now.getTime() - (await loadTrashRetentionDaysInTx(tx, user.tenantId)) * 86_400_000
        )
      : null;

    // Shared helper so post-lock and pre-delete folder purge checks stay identical
    // without duplicating unreachable C-12d AST mutation targets (`R9-P1-01`).
    const assertFolderPurgeAccessInTx = async (
      folderId: string,
      asOf: Date
    ): Promise<void> => {
      const access = await resolveTargetAccess(tx, user, 'folder', folderId, {
        asOf,
      });
      const isTrashed =
        folderRowForPurge!.deleted_at !== null || (access?.deletedAt ?? null) !== null;
      const hasFolderTrashPurge =
        isTrashed && !isAdmin
          ? await hasTrashedFolderPurgeGrantInTx(
              tx,
              user.tenantId,
              user.id,
              folderId,
              asOf
            )
          : false;
      const hasVisibility = isAdmin || access?.accessMode === 'full' || hasFolderTrashPurge;
      if (!hasVisibility) {
        throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
      }
      const canPurgeFolder =
        isAdmin ||
        (access?.accessMode === 'full' && can(access.capabilities, 'trash.purge')) ||
        hasFolderTrashPurge;
      if (!canPurgeFolder) {
        throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: trash.purge capability required');
      }
      if (!isTrashed) {
        throw new OltpDomainError(
          'FOLDER_NOT_IN_TRASH',
          409,
          'Folder must be moved to trash before permanent purge'
        );
      }
    };

    // Authorize `folder_purge` BEFORE checking `deleted_at` or reading `subFiles` (C-1).
    let folderRowForPurge: { id: string; classification: ClassificationLabel; deleted_at: Date | null } | undefined;
    if (input.jobKind === 'folder_purge') {
      folderRowForPurge = await tx
        .selectFrom('folders')
        .select(['id', 'classification', 'deleted_at'])
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', input.targetFolderId!)
        .forUpdate()
        .executeTakeFirst();
      if (!folderRowForPurge) {
        throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
      }
      const folderAuthzNow = deps?.now ?? (await readDbClockTimestampInTx(tx));
      await assertFolderPurgeAccessInTx(folderRowForPurge.id, folderAuthzNow);
      if (effectiveTrashCutoff !== null) {
        const folderExpiredRes = await sql<{ id: string }>`
          SELECT f.id
            FROM folders f
           WHERE f.tenant_id = ${user.tenantId}
             AND f.id = ${folderRowForPurge.id}
             AND (
               (f.deleted_at IS NOT NULL AND f.deleted_at <= ${effectiveTrashCutoff})
               OR (
                 f.deleted_at IS NULL
                 AND EXISTS (
                   SELECT 1
                     FROM folder_closures fc
                     JOIN folders anc
                       ON anc.tenant_id = fc.tenant_id
                      AND anc.id = fc.ancestor_id
                    WHERE fc.tenant_id = f.tenant_id
                      AND fc.descendant_id = f.id
                      AND anc.deleted_at IS NOT NULL
                      AND anc.deleted_at <= ${effectiveTrashCutoff}
                 )
               )
             )
        `.execute(tx);
        if (!folderExpiredRes.rows[0]) {
          throw new OltpDomainError(
            'FOLDER_NOT_EXPIRED',
            409,
            'Folder trash retention period has not elapsed'
          );
        }
      }
    }

    let targetFileIds: string[];
    let targetFolderId: string | null = input.targetFolderId ?? null;
    if (existingJob) {
      targetFileIds = Array.isArray(existingJob.target_ids_json)
        ? existingJob.target_ids_json.filter((v): v is string => typeof v === 'string')
        : [];
      targetFolderId = existingJob.target_folder_id;
    } else if (input.jobKind === 'folder_purge' && folderRowForPurge) {
      const subFiles = await sql<{ id: string }>`
        SELECT fl.id
          FROM folder_closures fc
          JOIN files fl
            ON fl.tenant_id = fc.tenant_id
           AND fl.folder_id = fc.descendant_id
         WHERE fc.tenant_id = ${user.tenantId}
           AND fc.ancestor_id = ${folderRowForPurge.id}
         ORDER BY fl.id ASC
      `.execute(tx);
      targetFileIds = subFiles.rows.map((r) => r.id);
    } else {
      targetFileIds = normalizedInputFileIds;
    }

    const processedSet = new Set<string>(
      existingJob && Array.isArray(existingJob.processed_item_ids)
        ? existingJob.processed_item_ids.filter((v): v is string => typeof v === 'string')
        : []
    );
    let purgedCount = existingJob?.purged_count ?? 0;
    let skippedCount = existingJob?.skipped_count ?? 0;
    let rejectedCount = existingJob?.rejected_count ?? 0;

    const prevSummary =
      existingJob?.result_summary_json &&
      typeof existingJob.result_summary_json === 'object' &&
      !Array.isArray(existingJob.result_summary_json)
        ? (existingJob.result_summary_json as Record<string, unknown>)
        : {};
    const skippedReasons = Array.isArray(prevSummary.skippedReasons)
      ? [...(prevSummary.skippedReasons as Array<{ id: string; code: string; retainUntil?: string }>)]
      : [];

    const jobId = existingJob?.id ?? crypto.randomUUID();
    if (!dryRun && !existingJob) {
      await tx
        .insertInto('purge_jobs')
        .values({
          id: jobId,
          tenant_id: user.tenantId,
          operation_id: opId,
          job_kind: input.jobKind,
          status: 'running',
          dry_run: false,
          target_folder_id: targetFolderId,
          target_ids_json: JSON.stringify(targetFileIds),
          processed_item_ids: JSON.stringify([]),
          total_count: targetFileIds.length,
          purged_count: 0,
          skipped_count: 0,
          rejected_count: 0,
          cursor_index: 0,
          result_summary_json: JSON.stringify({
            payloadHash: requestPayloadHash,
            skippedReasons: [],
          }),
          requested_by: user.id,
          created_at: now,
          updated_at: now,
        })
        .execute();
    }

    let processedThisPass = 0;
    for (const fileId of targetFileIds) {
      if (processedSet.has(fileId)) {
        continue;
      }
      if (processedThisPass >= maxItemsPerPass) {
        break;
      }
      processedThisPass += 1;

      if (dryRun) {
        // Mirror purgeTrashedFileInTx visibility/RBAC/trash/quarantine gates BEFORE calling checkPurgeProtectionInTx (C-1).
        const existsFile = await tx
          .selectFrom('files')
          .select(['id', 'folder_id', 'deleted_at'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', fileId)
          .executeTakeFirst();
        if (!existsFile) {
          skippedCount += 1;
          skippedReasons.push({ id: fileId, code: 'FILE_NOT_FOUND' });
          processedSet.add(fileId);
          continue;
        }
        const fileAccess = await resolveTargetAccess(tx, user, 'file', existsFile.id, {
          asOf: now,
        });
        const fileTrashed =
          existsFile.deleted_at !== null || (fileAccess?.deletedAt ?? null) !== null;
        const hasFileFolderPurge =
          fileTrashed && !isAdmin && existsFile.folder_id !== null
            ? await hasTrashedFolderPurgeGrantInTx(
                tx,
                user.tenantId,
                user.id,
                existsFile.folder_id,
                now
              )
            : false;
        const canSeeFile = isAdmin || fileAccess?.accessMode === 'full' || hasFileFolderPurge;
        if (!canSeeFile) {
          skippedCount += 1;
          skippedReasons.push({ id: fileId, code: 'FILE_NOT_FOUND' });
          processedSet.add(fileId);
          continue;
        }
        const canPurgeFile =
          isAdmin ||
          (fileAccess?.accessMode === 'full' && can(fileAccess.capabilities, 'trash.purge')) ||
          hasFileFolderPurge;
        if (!canPurgeFile) {
          rejectedCount += 1;
          skippedReasons.push({ id: fileId, code: 'FORBIDDEN' });
          processedSet.add(fileId);
          continue;
        }
        if (!fileTrashed) {
          skippedCount += 1;
          skippedReasons.push({ id: fileId, code: 'FILE_NOT_IN_TRASH' });
          processedSet.add(fileId);
          continue;
        }
        if (!isAdmin && (await isFileQuarantinedInTx(tx, user.tenantId, existsFile.id))) {
          rejectedCount += 1;
          skippedReasons.push({ id: fileId, code: 'FILE_QUARANTINED' });
          processedSet.add(fileId);
          continue;
        }
        const protection = await checkPurgeProtectionInTx(tx, user.tenantId, 'file', fileId, {
          now,
        });
        if (protection.blocked) {
          skippedCount += 1;
          skippedReasons.push({
            id: fileId,
            code:
              protection.reason === 'retention_policy'
                ? 'RETENTION_POLICY_ACTIVE'
                : 'LEGAL_HOLD_ACTIVE',
            ...(protection.retainUntil ? { retainUntil: protection.retainUntil } : {}),
          });
        } else {
          purgedCount += 1;
        }
        processedSet.add(fileId);
        continue;
      }

      if (effectiveTrashCutoff !== null) {
        // Revalidate trash-expiry cutoff under the deletion transaction lock so files restored
        // and re-trashed (or covered by an updated tenant trash-retention policy) are never
        // prematurely purged.
        const fileCheck = await sql<{ id: string; is_expired: boolean }>`
          SELECT fl.id,
                 (
                   (fl.deleted_at IS NOT NULL AND fl.deleted_at <= ${effectiveTrashCutoff})
                   OR (
                     fl.deleted_at IS NULL
                     AND fl.folder_id IS NOT NULL
                     AND EXISTS (
                       SELECT 1
                         FROM folder_closures fc
                         JOIN folders anc
                           ON anc.tenant_id = fc.tenant_id
                          AND anc.id = fc.ancestor_id
                        WHERE fc.tenant_id = fl.tenant_id
                          AND fc.descendant_id = fl.folder_id
                          AND anc.deleted_at IS NOT NULL
                          AND anc.deleted_at <= ${effectiveTrashCutoff}
                     )
                   )
                 ) AS is_expired
            FROM files fl
           WHERE fl.tenant_id = ${user.tenantId}
             AND fl.id = ${fileId}
           FOR UPDATE OF fl
        `.execute(tx);
        if (!fileCheck.rows[0]) {
          skippedCount += 1;
          skippedReasons.push({ id: fileId, code: 'FILE_NOT_FOUND' });
          processedSet.add(fileId);
          continue;
        }
        if (!fileCheck.rows[0].is_expired) {
          skippedCount += 1;
          skippedReasons.push({ id: fileId, code: 'TRASH_RETENTION_NOT_EXPIRED' });
          processedSet.add(fileId);
          continue;
        }
      }

      try {
        const res = await purgeTrashedFileInTx(
          tx,
          user,
          {
            fileId,
            actorIp: input.actorIp,
            correlationId: input.correlationId,
            now: deps?.now,
            retentionNow: now,
            auditCapacityPolicy: deps?.auditCapacityPolicy,
          },
          deps?.boss
        );
        if (res.purged) {
          purgedCount += 1;
        } else {
          skippedCount += 1;
          skippedReasons.push({
            id: fileId,
            code: res.code,
            ...(res.protection.retainUntil ? { retainUntil: res.protection.retainUntil } : {}),
          });
        }
      } catch (err) {
        if (err instanceof OltpDomainError) {
          if (err.code === 'FILE_NOT_FOUND' || err.code === 'FILE_NOT_IN_TRASH') {
            skippedCount += 1;
            skippedReasons.push({ id: fileId, code: err.code });
          } else {
            rejectedCount += 1;
            skippedReasons.push({ id: fileId, code: err.code });
          }
        } else {
          throw err;
        }
      }
      processedSet.add(fileId);
    }

    const allFilesProcessed = processedSet.size >= targetFileIds.length;
    let folderDeleted = false;
    let folderBlockedReason: string | null = null;
    if (input.jobKind === 'folder_purge' && targetFolderId && allFilesProcessed) {
      const folderProtection = await checkPurgeProtectionInTx(
        tx,
        user.tenantId,
        'folder',
        targetFolderId,
        { now }
      );
      if (folderProtection.blocked) {
        folderBlockedReason = formatPurgeProtectionMessage(folderProtection);
      } else if (dryRun) {
        if (skippedCount === 0 && rejectedCount === 0) {
          folderDeleted = true;
        } else {
          folderBlockedReason = 'Protected or remaining files still reside inside this folder';
        }
      } else {
        const remainingFiles = await sql<{ cnt: string }>`
          SELECT COUNT(*)::text AS cnt
            FROM folder_closures fc
            JOIN files fl
              ON fl.tenant_id = fc.tenant_id
             AND fl.folder_id = fc.descendant_id
           WHERE fc.tenant_id = ${user.tenantId}
             AND fc.ancestor_id = ${targetFolderId}
        `.execute(tx);
        if (Number(remainingFiles.rows[0]?.cnt ?? 0) === 0) {
          const finalFolderAuthzNow = deps?.now ?? (await readDbClockTimestampInTx(tx));
          await assertFolderPurgeAccessInTx(targetFolderId, finalFolderAuthzNow);

          await assertAuditCapacityAvailable(
            tx,
            user.tenantId,
            deps?.auditCapacityPolicy,
            'retraced'
          );

          // Collect folder + descendant IDs BEFORE cascading delete to remove orphaned permissions.
          const subtreeRes = await sql<{ descendant_id: string }>`
            SELECT descendant_id
              FROM folder_closures
             WHERE tenant_id = ${user.tenantId}
               AND ancestor_id = ${targetFolderId}
          `.execute(tx);
          const subtreeIds = subtreeRes.rows.map((r) => r.descendant_id);
          if (subtreeIds.length > 0) {
            await tx
              .deleteFrom('permissions')
              .where('tenant_id', '=', user.tenantId)
              .where('target_type', '=', 'folder')
              .where('target_id', 'in', subtreeIds)
              .execute();
          }

          await tx
            .deleteFrom('folders')
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', targetFolderId)
            .execute();

          await tx
            .updateTable('tenants')
            .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
            .where('id', '=', user.tenantId)
            .execute();

          await lockTenantSyncFeed(tx, user.tenantId);
          await tx
            .insertInto('sync_changes')
            .values({
              tenant_id: user.tenantId,
              entity_type: 'folder',
              entity_id: targetFolderId,
              folder_id: null,
              action: 'folder.purged',
              payload_json: { subtreeCount: subtreeIds.length },
            })
            .execute();

          const folderOpId = crypto.randomUUID();
          const folderScope = {
            tenantId: user.tenantId,
            targetType: 'folder',
            targetId: targetFolderId,
            actorId: user.id,
            classification: folderRowForPurge?.classification,
            capturedAt: now.toISOString(),
          };
          await recordAuditLog(tx, {
            tenantId: user.tenantId,
            operationId: folderOpId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: input.actorIp,
            action: 'folder.purged',
            targetType: 'folder',
            targetId: targetFolderId,
            status: 'allowed',
            scopeSnapshot: folderScope,
            correlationId: input.correlationId ?? null,
            metadata: {
              purgedCount,
              skippedCount,
              rejectedCount,
              subtreeCount: subtreeIds.length,
            },
          });
          await enqueueOutboxEvent(
            tx,
            {
              tenantId: user.tenantId,
              operationId: folderOpId,
              eventType: 'folder.purged',
              sink: 'retraced',
              scopeSnapshot: folderScope,
              payload: {
                actorId: user.id,
                folderId: targetFolderId,
                purgedCount,
                skippedCount,
                rejectedCount,
                folderDeleted: true,
                status: 'allowed',
              },
            },
            deps?.boss,
            { capacityPolicy: deps?.auditCapacityPolicy }
          );

          folderDeleted = true;
        } else {
          folderBlockedReason = 'Protected or remaining files still reside inside this folder';
        }
      }
    }

    const finalStatus: PurgeJobStatus = !allFilesProcessed
      ? 'partial'
      : targetFileIds.length > 0 && purgedCount === 0 && rejectedCount === targetFileIds.length
        ? 'failed'
        : 'completed';

    const resultSummary: Record<string, unknown> = {
      dryRun,
      payloadHash: requestPayloadHash,
      folderDeleted,
      folderBlockedReason,
      skippedReasons,
    };

    if (dryRun) {
      return {
        id: `dryrun-${crypto.randomUUID()}`,
        operationId: opId,
        jobKind: input.jobKind,
        status: finalStatus,
        dryRun: true,
        targetFolderId,
        totalCount: targetFileIds.length,
        purgedCount,
        skippedCount,
        rejectedCount,
        cursorIndex: processedSet.size,
        processedItemIds: [...processedSet],
        resultSummary,
        requestedBy: user.id,
        createdAt: now.toISOString(),
        updatedAt: now.toISOString(),
        completedAt: allFilesProcessed ? now.toISOString() : null,
      };
    }

    const updated = await tx
      .updateTable('purge_jobs')
      .set({
        status: finalStatus,
        processed_item_ids: JSON.stringify([...processedSet]),
        purged_count: purgedCount,
        skipped_count: skippedCount,
        rejected_count: rejectedCount,
        cursor_index: processedSet.size,
        result_summary_json: JSON.stringify(resultSummary),
        updated_at: now,
        completed_at: allFilesProcessed ? now : null,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', jobId)
      .returningAll()
      .executeTakeFirstOrThrow();

    return toPurgeJobDto(updated);
  });
}

export async function runScheduledTrashPurgeCycle(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  deps?: VersionRetentionDeps & { maxItems?: number }
): Promise<PurgeJobDto> {
  assertNoApiToken(caller, 'scheduled trash purge');
  const now = deps?.now ?? new Date();
  const limit = Math.max(1, Math.min(deps?.maxItems ?? 200, 1000));

  const { candidateIds, protectedWaitingCount, emptyExpiredFolderIds } =
    await withTenantTransaction(db, caller.tenantId, async (tx) => {
      const { user } = await loadLiveUserAndEpochInTx(tx, caller.tenantId, caller.id, {
        lockUser: true,
      });
      if (!isTenantAdmin(user)) {
        throw new OltpDomainError('FORBIDDEN', 403, 'Tenant administrator role required');
      }
      const trashDays = await loadTrashRetentionDaysInTx(tx, user.tenantId);
      const cutoff = new Date(now.getTime() - trashDays * 86_400_000);

      // Include BOTH directly trashed files (`fl.deleted_at <= cutoff`) AND files inside
      // trashed ancestor folders (`fl.deleted_at IS NULL` and `anc.deleted_at <= cutoff`) (H-9).
      // Exclude ALL protection reasons checked by `checkPurgeProtectionInTx` (direct file holds,
      // ancestor folder holds, creator/version-creator user holds, unexpired retention snapshots,
      // and active dynamic retention policies) before applying `LIMIT` so protected files cannot
      // starve eligible files behind them (M-6).
      const isExpiredPredicate = sql`
        (
          (fl.deleted_at IS NOT NULL AND fl.deleted_at <= ${cutoff})
          OR (
            fl.deleted_at IS NULL
            AND fl.folder_id IS NOT NULL
            AND EXISTS (
              SELECT 1
                FROM folder_closures fc
                JOIN folders anc
                  ON anc.tenant_id = fc.tenant_id
                 AND anc.id = fc.ancestor_id
               WHERE fc.tenant_id = fl.tenant_id
                 AND fc.descendant_id = fl.folder_id
                 AND anc.deleted_at IS NOT NULL
                 AND anc.deleted_at <= ${cutoff}
            )
          )
        )
      `;
      const isProtectedPredicate = sql`
        (
          EXISTS (
            SELECT 1
              FROM legal_holds lh
             WHERE lh.tenant_id = fl.tenant_id
               AND lh.status = 'active'
               AND lh.target_type = 'file'
               AND lh.target_id = fl.id
          )
          OR (
            fl.folder_id IS NOT NULL
            AND EXISTS (
              SELECT 1
                FROM folder_closures fc_lh
                JOIN legal_holds lh
                  ON lh.tenant_id = fc_lh.tenant_id
                 AND lh.status = 'active'
                 AND lh.target_type = 'folder'
                 AND lh.target_id = fc_lh.ancestor_id
               WHERE fc_lh.tenant_id = fl.tenant_id
                 AND fc_lh.descendant_id = fl.folder_id
            )
          )
          OR EXISTS (
            SELECT 1
              FROM legal_holds lh
             WHERE lh.tenant_id = fl.tenant_id
               AND lh.status = 'active'
               AND lh.target_type = 'user'
               AND lh.target_id = fl.created_by
          )
          OR EXISTS (
            SELECT 1
              FROM file_objects fo_lh
              JOIN legal_holds lh
                ON lh.tenant_id = fo_lh.tenant_id
               AND lh.status = 'active'
               AND lh.target_type = 'user'
               AND lh.target_id = fo_lh.created_by
             WHERE fo_lh.tenant_id = fl.tenant_id
               AND fo_lh.file_id = fl.id
          )
          OR EXISTS (
            SELECT 1
              FROM file_version_retentions fvr
             WHERE fvr.tenant_id = fl.tenant_id
               AND fvr.file_id = fl.id
               AND fvr.retain_until > ${now}
          )
          OR EXISTS (
            SELECT 1
              FROM retention_policies rp
             WHERE rp.tenant_id = fl.tenant_id
               AND rp.enabled = true
               AND (
                 (rp.target_type = 'classification' AND rp.target_value = fl.classification)
                 OR (
                   rp.target_type = 'folder'
                   AND fl.folder_id IS NOT NULL
                   AND rp.target_value IN (
                     SELECT fc_rp.ancestor_id
                       FROM folder_closures fc_rp
                      WHERE fc_rp.tenant_id = fl.tenant_id
                        AND fc_rp.descendant_id = fl.folder_id
                   )
                 )
               )
               AND (
                 GREATEST(
                   fl.created_at,
                   COALESCE(
                     (SELECT MAX(fo_rp.created_at)
                        FROM file_objects fo_rp
                       WHERE fo_rp.tenant_id = fl.tenant_id
                         AND fo_rp.file_id = fl.id),
                     fl.created_at
                   )
                 ) + (rp.retention_days * interval '24 hours')
               ) > ${now}
          )
        )
      `;

      const eligibleRows = await sql<{ id: string }>`
        SELECT fl.id
          FROM files fl
         WHERE fl.tenant_id = ${user.tenantId}
           AND ${isExpiredPredicate}
           AND NOT ${isProtectedPredicate}
         ORDER BY COALESCE(fl.deleted_at, fl.created_at) ASC, fl.id ASC
         LIMIT ${limit}
      `.execute(tx);

      const protectedRows = await sql<{ cnt: string }>`
        SELECT COUNT(*)::text AS cnt
          FROM files fl
         WHERE fl.tenant_id = ${user.tenantId}
           AND ${isExpiredPredicate}
           AND ${isProtectedPredicate}
      `.execute(tx);

      // Exclude empty folders protected by holds (direct/ancestor/descendant folder holds,
      // folder/descendant-folder creator user holds) or active dynamic retention policies
      // covering the folder or any descendant empty folder before applying `LIMIT` so protected
      // empty folders cannot starve eligible empty folders behind them.
      const isFolderProtectedPredicate = sql`
        (
          EXISTS (
            SELECT 1
              FROM legal_holds lh
             WHERE lh.tenant_id = f.tenant_id
               AND lh.status = 'active'
               AND lh.target_type = 'folder'
               AND (
                 lh.target_id IN (
                   SELECT fc_anc.ancestor_id
                     FROM folder_closures fc_anc
                    WHERE fc_anc.tenant_id = f.tenant_id
                      AND fc_anc.descendant_id = f.id
                 )
                 OR lh.target_id IN (
                   SELECT fc_desc.descendant_id
                     FROM folder_closures fc_desc
                    WHERE fc_desc.tenant_id = f.tenant_id
                      AND fc_desc.ancestor_id = f.id
                 )
               )
          )
          OR EXISTS (
            SELECT 1
              FROM folder_closures fc_u
              JOIN folders fsub
                ON fsub.tenant_id = fc_u.tenant_id
               AND fsub.id = fc_u.descendant_id
              JOIN legal_holds lh
                ON lh.tenant_id = fsub.tenant_id
               AND lh.status = 'active'
               AND lh.target_type = 'user'
               AND lh.target_id = fsub.created_by
             WHERE fc_u.tenant_id = f.tenant_id
               AND fc_u.ancestor_id = f.id
          )
          OR EXISTS (
            SELECT 1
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
                     SELECT fc_rp.ancestor_id
                       FROM folder_closures fc_rp
                      WHERE fc_rp.tenant_id = fsub.tenant_id
                        AND fc_rp.descendant_id = fsub.id
                   )
                 )
               )
               AND (fsub.created_at + (rp.retention_days * interval '24 hours')) > ${now}
             WHERE fc_sub.tenant_id = f.tenant_id
               AND fc_sub.ancestor_id = f.id
          )
        )
      `;

      const expiredFolders = await sql<{ id: string }>`
        SELECT f.id
          FROM folders f
         WHERE f.tenant_id = ${user.tenantId}
           AND f.deleted_at IS NOT NULL
           AND f.deleted_at <= ${cutoff}
           AND NOT EXISTS (
             SELECT 1
               FROM folder_closures fc
               JOIN files fl
                 ON fl.tenant_id = fc.tenant_id
                AND fl.folder_id = fc.descendant_id
              WHERE fc.tenant_id = f.tenant_id
                AND fc.ancestor_id = f.id
           )
           AND NOT ${isFolderProtectedPredicate}
         ORDER BY f.depth DESC, f.deleted_at ASC
         LIMIT ${limit}
      `.execute(tx);

      return {
        candidateIds: eligibleRows.rows.map((r) => r.id),
        protectedWaitingCount: Number(protectedRows.rows[0]?.cnt ?? 0),
        emptyExpiredFolderIds: expiredFolders.rows.map((r) => r.id),
      };
    });

  const opId = `scheduled-trash-purge-${now.toISOString()}-${crypto.randomUUID().slice(0, 8)}`;
  const fileJob = await executeBulkOrFolderPurge(
    db,
    caller,
    {
      operationId: opId,
      jobKind: 'scheduled_trash_purge',
      fileIds: candidateIds,
      dryRun: false,
      enforceTrashExpiry: true,
      maxItemsPerPass: limit,
    },
    { ...deps, now }
  );

  // Purge eligible empty expired trashed folders using the same folder_purge protection checks.
  for (const folderId of emptyExpiredFolderIds) {
    try {
      await executeBulkOrFolderPurge(
        db,
        caller,
        {
          operationId: `${opId}-fld-${folderId}`,
          jobKind: 'folder_purge',
          targetFolderId: folderId,
          dryRun: false,
          enforceTrashExpiry: true,
          requireTenantAdmin: true,
        },
        { ...deps, now }
      );
    } catch (err) {
      if (
        err instanceof OltpDomainError &&
        (err.code === 'FOLDER_NOT_FOUND' ||
          err.code === 'FOLDER_NOT_IN_TRASH' ||
          err.code === 'FOLDER_NOT_EXPIRED')
      ) {
        // Ignore concurrent restore, parent already cascaded, or retention window update.
        continue;
      }
      throw err;
    }
  }

  return {
    ...fileJob,
    skippedCount: fileJob.skippedCount + protectedWaitingCount,
    resultSummary: {
      ...fileJob.resultSummary,
      protectedWaitingCount,
      emptyExpiredFolderCount: emptyExpiredFolderIds.length,
    },
  };
}
