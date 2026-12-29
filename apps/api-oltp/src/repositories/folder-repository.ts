import crypto from 'node:crypto';
import type { PgBoss } from 'pg-boss';
import { sql, type Transaction } from 'kysely';
import type { FolderRow, OltpDatabase } from '../db/types.js';
import {
  CLASSIFICATION_RANK,
  pickStricterClassification,
  type ClassificationLabel,
} from '../domain/capabilities.js';
import {
  type AuditScopeSnapshot,
  enqueueOutboxEvent,
  type OutboxCapacityPolicy,
  recordAuditLog,
} from '../outbox/outbox-service.js';
import { ingestSourceActivityEvent } from './timeline-repository.js';
import {
  checkDetachedFolderProtectionsInTx,
  checkDetachedSubtreeClassificationRetentionInTx,
} from './legal-hold-repository.js';
import { carryForwardOrSnapshotVersionRetentionInTx } from './version-retention-repository.js';

export const MAX_FOLDER_DEPTH = 20;

export class OltpDomainError extends Error {
  readonly code: string;
  readonly status: number;
  readonly auditRecorded?: boolean;
  readonly details?: Readonly<Record<string, unknown>>;

  constructor(
    code: string,
    status: number,
    message: string,
    options?: { auditRecorded?: boolean; details?: Readonly<Record<string, unknown>> }
  ) {
    super(message);
    this.name = 'OltpDomainError';
    this.code = code;
    this.status = status;
    if (options?.auditRecorded) {
      this.auditRecorded = true;
    }
    if (options?.details) {
      this.details = options.details;
    }
  }
}

function hashPayload(payload: unknown): string {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(payload))
    .digest('hex');
}

function isPgUniqueViolation(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code?: unknown }).code === '23505'
  );
}

/**
 * Transaction-scoped advisory lock per `(tenantId, idempotencyKey)` so concurrent
 * overlapping retries reconcile instead of racing to `NAME_CONFLICT` / `VERSION_CONFLICT`.
 */
export async function lockIdempotencyKey(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  idempotencyKey: string
): Promise<void> {
  await sql`
    SELECT pg_advisory_xact_lock(
      hashtext('oltp_idempotency'),
      hashtext(${`${tenantId}:${idempotencyKey}`})
    )
  `.execute(tx);
}

export function buildCreateFolderPayloadHash(input: {
  parentId: string | null;
  name: string;
  classification?: ClassificationLabel;
}): string {
  return hashPayload({
    parentId: input.parentId,
    name: input.name.trim(),
    classification: input.classification ?? null,
  });
}

export function buildMoveFolderPayloadHash(input: {
  folderId: string;
  targetParentId: string | null;
  expectedVersion?: number;
}): string {
  return hashPayload({
    folderId: input.folderId,
    targetParentId: input.targetParentId,
    expectedVersion: input.expectedVersion ?? null,
  });
}

/**
 * Look up an idempotency record bound to `(tenantId, actorId, idempotencyKey, action, payloadHash)`.
 * Acquires the transaction-scoped `(tenantId, idempotencyKey)` advisory lock first so
 * concurrent retries reconcile before touching hierarchy locks or mutation ACLs.
 */
export async function lookupIdempotentOperation<T>(
  tx: Transaction<OltpDatabase>,
  params: {
    tenantId: string;
    actorId: string;
    idempotencyKey: string | undefined;
    action: string;
    payloadHash: string;
  }
): Promise<{ replay: T } | null> {
  if (!params.idempotencyKey) return null;
  await lockIdempotencyKey(tx, params.tenantId, params.idempotencyKey);

  const existing = await tx
    .selectFrom('operation_idempotency')
    .select(['actor_id', 'action', 'payload_hash', 'result_json'])
    .where('tenant_id', '=', params.tenantId)
    .where('idempotency_key', '=', params.idempotencyKey)
    .executeTakeFirst();

  if (!existing) return null;
  if (existing.actor_id !== params.actorId) {
    throw new OltpDomainError(
      'IDEMPOTENCY_CONFLICT',
      409,
      'Idempotency key belongs to another actor'
    );
  }
  if (existing.action !== params.action || existing.payload_hash !== params.payloadHash) {
    throw new OltpDomainError(
      'IDEMPOTENCY_CONFLICT',
      409,
      `Idempotency key reused with different ${params.action} payload`
    );
  }
  return { replay: existing.result_json as T };
}

/**
 * Serialize folder hierarchy mutations (`createFolder`, `moveFolderSubtree`) per
 * tenant so concurrent subtree moves and descendant creations never observe
 * stale closure ancestry, and authorization checks cannot be invalidated while waiting.
 * Always acquired AFTER any idempotency lock and BEFORE folder row `FOR UPDATE` locks.
 */
export async function lockTenantFolderHierarchy(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<void> {
  await sql`
    SELECT pg_advisory_xact_lock(
      hashtext('oltp_folder_hierarchy'),
      hashtext(${tenantId})
    )
  `.execute(tx);
}

/**
 * Shared counterpart to {@link lockTenantFolderHierarchy} for read-verification
 * transactions (e.g. MCP final delivery verification) that must block concurrent
 * hierarchy mutations until audit commit without serializing concurrent readers.
 */
export async function lockTenantFolderHierarchyShared(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<void> {
  await sql`
    SELECT pg_advisory_xact_lock_shared(
      hashtext('oltp_folder_hierarchy'),
      hashtext(${tenantId})
    )
  `.execute(tx);
}

/**
 * Serializes `sync_changes` sequence allocation per tenant through transaction commit
 * so concurrent commits cannot expose `BIGSERIAL` sequence values out of commit order.
 */
export async function lockTenantSyncFeed(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<void> {
  const key = `sync_feed:${tenantId}`;
  await sql`SELECT pg_advisory_xact_lock(hashtextextended(${key}, 0))`.execute(tx);
}

export interface CreateFolderInput {
  tenantId: string;
  actorId: string;
  actorEmail?: string;
  actorDisplayName?: string;
  actorIp?: string;
  parentId: string | null;
  name: string;
  classification?: ClassificationLabel;
  idempotencyKey?: string;
  correlationId?: string;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  /** Fault-injection hook for atomicity tests before commit. */
  beforeCommitHook?: (tx: Transaction<OltpDatabase>) => Promise<void>;
}

export interface CreateFolderResult {
  folderId: string;
  operationId: string;
  name: string;
  parentId: string | null;
  depth: number;
  classification: ClassificationLabel;
  version: string;
  outboxEventId: string;
  replayed?: boolean;
}

export async function createFolder(
  tx: Transaction<OltpDatabase>,
  input: CreateFolderInput,
  boss?: PgBoss
): Promise<CreateFolderResult> {
  const trimmedName = input.name.trim();
  if (trimmedName.length === 0 || trimmedName.length > 255) {
    throw new OltpDomainError('INVALID_NAME', 400, 'Folder name must be 1..255 characters');
  }

  const payloadHash = buildCreateFolderPayloadHash({
    parentId: input.parentId,
    name: trimmedName,
    classification: input.classification,
  });

  const replayed = await lookupIdempotentOperation<CreateFolderResult>(tx, {
    tenantId: input.tenantId,
    actorId: input.actorId,
    idempotencyKey: input.idempotencyKey,
    action: 'folder.create',
    payloadHash,
  });
  if (replayed) {
    return { ...replayed.replay, replayed: true };
  }

  await lockTenantFolderHierarchy(tx, input.tenantId);

  let depth = 0;
  let effectiveClass: ClassificationLabel = input.classification ?? 'unset';

  if (input.parentId !== null) {
    const parent = await tx
      .selectFrom('folders')
      .select(['id', 'depth', 'classification', 'deleted_at'])
      .where('tenant_id', '=', input.tenantId)
      .where('id', '=', input.parentId)
      .forUpdate()
      .executeTakeFirst();

    if (!parent || parent.deleted_at !== null) {
      throw new OltpDomainError('PARENT_NOT_FOUND', 404, 'Parent folder not found');
    }
    depth = parent.depth + 1;
    if (depth > MAX_FOLDER_DEPTH) {
      throw new OltpDomainError(
        'MAX_DEPTH_EXCEEDED',
        400,
        `Folder depth cannot exceed ${MAX_FOLDER_DEPTH}`
      );
    }
    effectiveClass = input.classification
      ? pickStricterClassification(parent.classification, input.classification)
      : parent.classification;
  }

  const folderId = crypto.randomUUID();
  const operationId = crypto.randomUUID();

  try {
    await tx
      .insertInto('folders')
      .values({
        id: folderId,
        tenant_id: input.tenantId,
        parent_id: input.parentId,
        name: trimmedName,
        depth,
        classification: effectiveClass,
        created_by: input.actorId,
      })
      .execute();
  } catch (err) {
    if (isPgUniqueViolation(err)) {
      throw new OltpDomainError('NAME_CONFLICT', 409, 'A folder with this name already exists');
    }
    throw err;
  }

  // Insert closure rows: self (depth 0) + all parent ancestors (depth + 1).
  await tx
    .insertInto('folder_closures')
    .values({
      tenant_id: input.tenantId,
      ancestor_id: folderId,
      descendant_id: folderId,
      depth: 0,
    })
    .execute();

  if (input.parentId !== null) {
    await sql`
      INSERT INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
      SELECT tenant_id, ancestor_id, ${folderId}, depth + 1
        FROM folder_closures
       WHERE tenant_id = ${input.tenantId}
         AND descendant_id = ${input.parentId}
    `.execute(tx);
  } else {
    // Root folders automatically assign direct owner permission to the creator
    // so Closure ACL resolves the new root without an admin bypass.
    await tx
      .insertInto('permissions')
      .values({
        id: crypto.randomUUID(),
        tenant_id: input.tenantId,
        target_type: 'folder',
        target_id: folderId,
        grantee_type: 'user',
        grantee_id: input.actorId,
        role: 'owner',
        granted_by: input.actorId,
      })
      .execute();
  }

  const folderScopeSnapshot: AuditScopeSnapshot = {
    tenantId: input.tenantId,
    targetType: 'folder',
    targetId: folderId,
    classification: effectiveClass,
    parentId: input.parentId,
    capturedAt: new Date().toISOString(),
  };

  await recordAuditLog(tx, {
    tenantId: input.tenantId,
    operationId,
    actorId: input.actorId,
    actorEmail: input.actorEmail,
    actorIp: input.actorIp,
    action: 'folder.create',
    targetType: 'folder',
    targetId: folderId,
    status: 'allowed',
    scopeSnapshot: folderScopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      parentId: input.parentId,
      name: trimmedName,
      depth,
      classification: effectiveClass,
    },
  });

  const { outboxEventId } = await enqueueOutboxEvent(
    tx,
    {
      tenantId: input.tenantId,
      operationId,
      eventType: 'folder.created',
      sink: 'retraced',
      scopeSnapshot: folderScopeSnapshot,
      payload: {
        folderId,
        parentId: input.parentId,
        depth,
        classification: effectiveClass,
        actorId: input.actorId,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  await ingestSourceActivityEvent(tx, {
    tenantId: input.tenantId,
    itemType: 'folder',
    itemId: folderId,
    family: 'activity',
    eventType: 'folder.created',
    audience: 'participants',
    actorKind: 'user',
    actorId: input.actorId,
    actorLabel: input.actorDisplayName ?? input.actorId,
    summary: `フォルダ「${trimmedName}」を作成しました`,
    sourceName: 'files-oltp',
    sourceEventId: operationId,
  });

  await lockTenantSyncFeed(tx, input.tenantId);
  await tx
    .insertInto('sync_changes')
    .values({
      tenant_id: input.tenantId,
      entity_type: 'folder',
      entity_id: folderId,
      folder_id: input.parentId,
      action: 'folder.created',
      payload_json: {
        name: trimmedName,
        classification: effectiveClass,
      },
    })
    .execute();

  const result: CreateFolderResult = {
    folderId,
    operationId,
    name: trimmedName,
    parentId: input.parentId,
    depth,
    classification: effectiveClass,
    version: '1',
    outboxEventId,
  };

  if (input.idempotencyKey) {
    await tx
      .insertInto('operation_idempotency')
      .values({
        tenant_id: input.tenantId,
        idempotency_key: input.idempotencyKey,
        actor_id: input.actorId,
        operation_id: operationId,
        action: 'folder.create',
        payload_hash: payloadHash,
        result_json: result as unknown as Record<string, unknown>,
      })
      .execute();
  }

  if (input.beforeCommitHook) {
    await input.beforeCommitHook(tx);
  }

  return result;
}

export interface MoveFolderInput {
  tenantId: string;
  actorId: string;
  actorEmail?: string;
  actorDisplayName?: string;
  actorIp?: string;
  folderId: string;
  targetParentId: string | null;
  expectedVersion?: number;
  requireExpectedVersion?: boolean;
  idempotencyKey?: string;
  correlationId?: string;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  beforeCommitHook?: (tx: Transaction<OltpDatabase>) => Promise<void>;
}

export interface MoveFolderResult {
  folderId: string;
  operationId: string;
  parentId: string | null;
  depth: number;
  version: string;
  classificationEscalated: boolean;
  outboxEventId: string;
  replayed?: boolean;
}

/**
 * Atomic subtree move using PostgreSQL `FOR UPDATE` row locks (ordered by folder
 * ID to prevent deadlocks), Closure Table rebuild, confidential floor escalation,
 * audit logging, and outbox/pg-boss transactional enqueue.
 */
export async function lockMoveFoldersInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string,
  targetParentId: string | null
): Promise<void> {
  const lockIds = targetParentId
    ? [...new Set([folderId, targetParentId])].sort()
    : [folderId];
  await tx
    .selectFrom('folders')
    .select('id')
    .where('tenant_id', '=', tenantId)
    .where('id', 'in', lockIds)
    .orderBy('id', 'asc')
    .forUpdate()
    .execute();
}

export async function moveFolderSubtree(
  tx: Transaction<OltpDatabase>,
  input: MoveFolderInput,
  boss?: PgBoss
): Promise<MoveFolderResult> {
  if (input.targetParentId === input.folderId) {
    throw new OltpDomainError('CYCLE_DETECTED', 400, 'Cannot move a folder into itself');
  }

  const payloadHash = buildMoveFolderPayloadHash({
    folderId: input.folderId,
    targetParentId: input.targetParentId,
    expectedVersion: input.expectedVersion,
  });

  const replayed = await lookupIdempotentOperation<MoveFolderResult>(tx, {
    tenantId: input.tenantId,
    actorId: input.actorId,
    idempotencyKey: input.idempotencyKey,
    action: 'folder.move',
    payloadHash,
  });
  if (replayed) {
    return { ...replayed.replay, replayed: true };
  }

  await lockTenantFolderHierarchy(tx, input.tenantId);

  // Deterministic lock order avoids AB/BA deadlocks between concurrent moves.
  const lockIds = input.targetParentId
    ? [input.folderId, input.targetParentId].sort()
    : [input.folderId];

  const lockedRows = await tx
    .selectFrom('folders')
    .selectAll()
    .where('tenant_id', '=', input.tenantId)
    .where('id', 'in', lockIds)
    .orderBy('id', 'asc')
    .forUpdate()
    .execute();

  const source = lockedRows.find((r) => r.id === input.folderId);
  if (!source || source.deleted_at !== null) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Source folder not found');
  }
  const sourceActive = await sql<{ active: boolean }>`
    SELECT NOT EXISTS (
      SELECT 1
        FROM folder_closures fc_del
        JOIN folders anc_del
          ON anc_del.tenant_id = fc_del.tenant_id
         AND anc_del.id = fc_del.ancestor_id
       WHERE fc_del.tenant_id = ${input.tenantId}
         AND fc_del.descendant_id = ${input.folderId}
         AND fc_del.depth > 0
         AND anc_del.deleted_at IS NOT NULL
    ) AS active
  `.execute(tx);
  if (!sourceActive.rows[0]?.active) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Source folder not found');
  }

  if (input.requireExpectedVersion && input.expectedVersion === undefined) {
    throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
  }
  if (
    input.expectedVersion !== undefined &&
    Number(source.version) !== input.expectedVersion
  ) {
    throw new OltpDomainError(
      'VERSION_CONFLICT',
      409,
      `Folder version conflict: expected ${input.expectedVersion}, actual ${source.version}`,
      { details: { currentVersion: Number(source.version) } }
    );
  }

  let target: FolderRow | undefined;
  if (input.targetParentId !== null) {
    target = lockedRows.find((r) => r.id === input.targetParentId);
    if (!target || target.deleted_at !== null) {
      throw new OltpDomainError('TARGET_NOT_FOUND', 404, 'Target parent folder not found');
    }
    const targetActive = await sql<{ active: boolean }>`
      SELECT NOT EXISTS (
        SELECT 1
          FROM folder_closures fc_del
          JOIN folders anc_del
            ON anc_del.tenant_id = fc_del.tenant_id
           AND anc_del.id = fc_del.ancestor_id
         WHERE fc_del.tenant_id = ${input.tenantId}
           AND fc_del.descendant_id = ${input.targetParentId}
           AND fc_del.depth > 0
           AND anc_del.deleted_at IS NOT NULL
      ) AS active
    `.execute(tx);
    if (!targetActive.rows[0]?.active) {
      throw new OltpDomainError('TARGET_NOT_FOUND', 404, 'Target parent folder not found');
    }

    const cycleHit = await tx
      .selectFrom('folder_closures')
      .select('descendant_id')
      .where('tenant_id', '=', input.tenantId)
      .where('ancestor_id', '=', input.folderId)
      .where('descendant_id', '=', input.targetParentId)
      .executeTakeFirst();
    if (cycleHit) {
      throw new OltpDomainError('CYCLE_DETECTED', 400, 'Cannot move folder into its own descendant');
    }
  }

  const maxSubtreeDepthRes = await sql<{ max_rel_depth: number | null }>`
    SELECT MAX(depth)::int AS max_rel_depth
      FROM folder_closures
     WHERE tenant_id = ${input.tenantId}
       AND ancestor_id = ${input.folderId}
  `.execute(tx);
  const maxRelDepth = maxSubtreeDepthRes.rows[0]?.max_rel_depth ?? 0;

  const newRootDepth = target ? target.depth + 1 : 0;
  if (newRootDepth + maxRelDepth > MAX_FOLDER_DEPTH) {
    throw new OltpDomainError(
      'MAX_DEPTH_EXCEEDED',
      400,
      `Moving subtree would exceed max depth ${MAX_FOLDER_DEPTH}`
    );
  }

  const depthDelta = newRootDepth - source.depth;
  const targetFloor: ClassificationLabel = target?.classification ?? 'unset';
  const targetFloorRank = CLASSIFICATION_RANK[targetFloor];
  const applyClassificationFloor = targetFloorRank > 0;

  // Prevent bypassing folder-scoped Legal Holds or Retention Policies by moving a
  // subfolder out from under a protected ancestor (`SEC-01` / `OBS-02`).
  const detached = await checkDetachedFolderProtectionsInTx(tx, input.tenantId, {
    fromFolderId: input.folderId,
    toFolderId: input.targetParentId,
    includeSelf: false,
  });
  if (detached.blocked) {
    if (detached.reason === 'legal_hold') {
      throw new OltpDomainError(
        'LEGAL_HOLD_ACTIVE',
        423,
        `Cannot move folder out of active legal hold「${detached.holdName ?? ''}」`
      );
    }
    throw new OltpDomainError(
      'RETENTION_POLICY_ACTIVE',
      423,
      `Cannot move folder out of active retention policy「${detached.policyName ?? ''}」`
    );
  }

  if (applyClassificationFloor) {
    const detachedClassRetention = await checkDetachedSubtreeClassificationRetentionInTx(
      tx,
      input.tenantId,
      {
        rootFolderId: input.folderId,
        targetClassification: targetFloor,
      }
    );
    if (detachedClassRetention.blocked) {
      throw new OltpDomainError(
        'RETENTION_POLICY_ACTIVE',
        423,
        `Cannot move folder because escalating classification to "${targetFloor}" would detach active retention policy「${detachedClassRetention.policyName ?? ''}」`
      );
    }
  }

  // Detach old proper ancestors from every node in the moving subtree,
  // keeping internal closure paths intact.
  await sql`
    DELETE FROM folder_closures fc
     WHERE fc.tenant_id = ${input.tenantId}
       AND fc.descendant_id IN (
         SELECT sub.descendant_id
           FROM folder_closures sub
          WHERE sub.tenant_id = ${input.tenantId}
            AND sub.ancestor_id = ${input.folderId}
       )
       AND fc.ancestor_id NOT IN (
         SELECT sub2.descendant_id
           FROM folder_closures sub2
          WHERE sub2.tenant_id = ${input.tenantId}
            AND sub2.ancestor_id = ${input.folderId}
       )
  `.execute(tx);

  let promotedOwnerPermissionId: string | undefined;
  let ownerExpiryCleared = false;
  // Re-attach new ancestors from targetParentId, or establish direct owner
  // when promoting an inherited-owned nested folder to workspace root.
  if (input.targetParentId !== null) {
    await sql`
      INSERT INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
      SELECT ${input.tenantId},
             anc.ancestor_id,
             desc_sub.descendant_id,
             anc.depth + 1 + desc_sub.depth
        FROM folder_closures anc
       CROSS JOIN folder_closures desc_sub
       WHERE anc.tenant_id = ${input.tenantId}
         AND anc.descendant_id = ${input.targetParentId}
         AND desc_sub.tenant_id = ${input.tenantId}
         AND desc_sub.ancestor_id = ${input.folderId}
    `.execute(tx);
  } else if (source.parent_id !== null) {
    const prevOwnerPerm = await tx
      .selectFrom('permissions')
      .select(['id', 'role', 'expires_at'])
      .where('tenant_id', '=', input.tenantId)
      .where('target_type', '=', 'folder')
      .where('target_id', '=', input.folderId)
      .where('grantee_type', '=', 'user')
      .where('grantee_id', '=', input.actorId)
      .executeTakeFirst();
    ownerExpiryCleared = Boolean(prevOwnerPerm?.expires_at);
    const upsertedOwner = await sql<{ id: string }>`
      INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, expires_at, granted_by)
      VALUES (${crypto.randomUUID()}, ${input.tenantId}, 'folder', ${input.folderId}, 'user', ${input.actorId}, 'owner', NULL, ${input.actorId})
      ON CONFLICT (tenant_id, target_type, target_id, grantee_type, grantee_id)
      DO UPDATE SET
        role = 'owner',
        expires_at = NULL,
        version = CASE
          WHEN permissions.role IS DISTINCT FROM 'owner'
            OR permissions.expires_at IS NOT NULL
          THEN permissions.version + 1
          ELSE permissions.version
        END,
        updated_at = now()
      RETURNING id
    `.execute(tx);
    promotedOwnerPermissionId = upsertedOwner.rows[0]?.id;
  }

  const updatedVersion = String(BigInt(source.version) + 1n);

  try {
    await tx
      .updateTable('folders')
      .set({
        parent_id: input.targetParentId,
        version: updatedVersion,
        updated_at: new Date(),
      })
      .where('tenant_id', '=', input.tenantId)
      .where('id', '=', input.folderId)
      .execute();
  } catch (err) {
    if (isPgUniqueViolation(err)) {
      throw new OltpDomainError(
        'NAME_CONFLICT',
        409,
        'Destination folder already contains a folder with this name'
      );
    }
    throw err;
  }

  if (depthDelta !== 0) {
    await sql`
      UPDATE folders f
         SET depth = f.depth + ${depthDelta},
             updated_at = now()
       WHERE f.tenant_id = ${input.tenantId}
         AND f.id IN (
           SELECT fc.descendant_id
             FROM folder_closures fc
            WHERE fc.tenant_id = ${input.tenantId}
              AND fc.ancestor_id = ${input.folderId}
         )
    `.execute(tx);
  }

  let escalateConfidential = false;
  if (applyClassificationFloor) {
    const raisedFolders = await sql<{ id: string }>`
      UPDATE folders f
         SET classification = ${targetFloor},
             updated_at = now()
       WHERE f.tenant_id = ${input.tenantId}
         AND f.id IN (
           SELECT fc.descendant_id
             FROM folder_closures fc
            WHERE fc.tenant_id = ${input.tenantId}
              AND fc.ancestor_id = ${input.folderId}
         )
         AND (
           CASE f.classification
             WHEN 'confidential' THEN 3
             WHEN 'internal' THEN 2
             WHEN 'public' THEN 1
             ELSE 0
           END
         ) < ${targetFloorRank}
      RETURNING f.id
    `.execute(tx);

    const raisedFiles = await sql<{
      id: string;
      prev_version: string;
      next_version: string;
    }>`
      UPDATE files fl
         SET classification = ${targetFloor},
             version = fl.version + 1,
             updated_at = now()
       WHERE fl.tenant_id = ${input.tenantId}
         AND fl.folder_id IN (
           SELECT fc.descendant_id
             FROM folder_closures fc
            WHERE fc.tenant_id = ${input.tenantId}
              AND fc.ancestor_id = ${input.folderId}
         )
         AND (
           CASE fl.classification
             WHEN 'confidential' THEN 3
             WHEN 'internal' THEN 2
             WHEN 'public' THEN 1
             ELSE 0
           END
         ) < ${targetFloorRank}
      RETURNING fl.id, (fl.version - 1)::text AS prev_version, fl.version::text AS next_version
    `.execute(tx);

    // Preserve immutable object mappings across metadata-only version increments so
    // sync bootstrap's current-version inner join continues to expose moved files.
    for (const rf of raisedFiles.rows) {
      const prevObj = await tx
        .selectFrom('file_objects')
        .select([
          'version_id',
          'object_key',
          'content_sha256',
          'blob_sha256',
          'size_bytes',
          'mime_type',
        ])
        .where('tenant_id', '=', input.tenantId)
        .where('file_id', '=', rf.id)
        .where('file_version', '=', rf.prev_version)
        .executeTakeFirst();
      if (prevObj) {
        const objNow = new Date();
        const nextVersionId = crypto.randomUUID();
        const inserted = await tx
          .insertInto('file_objects')
          .values({
            tenant_id: input.tenantId,
            file_id: rf.id,
            file_version: rf.next_version,
            version_id: nextVersionId,
            mime_type: prevObj.mime_type,
            object_key: prevObj.object_key,
            content_sha256: prevObj.content_sha256,
            blob_sha256: prevObj.blob_sha256,
            size_bytes: prevObj.size_bytes,
            created_by: input.actorId,
            created_at: objNow,
          })
          .onConflict((oc) =>
            oc.columns(['tenant_id', 'file_id', 'file_version']).doNothing()
          )
          .returning('version_id')
          .executeTakeFirst();
        const resolvedVersionId =
          inserted?.version_id ??
          (
            await tx
              .selectFrom('file_objects')
              .select('version_id')
              .where('tenant_id', '=', input.tenantId)
              .where('file_id', '=', rf.id)
              .where('file_version', '=', rf.next_version)
              .executeTakeFirst()
          )?.version_id;
        if (resolvedVersionId) {
          await tx
            .updateTable('files')
            .set({ current_version_id: resolvedVersionId })
            .where('tenant_id', '=', input.tenantId)
            .where('id', '=', rf.id)
            .where('version', '=', rf.next_version)
            .execute();
          const fileMeta = await tx
            .selectFrom('files')
            .select(['folder_id', 'classification'])
            .where('tenant_id', '=', input.tenantId)
            .where('id', '=', rf.id)
            .executeTakeFirst();
          if (fileMeta) {
            await carryForwardOrSnapshotVersionRetentionInTx(tx, {
              tenantId: input.tenantId,
              fileId: rf.id,
              sourceVersionId: prevObj.version_id,
              targetVersionId: resolvedVersionId,
              targetFileVersion: rf.next_version,
              folderId: fileMeta.folder_id,
              classification: fileMeta.classification,
              anchoredAt: objNow,
            });
          }
        }
      }
    }

    escalateConfidential =
      raisedFolders.rows.length > 0 || raisedFiles.rows.length > 0;
  }

  // Advance tenant authorization generation whenever subtree ancestry changes so stale cursors are rejected.
  if (source.parent_id !== input.targetParentId) {
    await sql`
      UPDATE tenants
         SET authz_epoch = authz_epoch + 1,
             updated_at = now()
       WHERE id = ${input.tenantId}
    `.execute(tx);
  }

  const operationId = crypto.randomUUID();
  const moveScopeSnapshot: AuditScopeSnapshot = {
    tenantId: input.tenantId,
    targetType: 'folder',
    targetId: input.folderId,
    actorId: input.actorId,
    classification: escalateConfidential ? targetFloor : source.classification,
    parentId: input.targetParentId,
    capturedAt: new Date().toISOString(),
  };

  await recordAuditLog(tx, {
    tenantId: input.tenantId,
    operationId,
    actorId: input.actorId,
    actorEmail: input.actorEmail,
    actorIp: input.actorIp,
    action: 'folder.move',
    targetType: 'folder',
    targetId: input.folderId,
    status: 'allowed',
    scopeSnapshot: moveScopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      fromParentId: source.parent_id,
      toParentId: input.targetParentId,
      fromDepth: source.depth,
      toDepth: newRootDepth,
      classificationEscalated: escalateConfidential,
      ...(promotedOwnerPermissionId
        ? { promotedOwnerPermissionId, ownerExpiryCleared }
        : {}),
    },
  });

  const { outboxEventId } = await enqueueOutboxEvent(
    tx,
    {
      tenantId: input.tenantId,
      operationId,
      eventType: 'folder.moved',
      sink: 'retraced',
      scopeSnapshot: moveScopeSnapshot,
      payload: {
        folderId: input.folderId,
        actorId: input.actorId,
        fromParentId: source.parent_id,
        toParentId: input.targetParentId,
        classificationEscalated: escalateConfidential,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  await ingestSourceActivityEvent(tx, {
    tenantId: input.tenantId,
    itemType: 'folder',
    itemId: input.folderId,
    family: 'activity',
    eventType: 'folder.moved',
    audience: 'participants',
    actorKind: 'user',
    actorId: input.actorId,
    actorLabel: input.actorDisplayName ?? input.actorId,
    summary: `フォルダ「${source.name}」を移動しました`,
    sourceName: 'files-oltp',
    sourceEventId: operationId,
  });

  const result: MoveFolderResult = {
    folderId: input.folderId,
    operationId,
    parentId: input.targetParentId,
    depth: newRootDepth,
    version: updatedVersion,
    classificationEscalated: escalateConfidential,
    outboxEventId,
  };

  if (input.idempotencyKey) {
    await tx
      .insertInto('operation_idempotency')
      .values({
        tenant_id: input.tenantId,
        idempotency_key: input.idempotencyKey,
        actor_id: input.actorId,
        operation_id: operationId,
        action: 'folder.move',
        payload_hash: payloadHash,
        result_json: result as unknown as Record<string, unknown>,
      })
      .execute();
  }

  if (input.beforeCommitHook) {
    await input.beforeCommitHook(tx);
  }

  return result;
}
