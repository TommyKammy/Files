import crypto from 'node:crypto';
import { sql, type Kysely, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import {
  AiConcurrencyLimitError,
  AiExternalEgressBlockedError,
  AiLocalModelUnavailableError,
  AiProviderUnavailableError,
  classifyAiDataScope,
  evaluateAutoApplyPolicy,
  isRouteAllowedForScope,
  type AiDataScope,
  type AiDestinationZone,
  type AiModelRuntime,
  type AiSuggestibleLabel,
  type TenantAiPolicy,
} from '../domain/ai-egress-guard.js';
import {
  can,
  CLASSIFICATION_RANK,
  pickStricterClassification,
  type ClassificationLabel,
} from '../domain/capabilities.js';
import {
  assertAuditCapacityAvailable,
  enqueueOutboxEvent,
  recordAuditLog,
  type AuditScopeSnapshot,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import {
  resolveTargetAccess,
  type OltpAuthUser,
} from './authorization-repository.js';
import { carryForwardFileObjectMappingInTx } from './draflow-governance-repository.js';
import { lockTenantFolderHierarchy, OltpDomainError } from './folder-repository.js';
import {
  checkDetachedClassificationRetentionInTx,
  formatPurgeProtectionMessage,
} from './legal-hold-repository.js';
import { lockTenantSyncFeed } from './sync-repository.js';
import { resolveEffectiveFolderAiPolicyInTx } from './folder-ai-policy-repository.js';

export interface AiGovernanceDeps {
  boss?: PgBoss;
  aiRuntime?: AiModelRuntime;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  onBeforeFinalCommit?: () => Promise<void> | void;
}

export interface AiClassificationSuggestionDto {
  id: string;
  operationId: string;
  fileId: string;
  fileVersion: string;
  suggestedLabel: AiSuggestibleLabel;
  confidence: number;
  reason: string;
  dataScope: AiDataScope;
  destinationZone: AiDestinationZone;
  routeId: string;
  modelName: string;
  status: 'pending_review' | 'auto_applied' | 'accepted' | 'rejected';
  autoApplied: boolean;
  replayed?: boolean;
  createdAt: string;
}

const DEFAULT_TENANT_AI_POLICY: TenantAiPolicy = {
  mode: 'disabled',
  allowInternalExternalCloud: false,
  allowPublicExternalCloud: false,
  autoApplyThreshold: null,
  approvedExternalRegions: [],
  maxConcurrentRequests: 4,
  dailyRequestBudget: 1000,
};

function scopeForFile(
  tenantId: string,
  fileId: string,
  actorId: string,
  classification: ClassificationLabel
): AuditScopeSnapshot {
  return {
    tenantId,
    targetType: 'file',
    targetId: fileId,
    actorId,
    classification,
    capturedAt: new Date().toISOString(),
  };
}

async function ensureActiveUserInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser
): Promise<OltpAuthUser> {
  const row = await tx
    .selectFrom('users')
    .select(['id', 'tenant_id', 'email', 'role', 'user_type', 'status'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', user.id)
    .executeTakeFirst();
  if (!row || row.status !== 'active') {
    throw new OltpDomainError('FORBIDDEN', 403, 'Active user required');
  }
  return {
    id: row.id,
    tenantId: row.tenant_id,
    email: row.email,
    role: row.role,
    userType: row.user_type,
    status: row.status,
    ...(user.apiToken ? { apiToken: user.apiToken } : {}),
  };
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

async function resolveAncestorFloorInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string | null
): Promise<{ floor: ClassificationLabel; folderPath: string; deletedAncestor: boolean }> {
  if (!folderId) {
    return { floor: 'unset', folderPath: '/', deletedAncestor: false };
  }
  const ancestors = await tx
    .selectFrom('folder_closures as fc')
    .innerJoin('folders as f', (join) =>
      join
        .onRef('f.tenant_id', '=', 'fc.tenant_id')
        .onRef('f.id', '=', 'fc.ancestor_id')
    )
    .select(['f.name', 'f.classification', 'f.deleted_at', 'fc.depth'])
    .where('fc.tenant_id', '=', tenantId)
    .where('fc.descendant_id', '=', folderId)
    .orderBy('fc.depth', 'desc')
    .execute();

  if (ancestors.length === 0) {
    return { floor: 'unset', folderPath: '/', deletedAncestor: true };
  }
  let floor: ClassificationLabel = 'unset';
  let deletedAncestor = false;
  const names: string[] = [];
  for (const row of ancestors) {
    if (row.deleted_at !== null) {
      deletedAncestor = true;
    }
    floor = pickStricterClassification(floor, row.classification);
    names.push(row.name);
  }
  return {
    floor,
    folderPath: `/${names.join('/')}`,
    deletedAncestor,
  };
}

async function loadTenantAiPolicyInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<TenantAiPolicy> {
  const row = await tx
    .selectFrom('tenant_policies')
    .select([
      'ai_classification_mode',
      'ai_allow_internal_external_cloud',
      'ai_allow_public_external_cloud',
      'ai_auto_apply_threshold',
      'ai_approved_external_regions',
      'ai_max_concurrent_requests',
      'ai_daily_request_budget',
    ])
    .where('tenant_id', '=', tenantId)
    .executeTakeFirst();

  if (!row) {
    return DEFAULT_TENANT_AI_POLICY;
  }
  return {
    mode: row.ai_classification_mode,
    allowInternalExternalCloud: row.ai_allow_internal_external_cloud,
    allowPublicExternalCloud: row.ai_allow_public_external_cloud,
    autoApplyThreshold: row.ai_auto_apply_threshold,
    approvedExternalRegions: row.ai_approved_external_regions ?? [],
    maxConcurrentRequests: row.ai_max_concurrent_requests,
    dailyRequestBudget: row.ai_daily_request_budget,
  };
}

async function recordAiAuditAndOutboxInTx(
  tx: Transaction<OltpDatabase>,
  deps: AiGovernanceDeps,
  input: {
    tenantId: string;
    operationId: string;
    outboxOperationId?: string;
    fileId: string;
    actorId: string;
    actorEmail: string;
    actorIp?: string;
    correlationId?: string;
    action: string;
    status: 'allowed' | 'blocked' | 'failed';
    classification: ClassificationLabel;
    metadata: Record<string, unknown>;
  }
): Promise<void> {
  const scope = scopeForFile(input.tenantId, input.fileId, input.actorId, input.classification);
  await recordAuditLog(tx, {
    tenantId: input.tenantId,
    operationId: input.operationId,
    actorId: input.actorId,
    actorEmail: input.actorEmail,
    actorIp: input.actorIp,
    action: input.action,
    targetType: 'file',
    targetId: input.fileId,
    status: input.status,
    correlationId: input.correlationId,
    scopeSnapshot: scope,
    metadata: input.metadata,
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: input.tenantId,
      operationId: input.outboxOperationId ?? input.operationId,
      sink: 'retraced',
      eventType: input.action,
      scopeSnapshot: scope,
      payload: {
        operationId: input.operationId,
        action: input.action,
        status: input.status,
        fileId: input.fileId,
        actorId: input.actorId,
        ...input.metadata,
      },
    },
    deps.boss,
    { capacityPolicy: deps.auditCapacityPolicy }
  );
}

function mapSuggestionRow(
  row: {
    id: string;
    operation_id: string;
    file_id: string;
    file_version: string;
    suggested_label: AiSuggestibleLabel;
    confidence: number;
    reason: string;
    data_scope: AiDataScope;
    destination_zone: AiDestinationZone;
    route_id: string;
    model_name: string;
    status: 'pending_review' | 'auto_applied' | 'accepted' | 'rejected';
    created_at: Date;
  },
  replayed = false
): AiClassificationSuggestionDto {
  return {
    id: row.id,
    operationId: row.operation_id,
    fileId: row.file_id,
    fileVersion: row.file_version,
    suggestedLabel: row.suggested_label,
    confidence: row.confidence,
    reason: row.reason,
    dataScope: row.data_scope,
    destinationZone: row.destination_zone,
    routeId: row.route_id,
    modelName: row.model_name,
    status: row.status,
    autoApplied: row.status === 'auto_applied',
    ...(replayed ? { replayed: true } : {}),
    createdAt: row.created_at.toISOString(),
  };
}

/**
 * 3-phase guarded AI classification use case (`AI-01` / `AI-02` / `AI-03`, `AC-30`–`AC-32`).
 * - Phase 1 (short TX): idempotency, live authz, quarantine/deleted/ancestor-floor check,
 *   daily budget lock, egress policy evaluation & audit-on-block, ledger reservation.
 * - Phase 2 (no TX): dispatches via `AiModelRuntime` (zero `local_closed -> external_cloud`
 *   fallback, `redirect: 'manual'`, per-attempt scope re-validation).
 * - Phase 3 (short TX): live authz + version re-check (`SEC-08`), atomic suggestion insert,
 *   no auto-apply for `'public'`, audit + Retraced outbox.
 */
export async function classifyFileWithAiGuard(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    fileId: string;
    operationId: string;
    excerpt?: string | null;
    excerptSource?: 'server_verified' | 'caller_supplied';
    preferredRouteId?: string;
    allowExternalPreferredRoute?: boolean;
    actorIp?: string;
    correlationId?: string;
  },
  deps: AiGovernanceDeps
): Promise<AiClassificationSuggestionDto> {
  const operationId = input.operationId.trim();
  if (!operationId || operationId.length > 128) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'operationId must be 1..128 characters');
  }

  type Phase1Result =
    | { kind: 'replay'; dto: AiClassificationSuggestionDto }
    | { kind: 'denied'; error: OltpDomainError }
    | {
        kind: 'proceed';
        ledgerId: string;
        activeUser: OltpAuthUser;
        fileVersion: string;
        versionId: string | null;
        fileClassification: ClassificationLabel;
        ancestorFloor: ClassificationLabel;
        policyVersion: string;
        allowedRouteIds: string[] | null;
        effectiveAiMode: 'disabled' | 'metadata_only' | 'content_excerpt';
        dataScope: AiDataScope;
        tenantPolicy: TenantAiPolicy;
        context: {
          fileName: string;
          extension: string | null;
          mimeType: string;
          sizeBytes: number;
          folderPath: string;
          uploaderEmail: string;
          excerpt: string | null;
        };
      };

  const phase1 = await withTenantTransaction(db, user.tenantId, async (tx): Promise<Phase1Result> => {
    const activeUser = await ensureActiveUserInTx(tx, user);

    // Pre-LLM authorization (`AI-02` / `AC-17`): verify caller can edit classification AND preview file.
    const access = await resolveTargetAccess(tx, activeUser, 'file', input.fileId);
    if (
      !access?.exists ||
      !can(access.capabilities, 'classification.edit') ||
      !can(access.capabilities, 'item.preview')
    ) {
      throw new OltpDomainError(
        access?.exists ? 'FORBIDDEN' : 'NOT_FOUND',
        access?.exists ? 403 : 404,
        access?.exists ? 'Insufficient permissions to classify file' : 'File not found'
      );
    }

    // Serialize concurrent requests sharing (tenant_id, operation_id) before checking replay/reservation.
    // Always acquire `ai_op` lock before `ai_budget` lock to preserve strict lock ordering.
    const opLockKey = `ai_op:${activeUser.tenantId}:${operationId}`;
    await sql`SELECT pg_advisory_xact_lock(hashtextextended(${opLockKey}, 0))`.execute(tx);

    // Idempotent replay check (`AC-32`) — after live authz check!
    const existing = await tx
      .selectFrom('ai_classification_suggestions')
      .select([
        'id',
        'operation_id',
        'file_id',
        'file_version',
        'suggested_label',
        'confidence',
        'reason',
        'data_scope',
        'destination_zone',
        'route_id',
        'model_name',
        'status',
        'created_at',
      ])
      .where('tenant_id', '=', activeUser.tenantId)
      .where('operation_id', '=', operationId)
      .executeTakeFirst();

    if (existing) {
      if (existing.file_id !== input.fileId) {
        throw new OltpDomainError(
          'OPERATION_ID_CONFLICT',
          409,
          'operationId is already bound to a different file'
        );
      }
      return { kind: 'replay', dto: mapSuggestionRow(existing, true) };
    }

    // Reserve check against existing/in-progress ledger rows for this tenant-scoped operationId.
    const existingLedgerRows = await tx
      .selectFrom('ai_usage_ledger')
      .select(['file_id', 'outcome'])
      .where('tenant_id', '=', activeUser.tenantId)
      .where('operation_id', '=', operationId)
      .execute();

    if (existingLedgerRows.some((row) => row.file_id !== input.fileId)) {
      throw new OltpDomainError(
        'OPERATION_ID_CONFLICT',
        409,
        'operationId is already bound to a different file'
      );
    }
    if (existingLedgerRows.some((row) => row.outcome === 'pending')) {
      throw new OltpDomainError(
        'OPERATION_IN_PROGRESS',
        409,
        'AI classification for this operationId is already in progress'
      );
    }

    // Serialize daily budget check per tenant (`AI-01`) BEFORE locking/reading `files`
    // so lock order is strictly `ai_op -> ai_budget -> files (FOR SHARE)`.
    const lockKey = `ai_budget:${activeUser.tenantId}`;
    await sql`SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`.execute(tx);

    const fileRow = await tx
      .selectFrom('files')
      .select([
        'id',
        'folder_id',
        'name',
        'extension',
        'mime_type',
        'size_bytes',
        'upload_state',
        'classification',
        'version',
        'created_by',
        'deleted_at',
      ])
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', input.fileId)
      .forShare()
      .executeTakeFirst();

    if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
      throw new OltpDomainError('NOT_FOUND', 404, 'Active file not found');
    }

    // Re-verify live authz AFTER locking `files` FOR SHARE so concurrent moves/reclassifications
    // cannot swap folder/classification between authz check and scope reservation.
    const accessLocked = await resolveTargetAccess(tx, activeUser, 'file', input.fileId);
    if (
      !accessLocked?.exists ||
      accessLocked.deletedAt !== null ||
      !can(accessLocked.capabilities, 'classification.edit') ||
      !can(accessLocked.capabilities, 'item.preview')
    ) {
      throw new OltpDomainError(
        accessLocked?.exists && accessLocked.deletedAt === null ? 'FORBIDDEN' : 'NOT_FOUND',
        accessLocked?.exists && accessLocked.deletedAt === null ? 403 : 404,
        accessLocked?.exists && accessLocked.deletedAt === null
          ? 'Insufficient permissions to classify file'
          : 'File not found'
      );
    }

    if (await isFileQuarantinedInTx(tx, activeUser.tenantId, fileRow.id)) {
      throw new OltpDomainError('FILE_QUARANTINED', 403, 'Quarantined files cannot be sent to AI');
    }

    const ancestor = await resolveAncestorFloorInTx(tx, activeUser.tenantId, fileRow.folder_id);
    if (ancestor.deletedAncestor) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Parent folder is deleted');
    }

    const folderPolicyRes = await resolveEffectiveFolderAiPolicyInTx(
      tx,
      activeUser.tenantId,
      fileRow.folder_id
    );
    if (!folderPolicyRes.ok) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Parent folder is deleted');
    }
    const tenantPolicy: TenantAiPolicy = {
      ...folderPolicyRes.tenantPolicy,
      mode: folderPolicyRes.effectivePolicy.effectiveAiMode,
    };
    const effectiveAllowedRouteIds = folderPolicyRes.effectivePolicy.effectiveAllowedRouteIds;
    const effectivePolicyVersion = folderPolicyRes.effectivePolicy.policyVersion;
    const fileObjRow = await tx
      .selectFrom('file_objects')
      .select('version_id')
      .where('tenant_id', '=', activeUser.tenantId)
      .where('file_id', '=', fileRow.id)
      .where('file_version', '=', fileRow.version)
      .executeTakeFirst();
    const versionId = fileObjRow?.version_id ?? null;

    if (tenantPolicy.mode === 'disabled') {
      await recordAiAuditAndOutboxInTx(tx, deps, {
        tenantId: activeUser.tenantId,
        operationId,
        outboxOperationId: `${operationId}:disabled:${crypto.randomUUID().slice(0, 8)}`,
        fileId: fileRow.id,
        actorId: activeUser.id,
        actorEmail: activeUser.email,
        actorIp: input.actorIp,
        correlationId: input.correlationId,
        action: 'ai.classification_disabled',
        status: 'blocked',
        classification: fileRow.classification,
        metadata: {
          mode: tenantPolicy.mode,
          policyVersion: effectivePolicyVersion,
          versionId,
          decisionReason: 'ai_mode_disabled',
        },
      });
      return {
        kind: 'denied',
        error: new OltpDomainError(
          'AI_CLASSIFICATION_DISABLED',
          403,
          'AI classification is disabled for this destination',
          { auditRecorded: true }
        ),
      };
    }

    const includesExcerpt =
      tenantPolicy.mode === 'content_excerpt' &&
      typeof input.excerpt === 'string' &&
      input.excerpt.trim().length > 0;
    const dataScope = classifyAiDataScope({
      fileClassification: fileRow.classification,
      ancestorFloorClassification: ancestor.floor,
      isQuarantined: false,
      isDeleted: false,
      includesExcerpt,
      excerptSource: input.excerptSource,
      tenantPolicy,
    });

    const dayStart = new Date();
    dayStart.setUTCHours(0, 0, 0, 0);
    const usageRes = await tx
      .selectFrom('ai_usage_ledger')
      .select((eb) => eb.fn.countAll<string>().as('cnt'))
      .where('tenant_id', '=', activeUser.tenantId)
      .where('created_at', '>=', dayStart)
      .where('outcome', 'in', ['pending', 'allowed', 'failed', 'stale_discarded'])
      .executeTakeFirstOrThrow();
    if (Number(usageRes.cnt) >= tenantPolicy.dailyRequestBudget) {
      await recordAiAuditAndOutboxInTx(tx, deps, {
        tenantId: activeUser.tenantId,
        operationId,
        outboxOperationId: `${operationId}:budget:${crypto.randomUUID().slice(0, 8)}`,
        fileId: fileRow.id,
        actorId: activeUser.id,
        actorEmail: activeUser.email,
        actorIp: input.actorIp,
        correlationId: input.correlationId,
        action: 'ai.budget_exceeded',
        status: 'blocked',
        classification: fileRow.classification,
        metadata: {
          dataScope,
          dailyRequestBudget: tenantPolicy.dailyRequestBudget,
          versionId,
          policyVersion: effectivePolicyVersion,
          decisionReason: 'daily_budget_exceeded',
        },
      });
      return {
        kind: 'denied',
        error: new OltpDomainError(
          'AI_BUDGET_EXCEEDED',
          429,
          'Tenant daily AI classification request budget exceeded'
        ),
      };
    }

    if (!deps.aiRuntime) {
      return {
        kind: 'denied',
        error: new OltpDomainError(
          'AI_PROVIDER_UNAVAILABLE',
          503,
          'AI classification runtime is not configured'
        ),
      };
    }

    const plan = deps.aiRuntime.planForScope(dataScope, tenantPolicy, input.preferredRouteId, {
      allowExternalPreferredRoute: input.allowExternalPreferredRoute,
      allowedRouteIds: effectiveAllowedRouteIds,
    });
    if (plan.allowedRoutes.length === 0) {
      const ledgerId = crypto.randomUUID();
      await tx
        .insertInto('ai_usage_ledger')
        .values({
          id: ledgerId,
          tenant_id: activeUser.tenantId,
          operation_id: operationId,
          actor_id: activeUser.id,
          file_id: fileRow.id,
          data_scope: dataScope,
          destination_zone: null,
          route_id: null,
          outcome: 'blocked_egress',
        })
        .execute();

      await recordAiAuditAndOutboxInTx(tx, deps, {
        tenantId: activeUser.tenantId,
        operationId,
        outboxOperationId: `${operationId}:blocked:${ledgerId}`,
        fileId: fileRow.id,
        actorId: activeUser.id,
        actorEmail: activeUser.email,
        actorIp: input.actorIp,
        correlationId: input.correlationId,
        action: 'ai.egress_blocked',
        status: 'blocked',
        classification: fileRow.classification,
        metadata: {
          dataScope,
          fileClassification: fileRow.classification,
          ancestorFloor: ancestor.floor,
          includesExcerpt,
          blockedReason: plan.blockedReason ?? 'EXTERNAL_EGRESS_BLOCKED',
          mode: tenantPolicy.mode,
          policyVersion: effectivePolicyVersion,
          versionId,
          decisionReason: plan.blockedReason ?? 'EXTERNAL_EGRESS_BLOCKED',
        },
      });
      return {
        kind: 'denied',
        error: new OltpDomainError(
          'AI_EXTERNAL_EGRESS_BLOCKED',
          403,
          'External cloud AI egress is forbidden for this file classification',
          { auditRecorded: true }
        ),
      };
    }

    // Pre-dispatch audit capacity guard (`OBS-01`): fail fast before reserving budget or calling LLM.
    await assertAuditCapacityAvailable(tx, activeUser.tenantId, deps.auditCapacityPolicy, 'retraced');

    const ledgerId = crypto.randomUUID();
    await tx
      .insertInto('ai_usage_ledger')
      .values({
        id: ledgerId,
        tenant_id: activeUser.tenantId,
        operation_id: operationId,
        actor_id: activeUser.id,
        file_id: fileRow.id,
        data_scope: dataScope,
        destination_zone: null,
        route_id: null,
        outcome: 'pending',
      })
      .execute();

    const uploaderRow = await tx
      .selectFrom('users')
      .select('email')
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', fileRow.created_by)
      .executeTakeFirst();

    return {
      kind: 'proceed',
      ledgerId,
      activeUser,
      fileVersion: fileRow.version,
      versionId,
      fileClassification: fileRow.classification,
      ancestorFloor: ancestor.floor,
      policyVersion: effectivePolicyVersion,
      allowedRouteIds: effectiveAllowedRouteIds,
      effectiveAiMode: tenantPolicy.mode,
      dataScope,
      tenantPolicy,
      context: {
        fileName: fileRow.name,
        extension: fileRow.extension,
        mimeType: fileRow.mime_type,
        sizeBytes: Number(fileRow.size_bytes),
        folderPath: ancestor.folderPath,
        uploaderEmail: uploaderRow?.email ?? 'unknown',
        excerpt: includesExcerpt ? input.excerpt! : null,
      },
    };
  });

  if (phase1.kind === 'replay') {
    return phase1.dto;
  }
  if (phase1.kind === 'denied') {
    throw phase1.error;
  }

  // Phase 2: External/Local model dispatch strictly OUTSIDE PostgreSQL transaction.
  let dispatchResult;
  try {
    dispatchResult = await deps.aiRuntime!.classify({
      tenantId: phase1.activeUser.tenantId,
      dataScope: phase1.dataScope,
      tenantPolicy: phase1.tenantPolicy,
      context: phase1.context,
      preferredRouteId: input.preferredRouteId,
      allowExternalPreferredRoute: input.allowExternalPreferredRoute,
      allowedRouteIds: phase1.allowedRouteIds,
    });
  } catch (err) {
    const mappedError =
      err instanceof AiExternalEgressBlockedError
        ? new OltpDomainError('AI_EXTERNAL_EGRESS_BLOCKED', 403, err.message, {
            auditRecorded: true,
          })
        : err instanceof AiLocalModelUnavailableError
          ? new OltpDomainError('AI_LOCAL_MODEL_UNAVAILABLE', 503, err.message)
          : err instanceof AiConcurrencyLimitError
            ? new OltpDomainError('AI_CONCURRENCY_LIMIT_EXCEEDED', 429, err.message)
            : err instanceof AiProviderUnavailableError
              ? new OltpDomainError('AI_PROVIDER_UNAVAILABLE', 503, err.message)
              : new OltpDomainError(
                  'AI_PROVIDER_UNAVAILABLE',
                  503,
                  'AI classification dispatch failed'
                );
    if (err instanceof AiConcurrencyLimitError) {
      // Pre-dispatch rejection: release the pending reservation so it does not consume daily budget
      // or block retries, while retaining a durable audit + Retraced outbox event.
      try {
        await withTenantTransaction(db, phase1.activeUser.tenantId, async (tx) => {
          await tx
            .deleteFrom('ai_usage_ledger')
            .where('tenant_id', '=', phase1.activeUser.tenantId)
            .where('id', '=', phase1.ledgerId)
            .where('outcome', '=', 'pending')
            .execute();
          await recordAiAuditAndOutboxInTx(tx, deps, {
            tenantId: phase1.activeUser.tenantId,
            operationId,
            outboxOperationId: `${operationId}:concurrency:${phase1.ledgerId}`,
            fileId: input.fileId,
            actorId: phase1.activeUser.id,
            actorEmail: phase1.activeUser.email,
            actorIp: input.actorIp,
            correlationId: input.correlationId,
            action: 'ai.concurrency_limited',
            status: 'blocked',
            classification: phase1.fileClassification,
            metadata: {
              dataScope: phase1.dataScope,
              errorCode: mappedError.code,
              versionId: phase1.versionId,
              policyVersion: phase1.policyVersion,
              decisionReason: 'concurrency_limit_exceeded',
            },
          });
        });
      } catch (bookkeepingErr) {
        // Best-effort reservation release even when audit/outbox write halts (e.g. AuditCapacityExceededError).
        try {
          await withTenantTransaction(db, phase1.activeUser.tenantId, async (tx) => {
            await tx
              .deleteFrom('ai_usage_ledger')
              .where('tenant_id', '=', phase1.activeUser.tenantId)
              .where('id', '=', phase1.ledgerId)
              .where('outcome', '=', 'pending')
              .execute();
          });
        } catch {
          // Preserve bookkeeping error.
        }
        throw bookkeepingErr;
      }
      throw mappedError;
    }

    const outcome =
      err instanceof AiExternalEgressBlockedError ? 'blocked_egress' : 'failed';
    try {
      await withTenantTransaction(db, phase1.activeUser.tenantId, async (tx) => {
        await tx
          .updateTable('ai_usage_ledger')
          .set({ outcome })
          .where('tenant_id', '=', phase1.activeUser.tenantId)
          .where('id', '=', phase1.ledgerId)
          .execute();
        await recordAiAuditAndOutboxInTx(tx, deps, {
          tenantId: phase1.activeUser.tenantId,
          operationId,
          outboxOperationId: `${operationId}:${outcome}:${phase1.ledgerId}`,
          fileId: input.fileId,
          actorId: phase1.activeUser.id,
          actorEmail: phase1.activeUser.email,
          actorIp: input.actorIp,
          correlationId: input.correlationId,
          action:
            outcome === 'blocked_egress' ? 'ai.egress_blocked' : 'ai.classification_failed',
          status: outcome === 'blocked_egress' ? 'blocked' : 'failed',
          classification: phase1.fileClassification,
          metadata: {
            dataScope: phase1.dataScope,
            errorCode: mappedError.code,
            versionId: phase1.versionId,
            policyVersion: phase1.policyVersion,
            decisionReason: mappedError.code.toLowerCase(),
          },
        });
      });
    } catch (bookkeepingErr) {
      // Best-effort reservation recovery even when failure audit/outbox rolls back.
      try {
        await withTenantTransaction(db, phase1.activeUser.tenantId, async (tx) => {
          await tx
            .updateTable('ai_usage_ledger')
            .set({ outcome })
            .where('tenant_id', '=', phase1.activeUser.tenantId)
            .where('id', '=', phase1.ledgerId)
            .where('outcome', '=', 'pending')
            .execute();
        });
      } catch {
        // Preserve bookkeeping error.
      }
      throw bookkeepingErr;
    }
    throw mappedError;
  }

  if (deps.onBeforeFinalCommit) {
    await deps.onBeforeFinalCommit();
  }

  // Phase 3: Re-verify live authz + file version (`SEC-08`) and commit suggestion atomically.
  type Phase3Result =
    | { kind: 'ok'; dto: AiClassificationSuggestionDto }
    | { kind: 'denied'; error: OltpDomainError };

  let phase3: Phase3Result;
  try {
    phase3 = await withTenantTransaction(db, phase1.activeUser.tenantId, async (tx): Promise<Phase3Result> => {
      // Hold exclusive hierarchy lock before locking `files` / updating `tenants.authz_epoch` (`R3-P1-02` Cycle B).
      await lockTenantFolderHierarchy(tx, phase1.activeUser.tenantId);
      const activeNow = await ensureActiveUserInTx(tx, phase1.activeUser);
      const fileNow = await tx
        .selectFrom('files')
        .select(['id', 'folder_id', 'classification', 'version', 'deleted_at', 'upload_state', 'created_at'])
        .where('tenant_id', '=', activeNow.tenantId)
        .where('id', '=', input.fileId)
        .forUpdate()
        .executeTakeFirst();
      const accessNow = await resolveTargetAccess(tx, activeNow, 'file', input.fileId);
    const quarantinedNow = fileNow
      ? await isFileQuarantinedInTx(tx, activeNow.tenantId, fileNow.id)
      : false;
    const ancestorNow = fileNow
      ? await resolveAncestorFloorInTx(tx, activeNow.tenantId, fileNow.folder_id)
      : null;

    const folderPolicyNowRes = fileNow
      ? await resolveEffectiveFolderAiPolicyInTx(tx, activeNow.tenantId, fileNow.folder_id)
      : { ok: false as const, reason: 'folder_or_ancestor_unavailable' as const };
    const policyNow: TenantAiPolicy = folderPolicyNowRes.ok
      ? {
          ...folderPolicyNowRes.tenantPolicy,
          mode: folderPolicyNowRes.effectivePolicy.effectiveAiMode,
        }
      : await loadTenantAiPolicyInTx(tx, activeNow.tenantId);
    const allowedRouteIdsNow = folderPolicyNowRes.ok
      ? folderPolicyNowRes.effectivePolicy.effectiveAllowedRouteIds
      : [];
    const allowedRouteSetNow =
      allowedRouteIdsNow !== null ? new Set(allowedRouteIdsNow) : null;
    const usedRoute = deps.aiRuntime?.registry.routes.find((r) => r.id === dispatchResult.routeId);
    const dataScopeNow =
      fileNow && ancestorNow
        ? classifyAiDataScope({
            fileClassification: fileNow.classification,
            ancestorFloorClassification: ancestorNow.floor,
            isQuarantined: quarantinedNow,
            isDeleted: fileNow.deleted_at !== null || ancestorNow.deletedAncestor,
            includesExcerpt: Boolean(phase1.context.excerpt),
            excerptSource: input.excerptSource,
            tenantPolicy: policyNow,
          })
        : 'prohibited_unknown';
    const excerptModeTightened =
      Boolean(phase1.context.excerpt) && policyNow.mode !== 'content_excerpt';
    const policyTightened =
      !folderPolicyNowRes.ok ||
      policyNow.mode === 'disabled' ||
      excerptModeTightened ||
      !usedRoute ||
      (allowedRouteSetNow !== null && !allowedRouteSetNow.has(usedRoute.id)) ||
      !isRouteAllowedForScope(dataScopeNow, usedRoute, policyNow);
    const ancestorChanged = !ancestorNow || ancestorNow.floor !== phase1.ancestorFloor;

    const authzRevoked =
      !accessNow?.exists ||
      !can(accessNow.capabilities, 'classification.edit') ||
      !can(accessNow.capabilities, 'item.preview');
    const fileChanged =
      !fileNow ||
      fileNow.deleted_at !== null ||
      accessNow?.deletedAt !== null ||
      ancestorNow === null ||
      ancestorNow.deletedAncestor ||
      fileNow.upload_state !== 'active' ||
      quarantinedNow ||
      fileNow.version !== phase1.fileVersion ||
      ancestorChanged ||
      policyTightened;

    if (authzRevoked || fileChanged) {
      await tx
        .updateTable('ai_usage_ledger')
        .set({
          outcome: 'stale_discarded',
          destination_zone: dispatchResult.zone,
          route_id: dispatchResult.routeId,
        })
        .where('tenant_id', '=', activeNow.tenantId)
        .where('id', '=', phase1.ledgerId)
        .execute();
      await recordAiAuditAndOutboxInTx(tx, deps, {
        tenantId: activeNow.tenantId,
        operationId,
        outboxOperationId: `${operationId}:stale:${phase1.ledgerId}`,
        fileId: input.fileId,
        actorId: activeNow.id,
        actorEmail: activeNow.email,
        actorIp: input.actorIp,
        correlationId: input.correlationId,
        action: 'ai.suggestion_discarded_stale',
        status: 'blocked',
        classification: fileNow?.classification ?? phase1.fileClassification,
        metadata: {
          reason: authzRevoked
            ? 'authz_revoked'
            : excerptModeTightened
              ? 'ai_mode_tightened_from_excerpt'
              : policyTightened
                ? 'policy_tightened_during_inference'
                : 'file_state_changed',
          decisionReason: authzRevoked
            ? 'authz_revoked'
            : excerptModeTightened
              ? 'ai_mode_tightened_from_excerpt'
              : policyTightened
                ? 'policy_tightened_during_inference'
                : 'file_state_changed',
          versionId: phase1.versionId,
          policyVersion: folderPolicyNowRes.ok
            ? folderPolicyNowRes.effectivePolicy.policyVersion
            : phase1.policyVersion,
          destinationZone: dispatchResult.zone,
          routeId: dispatchResult.routeId,
        },
      });
      return {
        kind: 'denied',
        error: new OltpDomainError(
          authzRevoked ? 'FORBIDDEN' : 'STALE_CONTEXT',
          authzRevoked ? 403 : 409,
          authzRevoked
            ? 'Permissions revoked during AI classification; suggestion discarded'
            : 'File changed during AI classification; suggestion discarded',
          { auditRecorded: true }
        ),
      };
    }

    const autoEval = evaluateAutoApplyPolicy({
      currentClassification: fileNow.classification,
      ancestorFloorClassification: ancestorNow.floor,
      suggestedLabel: dispatchResult.suggestedLabel,
      confidence: dispatchResult.confidence,
      autoApplyThreshold: policyNow.autoApplyThreshold,
    });
    let canAutoApply = autoEval.canAutoApply;
    if (canAutoApply && autoEval.effectiveSuggestedLabel !== fileNow.classification) {
      const detached = await checkDetachedClassificationRetentionInTx(tx, activeNow.tenantId, {
        fromClassification: fileNow.classification,
        toClassification: autoEval.effectiveSuggestedLabel,
        createdAt: fileNow.created_at,
        fileId: fileNow.id,
      });
      if (detached.blocked) {
        canAutoApply = false;
      }
    }

    const suggestionId = crypto.randomUUID();
    const status: 'auto_applied' | 'pending_review' = canAutoApply
      ? 'auto_applied'
      : 'pending_review';
    const now = new Date();

    const inserted = await tx
      .insertInto('ai_classification_suggestions')
      .values({
        id: suggestionId,
        tenant_id: activeNow.tenantId,
        operation_id: operationId,
        file_id: fileNow.id,
        file_version: fileNow.version,
        suggested_label: autoEval.effectiveSuggestedLabel,
        confidence: dispatchResult.confidence,
        reason: dispatchResult.reason,
        data_scope: dispatchResult.dataScope,
        destination_zone: dispatchResult.zone,
        route_id: dispatchResult.routeId,
        model_name: dispatchResult.model,
        status,
        requested_by: activeNow.id,
        decided_by: canAutoApply ? activeNow.id : null,
        decided_at: canAutoApply ? now : null,
      })
      .onConflict((oc) => oc.columns(['tenant_id', 'operation_id']).doNothing())
      .returning([
        'id',
        'operation_id',
        'file_id',
        'file_version',
        'suggested_label',
        'confidence',
        'reason',
        'data_scope',
        'destination_zone',
        'route_id',
        'model_name',
        'status',
        'created_at',
      ])
      .executeTakeFirst();

    if (!inserted) {
      await tx
        .updateTable('ai_usage_ledger')
        .set({
          outcome: 'stale_discarded',
          destination_zone: dispatchResult.zone,
          route_id: dispatchResult.routeId,
        })
        .where('tenant_id', '=', activeNow.tenantId)
        .where('id', '=', phase1.ledgerId)
        .execute();
      const existing = await tx
        .selectFrom('ai_classification_suggestions')
        .select([
          'id',
          'operation_id',
          'file_id',
          'file_version',
          'suggested_label',
          'confidence',
          'reason',
          'data_scope',
          'destination_zone',
          'route_id',
          'model_name',
          'status',
          'created_at',
        ])
        .where('tenant_id', '=', activeNow.tenantId)
        .where('operation_id', '=', operationId)
        .executeTakeFirstOrThrow();
      if (existing.file_id !== input.fileId) {
        return {
          kind: 'denied',
          error: new OltpDomainError(
            'OPERATION_ID_CONFLICT',
            409,
            'operationId is already bound to a different file'
          ),
        };
      }
      return { kind: 'ok', dto: mapSuggestionRow(existing, true) };
    }

    await tx
      .updateTable('ai_usage_ledger')
      .set({
        outcome: 'allowed',
        destination_zone: dispatchResult.zone,
        route_id: dispatchResult.routeId,
      })
      .where('tenant_id', '=', activeNow.tenantId)
      .where('id', '=', phase1.ledgerId)
      .execute();

    if (canAutoApply) {
      const updatedFile = await tx
        .updateTable('files')
        .set({
          classification: autoEval.effectiveSuggestedLabel,
          version: sql<string>`version + 1`,
          updated_by: activeNow.id,
          updated_at: now,
        })
        .where('tenant_id', '=', activeNow.tenantId)
        .where('id', '=', fileNow.id)
        .returning(['version'])
        .executeTakeFirstOrThrow();

      await carryForwardFileObjectMappingInTx(
        tx,
        activeNow.tenantId,
        fileNow.id,
        fileNow.version,
        updatedFile.version,
        activeNow.id
      );

      if (autoEval.effectiveSuggestedLabel === 'confidential') {
        await tx
          .updateTable('tenants')
          .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
          .where('id', '=', activeNow.tenantId)
          .execute();
      }

      await lockTenantSyncFeed(tx, activeNow.tenantId);
      await tx
        .insertInto('sync_changes')
        .values({
          tenant_id: activeNow.tenantId,
          entity_type: 'file',
          entity_id: fileNow.id,
          folder_id: fileNow.folder_id,
          action: 'file.updated',
          payload_json: {
            version: updatedFile.version,
            reason: 'classification',
            classification: autoEval.effectiveSuggestedLabel,
          },
        })
        .execute();
    }

    await recordAiAuditAndOutboxInTx(tx, deps, {
      tenantId: activeNow.tenantId,
      operationId,
      outboxOperationId: `${operationId}:allowed:${phase1.ledgerId}`,
      fileId: fileNow.id,
      actorId: activeNow.id,
      actorEmail: activeNow.email,
      actorIp: input.actorIp,
      correlationId: input.correlationId,
      action: canAutoApply
        ? 'ai.classification_auto_applied'
        : 'ai.classification_suggested',
      status: 'allowed',
      classification: canAutoApply
        ? autoEval.effectiveSuggestedLabel
        : fileNow.classification,
      metadata: {
        suggestionId: inserted.id,
        suggestedLabel: inserted.suggested_label,
        confidence: inserted.confidence,
        dataScope: dispatchResult.dataScope,
        destinationZone: dispatchResult.zone,
        routeId: dispatchResult.routeId,
        modelName: dispatchResult.model,
        versionId: phase1.versionId,
        policyVersion: folderPolicyNowRes.ok
          ? folderPolicyNowRes.effectivePolicy.policyVersion
          : phase1.policyVersion,
        decisionReason: canAutoApply ? 'auto_applied' : 'suggestion_pending_review',
      },
    });

      return { kind: 'ok', dto: mapSuggestionRow(inserted, false) };
    });
  } catch (phase3Err) {
    // Best-effort reservation recovery when Phase 3 rolls back (e.g. AuditCapacityExceededError or DB fault)
    // so retries with the same operationId are not permanently stuck on OPERATION_IN_PROGRESS.
    try {
      await withTenantTransaction(db, phase1.activeUser.tenantId, async (tx) => {
        await tx
          .updateTable('ai_usage_ledger')
          .set({
            outcome: 'failed',
            destination_zone: dispatchResult.zone,
            route_id: dispatchResult.routeId,
          })
          .where('tenant_id', '=', phase1.activeUser.tenantId)
          .where('id', '=', phase1.ledgerId)
          .where('outcome', '=', 'pending')
          .execute();
      });
    } catch {
      // Preserve the original Phase 3 error.
    }
    throw phase3Err;
  }

  if (phase3.kind === 'denied') {
    throw phase3.error;
  }
  return phase3.dto;
}

/**
 * Human-in-the-loop accept/reject for an AI classification suggestion (`AI-03` / `AC-32`).
 */
export async function decideAiClassificationSuggestion(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    suggestionId: string;
    decision: 'accept' | 'reject';
    expectedVersion?: string;
    requireExpectedVersion?: boolean;
    actorIp?: string;
    correlationId?: string;
  },
  deps: AiGovernanceDeps
): Promise<{
  suggestionId: string;
  fileId: string;
  status: 'accepted' | 'rejected';
  appliedClassification: ClassificationLabel | null;
}> {
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    // Hold exclusive hierarchy lock before locking `files` / updating `tenants.authz_epoch` (`R3-P1-02` Cycle B).
    await lockTenantFolderHierarchy(tx, user.tenantId);
    const activeUser = await ensureActiveUserInTx(tx, user);
    const suggestion = await tx
      .selectFrom('ai_classification_suggestions')
      .select([
        'id',
        'operation_id',
        'file_id',
        'file_version',
        'suggested_label',
        'status',
      ])
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', input.suggestionId)
      .forUpdate()
      .executeTakeFirst();

    if (!suggestion) {
      throw new OltpDomainError('NOT_FOUND', 404, 'AI suggestion not found');
    }

    const fileRow = await tx
      .selectFrom('files')
      .select(['id', 'folder_id', 'classification', 'version', 'upload_state', 'deleted_at', 'created_at'])
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', suggestion.file_id)
      .forUpdate()
      .executeTakeFirst();

    const access = await resolveTargetAccess(tx, activeUser, 'file', suggestion.file_id);
    if (!access?.exists || !can(access.capabilities, 'classification.edit')) {
      throw new OltpDomainError(
        access?.exists ? 'FORBIDDEN' : 'NOT_FOUND',
        access?.exists ? 403 : 404,
        'Insufficient permissions to decide classification suggestion'
      );
    }

    if (suggestion.status !== 'pending_review') {
      throw new OltpDomainError(
        'SUGGESTION_ALREADY_DECIDED',
        409,
        `Suggestion is already ${suggestion.status}`
      );
    }

    if (
      !fileRow ||
      fileRow.deleted_at !== null ||
      fileRow.upload_state !== 'active' ||
      access.deletedAt !== null
    ) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Target file not found');
    }
    if (await isFileQuarantinedInTx(tx, activeUser.tenantId, fileRow.id)) {
      throw new OltpDomainError(
        'FILE_QUARANTINED',
        403,
        'Quarantined files cannot be reclassified via AI suggestion'
      );
    }
    const ancestor = await resolveAncestorFloorInTx(
      tx,
      activeUser.tenantId,
      fileRow.folder_id
    );
    if (ancestor.deletedAncestor) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Parent folder is deleted');
    }
    if (input.requireExpectedVersion && input.expectedVersion === undefined) {
      throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
    }
    if (
      input.expectedVersion !== undefined &&
      String(fileRow.version) !== input.expectedVersion
    ) {
      throw new OltpDomainError(
        'VERSION_CONFLICT',
        409,
        `File version conflict: expected v${input.expectedVersion}, current is v${fileRow.version}`,
        { details: { currentVersion: String(fileRow.version) } }
      );
    }
    if (fileRow.version !== suggestion.file_version) {
      throw new OltpDomainError(
        'STALE_SUGGESTION',
        409,
        'File version changed since this AI suggestion was generated',
        {
          details: {
            currentVersion: String(fileRow.version),
            suggestionFileVersion: String(suggestion.file_version),
          },
        }
      );
    }

    const now = new Date();
    const newStatus = input.decision === 'accept' ? 'accepted' : 'rejected';
    let appliedClassification: ClassificationLabel | null = null;

    if (input.decision === 'accept') {
      if (CLASSIFICATION_RANK[suggestion.suggested_label] < CLASSIFICATION_RANK[ancestor.floor]) {
        throw new OltpDomainError(
          'CLASSIFICATION_FLOOR_VIOLATION',
          409,
          `Cannot classify file below ancestor folder floor "${ancestor.floor}"`
        );
      }
      const detachedRetention = await checkDetachedClassificationRetentionInTx(
        tx,
        activeUser.tenantId,
        {
          fromClassification: fileRow.classification,
          toClassification: suggestion.suggested_label,
          createdAt: fileRow.created_at,
          fileId: fileRow.id,
        }
      );
      if (detachedRetention.blocked) {
        throw new OltpDomainError(
          'RETENTION_POLICY_ACTIVE',
          423,
          formatPurgeProtectionMessage(detachedRetention)
        );
      }

      appliedClassification = suggestion.suggested_label;
      const updatedFile = await tx
        .updateTable('files')
        .set({
          classification: suggestion.suggested_label,
          version: sql<string>`version + 1`,
          updated_by: activeUser.id,
          updated_at: now,
        })
        .where('tenant_id', '=', activeUser.tenantId)
        .where('id', '=', fileRow.id)
        .returning(['version'])
        .executeTakeFirstOrThrow();

      await carryForwardFileObjectMappingInTx(
        tx,
        activeUser.tenantId,
        fileRow.id,
        fileRow.version,
        updatedFile.version,
        activeUser.id
      );

      if (
        suggestion.suggested_label === 'confidential' ||
        fileRow.classification === 'confidential'
      ) {
        await tx
          .updateTable('tenants')
          .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
          .where('id', '=', activeUser.tenantId)
          .execute();
      }

      await lockTenantSyncFeed(tx, activeUser.tenantId);
      await tx
        .insertInto('sync_changes')
        .values({
          tenant_id: activeUser.tenantId,
          entity_type: 'file',
          entity_id: fileRow.id,
          folder_id: fileRow.folder_id,
          action: 'file.updated',
          payload_json: {
            version: updatedFile.version,
            reason: 'classification',
            classification: suggestion.suggested_label,
          },
        })
        .execute();
    }

    await tx
      .updateTable('ai_classification_suggestions')
      .set({
        status: newStatus,
        decided_by: activeUser.id,
        decided_at: now,
      })
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', suggestion.id)
      .execute();

    await recordAiAuditAndOutboxInTx(tx, deps, {
      tenantId: activeUser.tenantId,
      operationId: `ai-decide-${suggestion.id}`,
      fileId: fileRow.id,
      actorId: activeUser.id,
      actorEmail: activeUser.email,
      actorIp: input.actorIp,
      correlationId: input.correlationId,
      action:
        input.decision === 'accept'
          ? 'ai.classification_suggestion_accepted'
          : 'ai.classification_suggestion_rejected',
      status: 'allowed',
      classification: appliedClassification ?? fileRow.classification,
      metadata: {
        suggestionId: suggestion.id,
        suggestedLabel: suggestion.suggested_label,
      },
    });

    return {
      suggestionId: suggestion.id,
      fileId: fileRow.id,
      status: newStatus,
      appliedClassification,
    };
  });
}

/**
 * Manual file classification independent of AI availability (`AI-03` / `AC-32`).
 * Succeeds even when AI is disabled, unconfigured, or experiencing an outage.
 */
export async function manualClassifyFile(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    fileId: string;
    classification: ClassificationLabel;
    expectedVersion?: string;
    requireExpectedVersion?: boolean;
    actorIp?: string;
    correlationId?: string;
  },
  deps: Omit<AiGovernanceDeps, 'aiRuntime'>
): Promise<{
  fileId: string;
  classification: ClassificationLabel;
  version: string;
}> {
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    // Hold exclusive hierarchy lock before locking `files` / updating `tenants.authz_epoch` (`R3-P1-02` Cycle B).
    await lockTenantFolderHierarchy(tx, user.tenantId);
    const activeUser = await ensureActiveUserInTx(tx, user);
    const fileRow = await tx
      .selectFrom('files')
      .select(['id', 'folder_id', 'classification', 'version', 'deleted_at', 'upload_state', 'created_at'])
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', input.fileId)
      .forUpdate()
      .executeTakeFirst();

    const access = await resolveTargetAccess(tx, activeUser, 'file', input.fileId);
    if (!access?.exists || !can(access.capabilities, 'classification.edit')) {
      throw new OltpDomainError(
        access?.exists ? 'FORBIDDEN' : 'NOT_FOUND',
        access?.exists ? 403 : 404,
        access?.exists ? 'Insufficient permissions to update classification' : 'File not found'
      );
    }

    if (!fileRow || fileRow.deleted_at !== null || access.deletedAt !== null || fileRow.upload_state !== 'active') {
      throw new OltpDomainError('NOT_FOUND', 404, 'Active file not found');
    }
    if (await isFileQuarantinedInTx(tx, activeUser.tenantId, fileRow.id)) {
      throw new OltpDomainError(
        'FILE_QUARANTINED',
        403,
        'Quarantined files cannot be manually reclassified'
      );
    }

    const ancestor = await resolveAncestorFloorInTx(tx, activeUser.tenantId, fileRow.folder_id);
    if (ancestor.deletedAncestor) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Parent folder is deleted');
    }
    if (input.requireExpectedVersion && input.expectedVersion === undefined) {
      throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
    }
    if (input.expectedVersion !== undefined && fileRow.version !== input.expectedVersion) {
      throw new OltpDomainError(
        'VERSION_CONFLICT',
        409,
        'File version does not match expectedVersion',
        { details: { currentVersion: String(fileRow.version) } }
      );
    }
    if (CLASSIFICATION_RANK[input.classification] < CLASSIFICATION_RANK[ancestor.floor]) {
      throw new OltpDomainError(
        'CLASSIFICATION_FLOOR_VIOLATION',
        409,
        `Cannot classify file below ancestor folder floor "${ancestor.floor}"`
      );
    }
    const detachedRetention = await checkDetachedClassificationRetentionInTx(
      tx,
      activeUser.tenantId,
      {
        fromClassification: fileRow.classification,
        toClassification: input.classification,
        createdAt: fileRow.created_at,
        fileId: fileRow.id,
      }
    );
    if (detachedRetention.blocked) {
      throw new OltpDomainError(
        'RETENTION_POLICY_ACTIVE',
        423,
        formatPurgeProtectionMessage(detachedRetention)
      );
    }

    const now = new Date();
    const updated = await tx
      .updateTable('files')
      .set({
        classification: input.classification,
        version: sql<string>`version + 1`,
        updated_by: activeUser.id,
        updated_at: now,
      })
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', fileRow.id)
      .returning(['id', 'classification', 'version'])
      .executeTakeFirstOrThrow();

    await carryForwardFileObjectMappingInTx(
      tx,
      activeUser.tenantId,
      fileRow.id,
      fileRow.version,
      updated.version,
      activeUser.id
    );

    if (
      fileRow.classification !== input.classification &&
      (fileRow.classification === 'confidential' || input.classification === 'confidential')
    ) {
      await tx
        .updateTable('tenants')
        .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
        .where('id', '=', activeUser.tenantId)
        .execute();
    }

    await lockTenantSyncFeed(tx, activeUser.tenantId);
    await tx
      .insertInto('sync_changes')
      .values({
        tenant_id: activeUser.tenantId,
        entity_type: 'file',
        entity_id: fileRow.id,
        folder_id: fileRow.folder_id,
        action: 'file.updated',
        payload_json: {
          version: updated.version,
          reason: 'classification',
          classification: updated.classification,
        },
      })
      .execute();

    await recordAiAuditAndOutboxInTx(tx, deps, {
      tenantId: activeUser.tenantId,
      operationId: `manual-classify-${fileRow.id}-v${updated.version}`,
      fileId: fileRow.id,
      actorId: activeUser.id,
      actorEmail: activeUser.email,
      actorIp: input.actorIp,
      correlationId: input.correlationId,
      action: 'file.classification_updated',
      status: 'allowed',
      classification: updated.classification,
      metadata: {
        fromClassification: fileRow.classification,
        toClassification: updated.classification,
      },
    });

    return {
      fileId: updated.id,
      classification: updated.classification,
      version: updated.version,
    };
  });
}
