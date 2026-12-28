import crypto from 'node:crypto';
import { authorize, type ResourceSnapshot } from '@accesskit/core';
import { protectRead, validateWrite } from '@accesskit/protector-json';
import { sql, type Kysely, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import { kyselyTxAsBossDb, withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import {
  AiConcurrencyLimitError,
  AiExternalEgressBlockedError,
  AiLocalModelUnavailableError,
  AiProviderUnavailableError,
  classifyAiDataScope,
  evaluateAutoApplyPolicy,
  isRouteAllowedForScope,
  type AiDestinationZone,
  type AiModelRuntime,
  type TenantAiPolicy,
} from '../domain/ai-egress-guard.js';
import { can, type ClassificationLabel } from '../domain/capabilities.js';
import {
  composeEffectiveFolderAiPolicy,
  normalizeAllowedRouteIds,
  OLTP_AI_CLASSIFY_QUEUE,
  type AiClassificationJobStatus,
  type EffectiveFolderAiPolicy,
  type FolderAiMode,
  type FolderAiPolicyRecord,
  type FolderAncestorPolicyNode,
  type FolderClassificationRequirement,
  type UnsetFallbackAction,
} from '../domain/folder-ai-policy.js';
import {
  assertAuditCapacityAvailable,
  enqueueOutboxEvent,
  recordAuditLog,
  recordFieldWriteDeniedAudit,
  type AuditScopeSnapshot,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import { FOLDER_AI_POLICY_PUT_KEYS } from '../security/request-contract-keys.js';
import {
  compileTenantAccessKitBundle,
  formatAccessEpoch,
  toPrincipalSnapshot,
  type TenantAccessKitBundle,
} from '../security/accesskit-policy.js';
import { verifyApiTokenLiveInTx } from './api-token-repository.js';
import { resolveTargetAccess, type OltpAuthUser } from './authorization-repository.js';
import { carryForwardFileObjectMappingInTx } from './draflow-governance-repository.js';
import { lockTenantFolderHierarchy, OltpDomainError } from './folder-repository.js';
import { checkDetachedClassificationRetentionInTx } from './legal-hold-repository.js';
import { lockTenantSyncFeed } from './sync-repository.js';

export interface FolderAiPolicyDeps {
  boss?: PgBoss;
  aiRuntime?: AiModelRuntime;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  onBeforeFinalCommit?: () => Promise<void> | void;
}

export interface RegisteredAiRouteSummary {
  id: string;
  zone: AiDestinationZone;
  model: string;
  region: string | null;
}

export interface FolderAiPolicyViewDto {
  folderId: string;
  ownPolicy: FolderAiPolicyRecord | null;
  effectivePolicy: EffectiveFolderAiPolicy;
  queuedJobCount: number;
  pendingJobCount: number;
  affectedFileCount: number;
  affectedUnclassifiedFileCount: number;
  registeredRoutes: RegisteredAiRouteSummary[];
}

export interface AiClassificationJobDto {
  id: string;
  fileId: string;
  fileVersion: string;
  versionId: string;
  folderId: string | null;
  operationId: string;
  policyVersion: string;
  effectiveAiMode: string;
  allowedRouteIds: string[] | null;
  status: AiClassificationJobStatus;
  decisionReason: string;
  routeId: string | null;
  destinationZone: AiDestinationZone | null;
  suggestionId: string | null;
  attempts: number;
  maxAttempts: number;
  lastErrorCode: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}

export interface AiClassifyQueuePayload {
  tenantId: string;
  jobId: string;
}

export interface ProcessAiJobResult {
  status: AiClassificationJobStatus;
  decisionReason: string;
  routeId: string | null;
  retryable: boolean;
  delaySeconds?: number;
}

export interface FileClassificationJobSummaryDto {
  id: string;
  fileId: string;
  fileVersion: string;
  versionId: string;
  policyVersion: string;
  status: AiClassificationJobStatus;
  decisionReason: string;
  routeId: string | null;
  destinationZone: AiDestinationZone | null;
  suggestionId: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}

export interface FileClassificationPolicySummary {
  classificationRequirement: FolderClassificationRequirement;
  effectiveClassificationFloor: ClassificationLabel;
  policyVersion: string;
}

export const AI_JOB_LEASE_DURATION_MS = 90_000;

const DEFAULT_TENANT_AI_POLICY: TenantAiPolicy = {
  mode: 'disabled',
  allowInternalExternalCloud: false,
  allowPublicExternalCloud: false,
  autoApplyThreshold: null,
  approvedExternalRegions: [],
  maxConcurrentRequests: 4,
  dailyRequestBudget: 1000,
};

const VALID_REQUIREMENTS = new Set<FolderClassificationRequirement>([
  'optional',
  'inherit_or_explicit',
  'explicit_required',
]);
const VALID_FALLBACKS = new Set<UnsetFallbackAction>(['reject', 'manual_review']);
const VALID_FOLDER_AI_MODES = new Set<FolderAiMode>([
  'inherit',
  'disabled',
  'metadata_only',
  'content_excerpt',
]);

function assertNoApiTokenForPolicyManagement(caller: OltpAuthUser): void {
  if (caller.apiToken) {
    throw new OltpDomainError(
      'TOKEN_OPERATION_NOT_ALLOWED',
      403,
      'API tokens cannot manage folder AI policies'
    );
  }
}

async function loadLiveUserAndEpochInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string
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
  return {
    user: {
      id: row.id,
      tenantId: row.tenant_id,
      email: row.email,
      role: row.role,
      userType: row.user_type,
      status: row.status,
    },
    epoch: formatAccessEpoch(row.authz_epoch, row.permission_epoch),
  };
}

function assertFolderAiPolicyAccess(
  user: OltpAuthUser,
  epoch: string,
  action: 'folder_ai_policy_read' | 'folder_ai_policy_upsert' | 'folder_ai_policy_delete',
  folderId: string,
  hasOwnPolicy: boolean,
  resourceVersion = '1'
) {
  const bundle = compileTenantAccessKitBundle(user.tenantId);
  const principal = toPrincipalSnapshot(user, epoch);
  const resource: ResourceSnapshot = {
    type: 'folder_ai_policy',
    id: folderId,
    tenantId: user.tenantId,
    version: resourceVersion,
    attributes: {
      folderId,
      hasOwnPolicy,
    },
  };
  const decision = authorize(bundle.compiled, {
    principal,
    resource,
    action,
    expectedAccessEpoch: epoch,
  });
  if (decision.outcome !== 'allow') {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      `AccessKit denied ${action}: ${decision.reasonCode}`
    );
  }
  return { bundle, decision };
}

function toPolicyProjectionValues(ownPolicy: FolderAiPolicyRecord) {
  return {
    folderId: ownPolicy.folderId,
    policyVersion: ownPolicy.policyVersion,
    classificationRequirement: ownPolicy.classificationRequirement,
    unsetFallbackAction: ownPolicy.unsetFallbackAction,
    aiMode: ownPolicy.aiMode,
    allowedRouteIdsJson:
      ownPolicy.allowedRouteIds === null ? '' : JSON.stringify(ownPolicy.allowedRouteIds),
    autoEnqueueOnUpload: ownPolicy.autoEnqueueOnUpload,
    updatedBy: ownPolicy.updatedBy ?? '',
    updatedAt: ownPolicy.updatedAt,
  };
}

function fromProtectedPolicyJson(bytes: Uint8Array): FolderAiPolicyRecord {
  const parsed = JSON.parse(Buffer.from(bytes).toString('utf8')) as {
    folderId: string;
    policyVersion: string;
    classificationRequirement: FolderClassificationRequirement;
    unsetFallbackAction: UnsetFallbackAction;
    aiMode: FolderAiMode;
    allowedRouteIdsJson: string;
    autoEnqueueOnUpload: boolean;
    updatedBy: string;
    updatedAt: string;
  };
  return {
    folderId: parsed.folderId,
    policyVersion: parsed.policyVersion,
    classificationRequirement: parsed.classificationRequirement,
    unsetFallbackAction: parsed.unsetFallbackAction,
    aiMode: parsed.aiMode,
    allowedRouteIds: parsed.allowedRouteIdsJson
      ? (JSON.parse(parsed.allowedRouteIdsJson) as string[])
      : null,
    autoEnqueueOnUpload: parsed.autoEnqueueOnUpload,
    updatedBy: parsed.updatedBy || null,
    updatedAt: parsed.updatedAt,
  };
}

function projectOwnFolderAiPolicy(
  bundle: TenantAccessKitBundle,
  liveUser: OltpAuthUser,
  epoch: string,
  ownPolicy: FolderAiPolicyRecord
): FolderAiPolicyRecord {
  const { decision } = assertFolderAiPolicyAccess(
    liveUser,
    epoch,
    'folder_ai_policy_read',
    ownPolicy.folderId,
    true,
    ownPolicy.policyVersion
  );
  const protectedRes = protectRead(bundle.folderAiPolicyReadProtection, decision, {
    type: 'folder_ai_policy',
    id: ownPolicy.folderId,
    tenantId: liveUser.tenantId,
    version: ownPolicy.policyVersion,
    values: toPolicyProjectionValues(ownPolicy),
  });
  if (protectedRes.status !== 'protected') {
    throw new OltpDomainError('PROJECTION_FAILED', 500, protectedRes.reasonCode);
  }
  return fromProtectedPolicyJson(protectedRes.response.copyBytes());
}

function mapPolicyRow(row: {
  folder_id: string;
  policy_version: string;
  classification_requirement: FolderClassificationRequirement;
  unset_fallback_action: UnsetFallbackAction;
  ai_mode: FolderAiMode;
  allowed_route_ids: string[] | null;
  auto_enqueue_on_upload: boolean;
  updated_by: string | null;
  updated_at: Date;
}): FolderAiPolicyRecord {
  return {
    folderId: row.folder_id,
    policyVersion: String(row.policy_version),
    classificationRequirement: row.classification_requirement,
    unsetFallbackAction: row.unset_fallback_action,
    aiMode: row.ai_mode,
    allowedRouteIds: row.allowed_route_ids ?? null,
    autoEnqueueOnUpload: Boolean(row.auto_enqueue_on_upload),
    updatedBy: row.updated_by,
    updatedAt: row.updated_at.toISOString(),
  };
}

function mapJobRow(row: {
  id: string;
  file_id: string;
  file_version: string;
  version_id: string;
  folder_id: string | null;
  operation_id: string;
  policy_version: string;
  effective_ai_mode: string;
  allowed_route_ids: string[] | null;
  status: AiClassificationJobStatus;
  decision_reason: string;
  route_id: string | null;
  destination_zone: AiDestinationZone | null;
  suggestion_id: string | null;
  attempts: number;
  max_attempts: number;
  last_error_code: string | null;
  created_at: Date;
  updated_at: Date;
  completed_at: Date | null;
}): AiClassificationJobDto {
  return {
    id: row.id,
    fileId: row.file_id,
    fileVersion: String(row.file_version),
    versionId: row.version_id,
    folderId: row.folder_id,
    operationId: row.operation_id,
    policyVersion: String(row.policy_version),
    effectiveAiMode: row.effective_ai_mode,
    allowedRouteIds: row.allowed_route_ids ?? null,
    status: row.status,
    decisionReason: row.decision_reason,
    routeId: row.route_id,
    destinationZone: row.destination_zone,
    suggestionId: row.suggestion_id,
    attempts: row.attempts,
    maxAttempts: row.max_attempts,
    lastErrorCode: row.last_error_code,
    createdAt: row.created_at.toISOString(),
    updatedAt: row.updated_at.toISOString(),
    completedAt: row.completed_at ? row.completed_at.toISOString() : null,
  };
}

function mapJobSummaryRow(row: {
  id: string;
  file_id: string;
  file_version: string;
  version_id: string;
  policy_version: string;
  status: AiClassificationJobStatus;
  decision_reason: string;
  route_id: string | null;
  destination_zone: AiDestinationZone | null;
  suggestion_id: string | null;
  created_at: Date;
  updated_at: Date;
  completed_at: Date | null;
}): FileClassificationJobSummaryDto {
  return {
    id: row.id,
    fileId: row.file_id,
    fileVersion: String(row.file_version),
    versionId: row.version_id,
    policyVersion: String(row.policy_version),
    status: row.status,
    decisionReason: row.decision_reason,
    routeId: row.route_id,
    destinationZone: row.destination_zone,
    suggestionId: row.suggestion_id,
    createdAt: row.created_at.toISOString(),
    updatedAt: row.updated_at.toISOString(),
    completedAt: row.completed_at ? row.completed_at.toISOString() : null,
  };
}

function summarizeRegisteredRoutes(aiRuntime?: AiModelRuntime): RegisteredAiRouteSummary[] {
  if (!aiRuntime) return [];
  return aiRuntime.registry.routes.map((route) => ({
    id: route.id,
    zone: route.zone,
    model: route.model,
    region: route.region ?? null,
  }));
}

async function loadTenantAiPolicyRowInTx(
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

export async function resolveEffectiveFolderAiPolicyInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string | null
): Promise<
  | {
      ok: true;
      tenantPolicy: TenantAiPolicy;
      ownPolicy: FolderAiPolicyRecord | null;
      effectivePolicy: EffectiveFolderAiPolicy;
      deletedAncestor: boolean;
    }
  | { ok: false; reason: 'folder_or_ancestor_unavailable' }
> {
  const tenantPolicy = await loadTenantAiPolicyRowInTx(tx, tenantId);
  if (!folderId) {
    return {
      ok: true,
      tenantPolicy,
      ownPolicy: null,
      effectivePolicy: composeEffectiveFolderAiPolicy({
        folderId: '',
        tenantPolicy,
        ancestorChain: [],
      }),
      deletedAncestor: false,
    };
  }

  const rows = await tx
    .selectFrom('folder_closures as fc')
    .innerJoin('folders as f', (join) =>
      join
        .onRef('f.tenant_id', '=', 'fc.tenant_id')
        .onRef('f.id', '=', 'fc.ancestor_id')
    )
    .leftJoin('folder_ai_policies as p', (join) =>
      join
        .onRef('p.tenant_id', '=', 'f.tenant_id')
        .onRef('p.folder_id', '=', 'f.id')
    )
    .select([
      'f.id as folder_id',
      'f.name as folder_name',
      'f.classification as folder_classification',
      'f.deleted_at as folder_deleted_at',
      'fc.depth as depth',
      'p.folder_id as policy_folder_id',
      'p.policy_version as policy_version',
      'p.classification_requirement as classification_requirement',
      'p.unset_fallback_action as unset_fallback_action',
      'p.ai_mode as ai_mode',
      'p.allowed_route_ids as allowed_route_ids',
      'p.auto_enqueue_on_upload as auto_enqueue_on_upload',
      'p.updated_by as updated_by',
      'p.updated_at as updated_at',
    ])
    .where('fc.tenant_id', '=', tenantId)
    .where('fc.descendant_id', '=', folderId)
    .orderBy('fc.depth', 'desc')
    .execute();

  if (rows.length === 0) {
    return { ok: false, reason: 'folder_or_ancestor_unavailable' };
  }

  let deletedAncestor = false;
  let ownPolicy: FolderAiPolicyRecord | null = null;
  const ancestorChain: FolderAncestorPolicyNode[] = rows.map((row) => {
    if (row.folder_deleted_at !== null) {
      deletedAncestor = true;
    }
    const policy = row.policy_folder_id
      ? mapPolicyRow({
          folder_id: row.policy_folder_id,
          policy_version: row.policy_version!,
          classification_requirement: row.classification_requirement!,
          unset_fallback_action: row.unset_fallback_action!,
          ai_mode: row.ai_mode!,
          allowed_route_ids: row.allowed_route_ids ?? null,
          auto_enqueue_on_upload: row.auto_enqueue_on_upload!,
          updated_by: row.updated_by ?? null,
          updated_at: row.updated_at!,
        })
      : null;
    if (row.folder_id === folderId && policy) {
      ownPolicy = policy;
    }
    return {
      folderId: row.folder_id,
      folderName: row.folder_name,
      folderClassification: row.folder_classification,
      deletedAt: row.folder_deleted_at,
      policy,
    };
  });

  if (deletedAncestor) {
    return { ok: false, reason: 'folder_or_ancestor_unavailable' };
  }

  const effectivePolicy = composeEffectiveFolderAiPolicy({
    folderId,
    tenantPolicy,
    ancestorChain,
  });

  return {
    ok: true,
    tenantPolicy,
    ownPolicy,
    effectivePolicy,
    deletedAncestor: false,
  };
}

async function loadFolderJobCountsAndImpactInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string
): Promise<{
  queuedJobCount: number;
  pendingJobCount: number;
  affectedFileCount: number;
  affectedUnclassifiedFileCount: number;
}> {
  const jobCounts = await sql<{
    queued_cnt: string;
    pending_cnt: string;
  }>`
    SELECT
      COUNT(*) FILTER (WHERE j.status = 'queued')::text AS queued_cnt,
      COUNT(*) FILTER (WHERE j.status IN ('queued', 'running', 'deferred_policy_unavailable'))::text AS pending_cnt
      FROM ai_classification_jobs j
      JOIN folder_closures fc
        ON fc.tenant_id = j.tenant_id
       AND fc.descendant_id = j.folder_id
       AND fc.ancestor_id = ${folderId}
     WHERE j.tenant_id = ${tenantId}
  `.execute(tx);

  const fileCounts = await sql<{
    total_cnt: string;
    unset_cnt: string;
  }>`
    SELECT
      COUNT(*)::text AS total_cnt,
      COUNT(*) FILTER (WHERE f.classification = 'unset')::text AS unset_cnt
      FROM files f
      JOIN folder_closures fc
        ON fc.tenant_id = f.tenant_id
       AND fc.descendant_id = f.folder_id
       AND fc.ancestor_id = ${folderId}
      JOIN folders fl
        ON fl.tenant_id = f.tenant_id
       AND fl.id = f.folder_id
     WHERE f.tenant_id = ${tenantId}
       AND f.deleted_at IS NULL
       AND f.upload_state = 'active'
       AND fl.deleted_at IS NULL
  `.execute(tx);

  return {
    queuedJobCount: Number(jobCounts.rows[0]?.queued_cnt ?? '0'),
    pendingJobCount: Number(jobCounts.rows[0]?.pending_cnt ?? '0'),
    affectedFileCount: Number(fileCounts.rows[0]?.total_cnt ?? '0'),
    affectedUnclassifiedFileCount: Number(fileCounts.rows[0]?.unset_cnt ?? '0'),
  };
}

async function recordFolderAiAuditAndOutboxInTx(
  tx: Transaction<OltpDatabase>,
  deps: Pick<FolderAiPolicyDeps, 'boss' | 'auditCapacityPolicy'>,
  input: {
    tenantId: string;
    operationId: string;
    outboxOperationId?: string;
    targetType: 'folder' | 'file' | 'folder_ai_policy';
    targetId: string;
    actorId: string;
    actorEmail: string;
    actorIp?: string;
    correlationId?: string;
    action: string;
    status: 'allowed' | 'blocked' | 'failed';
    classification?: ClassificationLabel;
    metadata: Record<string, unknown>;
  }
): Promise<void> {
  const scope: AuditScopeSnapshot = {
    tenantId: input.tenantId,
    targetType: input.targetType,
    targetId: input.targetId,
    actorId: input.actorId,
    ...(input.classification ? { classification: input.classification } : {}),
    capturedAt: new Date().toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: input.tenantId,
    operationId: input.operationId,
    actorId: input.actorId,
    actorEmail: input.actorEmail,
    actorIp: input.actorIp,
    action: input.action,
    targetType: input.targetType,
    targetId: input.targetId,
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
        targetType: input.targetType,
        targetId: input.targetId,
        actorId: input.actorId,
        ...input.metadata,
      },
    },
    deps.boss,
    { capacityPolicy: deps.auditCapacityPolicy }
  );
}

export async function listFolderAiPolicies(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  deps: FolderAiPolicyDeps
): Promise<{
  policies: FolderAiPolicyViewDto[];
  registeredRoutes: RegisteredAiRouteSummary[];
}> {
  assertNoApiTokenForPolicyManagement(caller);
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLiveUserAndEpochInTx(
      tx,
      caller.tenantId,
      caller.id
    );
    const { bundle } = assertFolderAiPolicyAccess(
      liveUser,
      epoch,
      'folder_ai_policy_read',
      '*',
      false,
      '0'
    );

    const rows = await tx
      .selectFrom('folder_ai_policies')
      .select('folder_id')
      .where('tenant_id', '=', liveUser.tenantId)
      .orderBy('updated_at', 'desc')
      .execute();

    const policies: FolderAiPolicyViewDto[] = [];
    for (const row of rows) {
      const resolved = await resolveEffectiveFolderAiPolicyInTx(
        tx,
        liveUser.tenantId,
        row.folder_id
      );
      if (!resolved.ok || !resolved.ownPolicy) continue;
      const projectedOwn = projectOwnFolderAiPolicy(
        bundle,
        liveUser,
        epoch,
        resolved.ownPolicy
      );
      const stats = await loadFolderJobCountsAndImpactInTx(
        tx,
        liveUser.tenantId,
        row.folder_id
      );
      policies.push({
        folderId: row.folder_id,
        ownPolicy: projectedOwn,
        effectivePolicy: resolved.effectivePolicy,
        ...stats,
        registeredRoutes: summarizeRegisteredRoutes(deps.aiRuntime),
      });
    }

    return {
      policies,
      registeredRoutes: summarizeRegisteredRoutes(deps.aiRuntime),
    };
  });
}

export async function getFolderAiPolicyView(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  folderId: string,
  deps: FolderAiPolicyDeps
): Promise<FolderAiPolicyViewDto> {
  assertNoApiTokenForPolicyManagement(caller);
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLiveUserAndEpochInTx(
      tx,
      caller.tenantId,
      caller.id
    );
    // Pre-retrieval admin gate to prevent 404 folder existence oracle for non-admins.
    const { bundle } = assertFolderAiPolicyAccess(
      liveUser,
      epoch,
      'folder_ai_policy_read',
      folderId,
      false,
      '0'
    );

    const resolved = await resolveEffectiveFolderAiPolicyInTx(
      tx,
      liveUser.tenantId,
      folderId
    );
    if (!resolved.ok) {
      throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
    }

    // Authorize & project with the ACTUAL `ownPolicy.policyVersion` (fixes C-1 BINDING_MISMATCH).
    const ownPolicy = resolved.ownPolicy
      ? projectOwnFolderAiPolicy(bundle, liveUser, epoch, resolved.ownPolicy)
      : null;

    const stats = await loadFolderJobCountsAndImpactInTx(tx, liveUser.tenantId, folderId);
    return {
      folderId,
      ownPolicy,
      effectivePolicy: resolved.effectivePolicy,
      ...stats,
      registeredRoutes: summarizeRegisteredRoutes(deps.aiRuntime),
    };
  });
}

export async function upsertFolderAiPolicy(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    folderId: string;
    rawBody: Record<string, unknown>;
    expectedVersion?: number;
    requireExpectedVersion?: boolean;
    actorIp?: string;
    correlationId?: string;
  },
  deps: FolderAiPolicyDeps
): Promise<FolderAiPolicyViewDto> {
  assertNoApiTokenForPolicyManagement(caller);
  try {
    return await withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLiveUserAndEpochInTx(
      tx,
      caller.tenantId,
      caller.id
    );
    // Pre-retrieval admin gate before probing folder existence.
    assertFolderAiPolicyAccess(
      liveUser,
      epoch,
      'folder_ai_policy_upsert',
      input.folderId,
      false,
      '0'
    );

    // Lock folder first (same order as deleteFolderAiPolicy) to serialize PUT vs DELETE.
    const folderRow = await tx
      .selectFrom('folders')
      .select(['id', 'deleted_at', 'ai_policy_generation'])
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', input.folderId)
      .forUpdate()
      .executeTakeFirst();
    if (!folderRow || folderRow.deleted_at !== null) {
      throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
    }

    const lockedPolicy = await tx
      .selectFrom('folder_ai_policies')
      .select(['folder_id', 'policy_version'])
      .where('tenant_id', '=', liveUser.tenantId)
      .where('folder_id', '=', input.folderId)
      .forUpdate()
      .executeTakeFirst();

    const resolvedBefore = await resolveEffectiveFolderAiPolicyInTx(
      tx,
      liveUser.tenantId,
      input.folderId
    );
    if (!resolvedBefore.ok) {
      throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder or ancestor is deleted');
    }

    const { bundle, decision } = assertFolderAiPolicyAccess(
      liveUser,
      epoch,
      'folder_ai_policy_upsert',
      input.folderId,
      Boolean(lockedPolicy),
      lockedPolicy ? String(lockedPolicy.policy_version) : '0'
    );

    if (input.requireExpectedVersion && input.expectedVersion === undefined) {
      throw new OltpDomainError(
        'EXPECTED_VERSION_REQUIRED',
        400,
        'expectedVersion is required (0 to create, >= 1 to update)'
      );
    }

    for (const key of Object.keys(input.rawBody)) {
      if (!FOLDER_AI_POLICY_PUT_KEYS.has(key)) {
        throw new OltpDomainError(
          'INVALID_REQUEST',
          400,
          `Unknown or forbidden field in folder AI policy payload: "${key}"`
        );
      }
    }

    // Reject explicit `null` for non-nullable fields (M-5).
    for (const nonNullField of [
      'classificationRequirement',
      'unsetFallbackAction',
      'aiMode',
      'autoEnqueueOnUpload',
    ]) {
      if (nonNullField in input.rawBody && input.rawBody[nonNullField] === null) {
        throw new OltpDomainError(
          'INVALID_REQUEST',
          400,
          `${nonNullField} cannot be null`
        );
      }
    }

    if (input.expectedVersion !== undefined) {
      const currentVersion = lockedPolicy
        ? Number.parseInt(String(lockedPolicy.policy_version), 10)
        : 0;
      if (input.expectedVersion !== currentVersion) {
        throw new OltpDomainError(
          'VERSION_CONFLICT',
          409,
          currentVersion === 0
            ? 'Folder AI policy does not exist yet (expectedVersion must be 0 to create)'
            : `Folder AI policy version conflict: expected v${input.expectedVersion}, current is v${currentVersion}`,
          { details: { currentVersion } }
        );
      }
    }

    const rawReq =
      'classificationRequirement' in input.rawBody &&
      input.rawBody.classificationRequirement !== undefined
        ? input.rawBody.classificationRequirement
        : (resolvedBefore.ownPolicy?.classificationRequirement ?? 'optional');
    if (
      typeof rawReq !== 'string' ||
      !VALID_REQUIREMENTS.has(rawReq as FolderClassificationRequirement)
    ) {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        'classificationRequirement must be optional, inherit_or_explicit, or explicit_required'
      );
    }
    const classificationRequirement = rawReq as FolderClassificationRequirement;

    const rawFallback =
      'unsetFallbackAction' in input.rawBody && input.rawBody.unsetFallbackAction !== undefined
        ? input.rawBody.unsetFallbackAction
        : (resolvedBefore.ownPolicy?.unsetFallbackAction ??
            (classificationRequirement === 'optional' ? 'manual_review' : 'reject'));
    if (
      typeof rawFallback !== 'string' ||
      !VALID_FALLBACKS.has(rawFallback as UnsetFallbackAction)
    ) {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        'unsetFallbackAction must be reject or manual_review'
      );
    }
    const unsetFallbackAction = rawFallback as UnsetFallbackAction;

    const rawAiMode =
      'aiMode' in input.rawBody && input.rawBody.aiMode !== undefined
        ? input.rawBody.aiMode
        : (resolvedBefore.ownPolicy?.aiMode ?? 'inherit');
    if (typeof rawAiMode !== 'string' || !VALID_FOLDER_AI_MODES.has(rawAiMode as FolderAiMode)) {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        'aiMode must be inherit, disabled, metadata_only, or content_excerpt'
      );
    }
    const aiMode = rawAiMode as FolderAiMode;

    const isUpdatingAllowedRoutes = 'allowedRouteIds' in input.rawBody;
    const normalizedRoutes = isUpdatingAllowedRoutes
      ? normalizeAllowedRouteIds(input.rawBody.allowedRouteIds)
      : {
          ok: true as const,
          value: resolvedBefore.ownPolicy?.allowedRouteIds
            ? [...resolvedBefore.ownPolicy.allowedRouteIds]
            : null,
        };
    if (!normalizedRoutes.ok) {
      throw new OltpDomainError(normalizedRoutes.code, 400, normalizedRoutes.message);
    }
    const allowedRouteIds = normalizedRoutes.value;

    // Validate route IDs against server registry ONLY when caller explicitly supplies `allowedRouteIds`
    // so tightening (`aiMode: 'disabled'`) is never locked out when `aiRuntime` is absent/changed (M-5).
    if (isUpdatingAllowedRoutes && allowedRouteIds && allowedRouteIds.length > 0) {
      const registeredIds = new Set((deps.aiRuntime?.registry.routes ?? []).map((r) => r.id));
      for (const routeId of allowedRouteIds) {
        if (!registeredIds.has(routeId)) {
          throw new OltpDomainError(
            'UNKNOWN_AI_ROUTE',
            400,
            `AI route "${routeId}" is not registered on the server`
          );
        }
      }
    }

    const rawAutoEnqueue =
      'autoEnqueueOnUpload' in input.rawBody && input.rawBody.autoEnqueueOnUpload !== undefined
        ? input.rawBody.autoEnqueueOnUpload
        : (resolvedBefore.ownPolicy?.autoEnqueueOnUpload ?? true);
    if (typeof rawAutoEnqueue !== 'boolean') {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        'autoEnqueueOnUpload must be a boolean'
      );
    }

    const writeCheck = validateWrite(
      bundle.compiled,
      decision,
      {
        type: 'folder_ai_policy',
        id: input.folderId,
        tenantId: liveUser.tenantId,
        version: resolvedBefore.ownPolicy?.policyVersion ?? '0',
        action: 'folder_ai_policy_upsert',
      },
      {
        classificationRequirement,
        unsetFallbackAction,
        aiMode,
        allowedRouteIdsJson:
          allowedRouteIds === null ? '' : JSON.stringify(allowedRouteIds),
        autoEnqueueOnUpload: rawAutoEnqueue,
      }
    );
    if (writeCheck.status !== 'ok') {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        `AccessKit rejected folder_ai_policy write: ${writeCheck.reasonCode}`
      );
    }

    const now = new Date();
    let upserted;
    if (!lockedPolicy) {
      const nextPolicyVersion = (BigInt(folderRow.ai_policy_generation) + 1n).toString();
      upserted = await tx
        .insertInto('folder_ai_policies')
        .values({
          tenant_id: liveUser.tenantId,
          folder_id: input.folderId,
          policy_version: nextPolicyVersion,
          classification_requirement: classificationRequirement,
          unset_fallback_action: unsetFallbackAction,
          ai_mode: aiMode,
          allowed_route_ids: allowedRouteIds,
          auto_enqueue_on_upload: rawAutoEnqueue,
          updated_by: liveUser.id,
          created_at: now,
          updated_at: now,
        })
        .returningAll()
        .executeTakeFirstOrThrow();
    } else {
      const updated = await tx
        .updateTable('folder_ai_policies')
        .set({
          policy_version: sql<string>`policy_version + 1`,
          classification_requirement: classificationRequirement,
          unset_fallback_action: unsetFallbackAction,
          ai_mode: aiMode,
          allowed_route_ids: allowedRouteIds,
          auto_enqueue_on_upload: rawAutoEnqueue,
          updated_by: liveUser.id,
          updated_at: now,
        })
        .where('tenant_id', '=', liveUser.tenantId)
        .where('folder_id', '=', input.folderId)
        .where('policy_version', '=', String(lockedPolicy.policy_version))
        .returningAll()
        .executeTakeFirst();
      if (!updated) {
        throw new OltpDomainError(
          'VERSION_CONFLICT',
          409,
          'Folder AI policy version conflict'
        );
      }
      upserted = updated;
    }

    const resolvedAfter = await resolveEffectiveFolderAiPolicyInTx(
      tx,
      liveUser.tenantId,
      input.folderId
    );
    if (!resolvedAfter.ok) {
      throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
    }

    await recordFolderAiAuditAndOutboxInTx(tx, deps, {
      tenantId: liveUser.tenantId,
      operationId: `folder-ai-policy-upsert-${crypto.randomUUID()}`,
      targetType: 'folder_ai_policy',
      targetId: input.folderId,
      actorId: liveUser.id,
      actorEmail: liveUser.email,
      actorIp: input.actorIp,
      correlationId: input.correlationId,
      action: 'folder_ai.policy_upserted',
      status: 'allowed',
      metadata: {
        folderId: input.folderId,
        policyVersion: String(upserted.policy_version),
        classificationRequirement,
        unsetFallbackAction,
        aiMode,
        allowedRouteIds: allowedRouteIds ?? null,
        autoEnqueueOnUpload: rawAutoEnqueue,
        effectiveAiMode: resolvedAfter.effectivePolicy.effectiveAiMode,
        effectivePolicyVersion: resolvedAfter.effectivePolicy.policyVersion,
      },
    });

    const projectedOwn = projectOwnFolderAiPolicy(
      bundle,
      liveUser,
      epoch,
      mapPolicyRow(upserted)
    );
    const stats = await loadFolderJobCountsAndImpactInTx(
      tx,
      liveUser.tenantId,
      input.folderId
    );
    return {
      folderId: input.folderId,
      ownPolicy: projectedOwn,
      effectivePolicy: resolvedAfter.effectivePolicy,
      ...stats,
      registeredRoutes: summarizeRegisteredRoutes(deps.aiRuntime),
    };
  });
  } catch (err) {
    if (err instanceof OltpDomainError && err.status === 403) {
      const requestedFields = Object.keys(input.rawBody);
      await recordFieldWriteDeniedAudit(db, {
        tenantId: caller.tenantId,
        actorId: caller.id,
        actorEmail: caller.email,
        actorIp: input.actorIp ?? null,
        action: 'folder_ai_policy.field_write_denied',
        targetType: 'folder_ai_policy',
        targetId: input.folderId,
        deniedFields: requestedFields,
        requestedFields,
        reason: err.code,
        correlationId: input.correlationId ?? null,
      });
    }
    throw err;
  }
}

export async function deleteFolderAiPolicy(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    folderId: string;
    expectedVersion?: number;
    requireExpectedVersion?: boolean;
    actorIp?: string;
    correlationId?: string;
  },
  deps: FolderAiPolicyDeps
): Promise<{ deleted: true; folderId: string }> {
  assertNoApiTokenForPolicyManagement(caller);
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLiveUserAndEpochInTx(
      tx,
      caller.tenantId,
      caller.id
    );
    assertFolderAiPolicyAccess(
      liveUser,
      epoch,
      'folder_ai_policy_delete',
      input.folderId,
      false,
      '0'
    );

    // Lock folder first (same order as upsertFolderAiPolicy) to serialize PUT vs DELETE.
    await tx
      .selectFrom('folders')
      .select('id')
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', input.folderId)
      .forUpdate()
      .executeTakeFirst();

    const existing = await tx
      .selectFrom('folder_ai_policies')
      .select(['folder_id', 'policy_version'])
      .where('tenant_id', '=', liveUser.tenantId)
      .where('folder_id', '=', input.folderId)
      .forUpdate()
      .executeTakeFirst();

    if (!existing) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Folder AI policy not found');
    }

    const { bundle, decision } = assertFolderAiPolicyAccess(
      liveUser,
      epoch,
      'folder_ai_policy_delete',
      existing.folder_id,
      true,
      String(existing.policy_version)
    );
    const writeCheck = validateWrite(
      bundle.compiled,
      decision,
      {
        type: 'folder_ai_policy',
        id: existing.folder_id,
        tenantId: liveUser.tenantId,
        version: String(existing.policy_version),
        action: 'folder_ai_policy_delete',
      },
      { folderId: existing.folder_id }
    );
    if (writeCheck.status !== 'ok') {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        `AccessKit rejected folder_ai_policy delete: ${writeCheck.reasonCode}`
      );
    }

    if (input.requireExpectedVersion && input.expectedVersion === undefined) {
      throw new OltpDomainError(
        'EXPECTED_VERSION_REQUIRED',
        400,
        'expectedVersion is required'
      );
    }

    if (
      input.expectedVersion !== undefined &&
      Number.parseInt(String(existing.policy_version), 10) !== input.expectedVersion
    ) {
      throw new OltpDomainError(
        'VERSION_CONFLICT',
        409,
        `Folder AI policy version conflict: expected v${input.expectedVersion}, current is v${existing.policy_version}`,
        { details: { currentVersion: Number.parseInt(String(existing.policy_version), 10) } }
      );
    }

    const deletedRow = await tx
      .deleteFrom('folder_ai_policies')
      .where('tenant_id', '=', liveUser.tenantId)
      .where('folder_id', '=', input.folderId)
      .where('policy_version', '=', String(existing.policy_version))
      .returning('folder_id')
      .executeTakeFirst();
    if (!deletedRow) {
      throw new OltpDomainError(
        'VERSION_CONFLICT',
        409,
        'Folder AI policy version conflict'
      );
    }

    await tx
      .updateTable('folders')
      .set({
        ai_policy_generation: sql<string>`GREATEST(ai_policy_generation, ${String(existing.policy_version)}::bigint)`,
      })
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', input.folderId)
      .execute();

    await recordFolderAiAuditAndOutboxInTx(tx, deps, {
      tenantId: liveUser.tenantId,
      operationId: `folder-ai-policy-delete-${crypto.randomUUID()}`,
      targetType: 'folder_ai_policy',
      targetId: input.folderId,
      actorId: liveUser.id,
      actorEmail: liveUser.email,
      actorIp: input.actorIp,
      correlationId: input.correlationId,
      action: 'folder_ai.policy_deleted',
      status: 'allowed',
      metadata: {
        folderId: input.folderId,
        deletedPolicyVersion: String(existing.policy_version),
      },
    });

    return { deleted: true, folderId: input.folderId };
  });
}

export async function cancelQueuedAiJobsForFolder(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    folderId: string;
    actorIp?: string;
    correlationId?: string;
  },
  deps: FolderAiPolicyDeps
): Promise<{ folderId: string; cancelledCount: number }> {
  assertNoApiTokenForPolicyManagement(caller);
  return withTenantTransaction(db, caller.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLiveUserAndEpochInTx(
      tx,
      caller.tenantId,
      caller.id
    );
    assertFolderAiPolicyAccess(
      liveUser,
      epoch,
      'folder_ai_policy_upsert',
      input.folderId,
      false,
      '0'
    );

    const folderRow = await tx
      .selectFrom('folders')
      .select('id')
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', input.folderId)
      .executeTakeFirst();
    if (!folderRow) {
      throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
    }

    const now = new Date();
    const res = await sql<{ id: string }>`
      UPDATE ai_classification_jobs j
         SET status = 'cancelled_revoked',
             decision_reason = 'admin_cancelled_queued_jobs',
             lease_token = NULL,
             lease_expires_at = NULL,
             updated_at = ${now},
             completed_at = ${now}
        FROM folder_closures fc
       WHERE fc.tenant_id = ${liveUser.tenantId}
         AND fc.ancestor_id = ${input.folderId}
         AND j.tenant_id = fc.tenant_id
         AND j.folder_id = fc.descendant_id
         AND j.status IN ('queued', 'deferred_policy_unavailable')
      RETURNING j.id
    `.execute(tx);

    if (res.rows.length > 0) {
      await recordFolderAiAuditAndOutboxInTx(tx, deps, {
        tenantId: liveUser.tenantId,
        operationId: `folder-ai-jobs-cancel-${crypto.randomUUID()}`,
        targetType: 'folder_ai_policy',
        targetId: input.folderId,
        actorId: liveUser.id,
        actorEmail: liveUser.email,
        actorIp: input.actorIp,
        correlationId: input.correlationId,
        action: 'folder_ai.jobs_cancelled',
        status: 'allowed',
        metadata: {
          folderId: input.folderId,
          cancelledCount: res.rows.length,
        },
      });
    }

    return { folderId: input.folderId, cancelledCount: res.rows.length };
  });
}

export async function enqueueAiClassificationJobInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    fileId: string;
    fileVersion: string;
    versionId: string;
    folderId: string;
    requestedBy: string;
    actorEmail: string;
    actorIp?: string;
    correlationId?: string;
    effectivePolicy: EffectiveFolderAiPolicy;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<{ jobId: string | null; queuePayload: AiClassifyQueuePayload | null }> {
  const id = crypto.randomUUID();
  const operationId = `ai-job-${input.fileId}-v${input.fileVersion}`;
  const inserted = await tx
    .insertInto('ai_classification_jobs')
    .values({
      id,
      tenant_id: input.tenantId,
      file_id: input.fileId,
      file_version: input.fileVersion,
      version_id: input.versionId,
      folder_id: input.folderId,
      operation_id: operationId,
      policy_version: input.effectivePolicy.policyVersion,
      policy_fingerprint: input.effectivePolicy.policyFingerprint,
      effective_ai_mode: input.effectivePolicy.effectiveAiMode,
      allowed_route_ids: input.effectivePolicy.effectiveAllowedRouteIds,
      status: 'queued',
      decision_reason: 'unset_queued_for_ai',
      route_id: null,
      destination_zone: null,
      suggestion_id: null,
      attempts: 0,
      max_attempts: 3,
      last_error_code: null,
      lease_token: null,
      lease_expires_at: null,
      requested_by: input.requestedBy,
      completed_at: null,
    })
    .onConflict((oc) =>
      oc.columns(['tenant_id', 'file_id', 'file_version']).doNothing()
    )
    .returning('id')
    .executeTakeFirst();

  if (!inserted) {
    return { jobId: null, queuePayload: null };
  }

  const queuePayload: AiClassifyQueuePayload = {
    tenantId: input.tenantId,
    jobId: inserted.id,
  };

  // Transactional pg-boss enqueue inside `tx` so jobs are never silently orphaned (H-2).
  if (boss) {
    await boss.send(OLTP_AI_CLASSIFY_QUEUE, queuePayload, {
      db: kyselyTxAsBossDb(tx),
      singletonKey: `ai-classify:${input.tenantId}:${inserted.id}`,
      retryLimit: 3,
      expireInSeconds: 120,
    });
  }

  await recordFolderAiAuditAndOutboxInTx(
    tx,
    { boss, auditCapacityPolicy: input.auditCapacityPolicy },
    {
      tenantId: input.tenantId,
      operationId: `ai-job-queued-${inserted.id}`,
      targetType: 'file',
      targetId: input.fileId,
      actorId: input.requestedBy,
      actorEmail: input.actorEmail,
      actorIp: input.actorIp,
      correlationId: input.correlationId,
      action: 'ai.classification_job_queued',
      status: 'allowed',
      classification: 'unset',
      metadata: {
        jobId: inserted.id,
        fileVersion: input.fileVersion,
        versionId: input.versionId,
        folderId: input.folderId,
        policyVersion: input.effectivePolicy.policyVersion,
        effectiveAiMode: input.effectivePolicy.effectiveAiMode,
        allowedRouteIds: input.effectivePolicy.effectiveAllowedRouteIds,
        decisionReason: 'unset_queued_for_ai',
        outcome: 'queued',
      },
    }
  );

  return {
    jobId: inserted.id,
    queuePayload: boss ? null : queuePayload,
  };
}

export async function dispatchAiClassificationJobQueue(
  boss: PgBoss | undefined,
  payload: AiClassifyQueuePayload | null | undefined
): Promise<void> {
  if (!boss || !payload) return;
  await boss.send(OLTP_AI_CLASSIFY_QUEUE, payload, {
    singletonKey: `ai-classify:${payload.tenantId}:${payload.jobId}`,
    retryLimit: 3,
    expireInSeconds: 120,
  });
}

export async function processAiClassificationJob(
  db: Kysely<OltpDatabase>,
  deps: FolderAiPolicyDeps,
  payload: AiClassifyQueuePayload
): Promise<ProcessAiJobResult> {
  const nowStart = new Date();

  type Phase1 =
    | { kind: 'done'; result: ProcessAiJobResult }
    | {
        kind: 'proceed';
        jobId: string;
        leaseToken: string;
        attemptNumber: number;
        maxAttempts: number;
        operationId: string;
        fileId: string;
        fileVersion: string;
        versionId: string;
        folderId: string;
        requestedBy: string;
        requestedByEmail: string;
        ledgerId: string;
        dataScope: ReturnType<typeof classifyAiDataScope>;
        effectiveTenantPolicy: TenantAiPolicy;
        effectivePolicy: EffectiveFolderAiPolicy;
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

  const phase1 = await withTenantTransaction(db, payload.tenantId, async (tx): Promise<Phase1> => {
    const job = await tx
      .selectFrom('ai_classification_jobs')
      .selectAll()
      .where('tenant_id', '=', payload.tenantId)
      .where('id', '=', payload.jobId)
      .forUpdate()
      .executeTakeFirst();

    if (!job) {
      return {
        kind: 'done',
        result: {
          status: 'stale_discarded',
          decisionReason: 'job_not_found',
          routeId: null,
          retryable: false,
        },
      };
    }

    const leaseExpired =
      job.status === 'running' &&
      (!job.lease_expires_at || job.lease_expires_at.getTime() <= nowStart.getTime());
    const claimable =
      job.status === 'queued' ||
      job.status === 'deferred_policy_unavailable' ||
      (job.status === 'failed' && job.completed_at === null) ||
      leaseExpired;

    if (!claimable) {
      return {
        kind: 'done',
        result: {
          status: job.status,
          decisionReason: job.decision_reason,
          routeId: job.route_id,
          retryable: false,
        },
      };
    }

    const actorRow = await tx
      .selectFrom('users')
      .select(['id', 'email', 'status'])
      .where('tenant_id', '=', payload.tenantId)
      .where('id', '=', job.requested_by)
      .executeTakeFirst();
    const actorEmail = actorRow?.email ?? 'system@files.local';

    const transitionTerminal = async (
      status: AiClassificationJobStatus,
      reason: string,
      action: string,
      policyVersion: string,
      opts?: { retryable?: boolean; delaySeconds?: number; errorCode?: string | null; extraMeta?: Record<string, unknown> }
    ): Promise<Phase1> => {
      const now = new Date();
      const retryable = Boolean(opts?.retryable);
      await tx
        .updateTable('ai_classification_jobs')
        .set({
          status,
          policy_version: policyVersion,
          decision_reason: reason,
          route_id: null,
          destination_zone: null,
          last_error_code: opts?.errorCode ?? null,
          lease_token: null,
          lease_expires_at: null,
          updated_at: now,
          completed_at: retryable ? null : now,
        })
        .where('tenant_id', '=', payload.tenantId)
        .where('id', '=', job.id)
        .execute();
      await recordFolderAiAuditAndOutboxInTx(tx, deps, {
        tenantId: payload.tenantId,
        operationId: `ai-job-${status}-${crypto.randomUUID()}`,
        targetType: 'file',
        targetId: job.file_id,
        actorId: job.requested_by,
        actorEmail,
        action,
        status: status === 'skipped_classified' ? 'allowed' : 'blocked',
        metadata: {
          jobId: job.id,
          versionId: job.version_id,
          fileVersion: String(job.file_version),
          policyVersion,
          decisionReason: reason,
          routeId: null,
          outcome: status,
          ...(opts?.extraMeta ?? {}),
        },
      });
      return {
        kind: 'done',
        result: {
          status,
          decisionReason: reason,
          routeId: null,
          retryable,
          ...(opts?.delaySeconds ? { delaySeconds: opts.delaySeconds } : {}),
        },
      };
    };

    if (job.attempts >= job.max_attempts) {
      return transitionTerminal(
        'failed',
        'max_attempts_exceeded',
        'ai.classification_job_failed',
        String(job.policy_version),
        { retryable: false, errorCode: job.last_error_code ?? 'MAX_ATTEMPTS_EXCEEDED' }
      );
    }

    if (!job.folder_id) {
      return transitionTerminal(
        'stale_discarded',
        'origin_folder_deleted',
        'ai.classification_job_skipped',
        String(job.policy_version)
      );
    }

    const fileRow = await tx
      .selectFrom('files')
      .select([
        'id',
        'folder_id',
        'name',
        'extension',
        'mime_type',
        'size_bytes',
        'classification',
        'version',
        'current_version_id',
        'upload_state',
        'created_by',
        'deleted_at',
      ])
      .where('tenant_id', '=', payload.tenantId)
      .where('id', '=', job.file_id)
      .forShare()
      .executeTakeFirst();

    if (
      !fileRow ||
      fileRow.deleted_at !== null ||
      fileRow.upload_state !== 'active' ||
      String(fileRow.version) !== String(job.file_version) ||
      fileRow.folder_id !== job.folder_id ||
      (fileRow.current_version_id !== null && fileRow.current_version_id !== job.version_id)
    ) {
      return transitionTerminal(
        'stale_discarded',
        'file_state_or_location_changed',
        'ai.classification_job_skipped',
        String(job.policy_version)
      );
    }

    const quarantined = await tx
      .selectFrom('file_tags')
      .select('tag')
      .where('tenant_id', '=', payload.tenantId)
      .where('file_id', '=', fileRow.id)
      .where('tag', '=', 'quarantined')
      .executeTakeFirst();
    if (quarantined) {
      return transitionTerminal(
        'stale_discarded',
        'file_quarantined',
        'ai.classification_job_skipped',
        String(job.policy_version)
      );
    }

    if (fileRow.classification !== 'unset') {
      return transitionTerminal(
        'skipped_classified',
        'already_classified',
        'ai.classification_job_skipped',
        String(job.policy_version)
      );
    }

    const livePolicyRes = await resolveEffectiveFolderAiPolicyInTx(
      tx,
      payload.tenantId,
      fileRow.folder_id
    );
    if (!livePolicyRes.ok) {
      return transitionTerminal(
        'stale_discarded',
        'folder_or_ancestor_deleted',
        'ai.classification_job_skipped',
        String(job.policy_version)
      );
    }

    const { tenantPolicy, effectivePolicy } = livePolicyRes;
    if (effectivePolicy.effectiveClassificationFloor !== 'unset') {
      return transitionTerminal(
        'skipped_policy',
        'ancestor_floor_present',
        'ai.classification_job_skipped',
        effectivePolicy.policyVersion
      );
    }
    if (effectivePolicy.effectiveAiMode === 'disabled') {
      return transitionTerminal(
        'cancelled_revoked',
        'ai_mode_disabled_while_queued',
        'ai.classification_job_cancelled',
        effectivePolicy.policyVersion
      );
    }

    if (!deps.aiRuntime) {
      return transitionTerminal(
        'deferred_policy_unavailable',
        'ai_runtime_unconfigured',
        'ai.classification_job_deferred',
        effectivePolicy.policyVersion,
        { retryable: true, delaySeconds: 15 }
      );
    }

    const effectiveTenantPolicy: TenantAiPolicy = {
      ...tenantPolicy,
      mode: effectivePolicy.effectiveAiMode,
    };
    const dataScope = classifyAiDataScope({
      fileClassification: fileRow.classification,
      ancestorFloorClassification: effectivePolicy.effectiveClassificationFloor,
      isQuarantined: false,
      isDeleted: false,
      includesExcerpt: false,
      tenantPolicy: effectiveTenantPolicy,
    });

    const plan = deps.aiRuntime.planForScope(dataScope, effectiveTenantPolicy, undefined, {
      allowedRouteIds: effectivePolicy.effectiveAllowedRouteIds,
    });
    if (plan.allowedRoutes.length === 0) {
      return transitionTerminal(
        'cancelled_revoked',
        plan.blockedReason === 'EXTERNAL_EGRESS_BLOCKED'
          ? 'allowed_routes_egress_blocked'
          : 'no_permitted_route',
        'ai.classification_job_cancelled',
        effectivePolicy.policyVersion
      );
    }

    const lockKey = `ai_budget:${payload.tenantId}`;
    await sql`SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`.execute(tx);
    const dayStart = new Date();
    dayStart.setUTCHours(0, 0, 0, 0);
    const usageRes = await tx
      .selectFrom('ai_usage_ledger')
      .select((eb) => eb.fn.countAll<string>().as('cnt'))
      .where('tenant_id', '=', payload.tenantId)
      .where('created_at', '>=', dayStart)
      .where('outcome', 'in', ['pending', 'allowed', 'failed', 'stale_discarded'])
      .executeTakeFirstOrThrow();
    if (Number(usageRes.cnt) >= tenantPolicy.dailyRequestBudget) {
      return transitionTerminal(
        'deferred_policy_unavailable',
        'daily_budget_exceeded',
        'ai.classification_job_deferred',
        effectivePolicy.policyVersion,
        { retryable: true, delaySeconds: 60 }
      );
    }

    await assertAuditCapacityAvailable(tx, payload.tenantId, deps.auditCapacityPolicy, 'retraced');

    const ledgerId = crypto.randomUUID();
    await tx
      .insertInto('ai_usage_ledger')
      .values({
        id: ledgerId,
        tenant_id: payload.tenantId,
        operation_id: job.operation_id,
        actor_id: job.requested_by,
        file_id: fileRow.id,
        data_scope: dataScope,
        destination_zone: null,
        route_id: null,
        outcome: 'pending',
      })
      .execute();

    const leaseToken = crypto.randomUUID();
    const leaseExpiresAt = new Date(Date.now() + AI_JOB_LEASE_DURATION_MS);
    const attemptNumber = job.attempts + 1;
    await tx
      .updateTable('ai_classification_jobs')
      .set({
        status: 'running',
        policy_version: effectivePolicy.policyVersion,
        policy_fingerprint: effectivePolicy.policyFingerprint,
        effective_ai_mode: effectivePolicy.effectiveAiMode,
        allowed_route_ids: effectivePolicy.effectiveAllowedRouteIds,
        attempts: attemptNumber,
        last_error_code: null,
        lease_token: leaseToken,
        lease_expires_at: leaseExpiresAt,
        updated_at: new Date(),
      })
      .where('tenant_id', '=', payload.tenantId)
      .where('id', '=', job.id)
      .execute();

    const uploaderRow = await tx
      .selectFrom('users')
      .select('email')
      .where('tenant_id', '=', payload.tenantId)
      .where('id', '=', fileRow.created_by)
      .executeTakeFirst();

    return {
      kind: 'proceed',
      jobId: job.id,
      leaseToken,
      attemptNumber,
      maxAttempts: job.max_attempts,
      operationId: job.operation_id,
      fileId: fileRow.id,
      fileVersion: String(fileRow.version),
      versionId: job.version_id,
      folderId: fileRow.folder_id,
      requestedBy: job.requested_by,
      requestedByEmail: actorEmail,
      ledgerId,
      dataScope,
      effectiveTenantPolicy,
      effectivePolicy,
      context: {
        fileName: fileRow.name,
        extension: fileRow.extension,
        mimeType: fileRow.mime_type,
        sizeBytes: Number(fileRow.size_bytes),
        folderPath: effectivePolicy.folderPath,
        uploaderEmail: uploaderRow?.email ?? 'unknown',
        excerpt: null,
      },
    };
  });

  if (phase1.kind === 'done') {
    return phase1.result;
  }

  const recoverLeaseAndLedger = async (
    ledgerAction: 'delete' | 'fail',
    fallbackReason: string,
    errorCode: string
  ): Promise<void> => {
    try {
      await withTenantTransaction(db, payload.tenantId, async (tx) => {
        if (ledgerAction === 'delete') {
          await tx
            .deleteFrom('ai_usage_ledger')
            .where('tenant_id', '=', payload.tenantId)
            .where('id', '=', phase1.ledgerId)
            .where('outcome', '=', 'pending')
            .execute();
        } else {
          await tx
            .updateTable('ai_usage_ledger')
            .set({ outcome: 'failed' })
            .where('tenant_id', '=', payload.tenantId)
            .where('id', '=', phase1.ledgerId)
            .where('outcome', '=', 'pending')
            .execute();
        }
        const exhausted = phase1.attemptNumber >= phase1.maxAttempts;
        await tx
          .updateTable('ai_classification_jobs')
          .set({
            status: exhausted ? 'failed' : 'queued',
            decision_reason: fallbackReason,
            last_error_code: errorCode,
            lease_token: null,
            lease_expires_at: null,
            updated_at: new Date(),
            completed_at: exhausted ? new Date() : null,
          })
          .where('tenant_id', '=', payload.tenantId)
          .where('id', '=', phase1.jobId)
          .where('lease_token', '=', phase1.leaseToken)
          .execute();
      });
    } catch {
      // Best-effort recovery; expired lease will allow retry later.
    }
  };

  // Phase 2: strictly OUTSIDE PostgreSQL transaction.
  let dispatchResult;
  try {
    dispatchResult = await deps.aiRuntime!.classify({
      tenantId: payload.tenantId,
      dataScope: phase1.dataScope,
      tenantPolicy: phase1.effectiveTenantPolicy,
      context: phase1.context,
      allowedRouteIds: phase1.effectivePolicy.effectiveAllowedRouteIds,
    });
  } catch (err) {
    const isConcurrency = err instanceof AiConcurrencyLimitError;
    const isBlocked = err instanceof AiExternalEgressBlockedError;
    const errorCode = isBlocked
      ? err.code
      : err instanceof AiLocalModelUnavailableError
        ? err.code
        : isConcurrency
          ? err.code
          : err instanceof AiProviderUnavailableError
            ? err.code
            : 'AI_PROVIDER_UNAVAILABLE';
    const exhausted = phase1.attemptNumber >= phase1.maxAttempts;
    const nextStatus: AiClassificationJobStatus = isBlocked
      ? 'cancelled_revoked'
      : isConcurrency && !exhausted
        ? 'queued'
        : 'failed';
    const retryable = !isBlocked && !exhausted;
    const ledgerOutcome = isBlocked ? 'blocked_egress' : 'failed';

    try {
      await withTenantTransaction(db, payload.tenantId, async (tx) => {
        const now = new Date();
        if (isConcurrency) {
          // Pre-dispatch in-process rejection consumes zero budget (M-7).
          await tx
            .deleteFrom('ai_usage_ledger')
            .where('tenant_id', '=', payload.tenantId)
            .where('id', '=', phase1.ledgerId)
            .where('outcome', '=', 'pending')
            .execute();
        } else {
          await tx
            .updateTable('ai_usage_ledger')
            .set({ outcome: ledgerOutcome })
            .where('tenant_id', '=', payload.tenantId)
            .where('id', '=', phase1.ledgerId)
            .execute();
        }
        await tx
          .updateTable('ai_classification_jobs')
          .set({
            status: nextStatus,
            decision_reason: errorCode.toLowerCase(),
            last_error_code: errorCode,
            lease_token: null,
            lease_expires_at: null,
            updated_at: now,
            completed_at: retryable ? null : now,
          })
          .where('tenant_id', '=', payload.tenantId)
          .where('id', '=', phase1.jobId)
          .where('lease_token', '=', phase1.leaseToken)
          .execute();
        await recordFolderAiAuditAndOutboxInTx(tx, deps, {
          tenantId: payload.tenantId,
          operationId: `ai-job-fail-${crypto.randomUUID()}`,
          targetType: 'file',
          targetId: phase1.fileId,
          actorId: phase1.requestedBy,
          actorEmail: phase1.requestedByEmail,
          action:
            nextStatus === 'cancelled_revoked'
              ? 'ai.classification_job_cancelled'
              : 'ai.classification_job_failed',
          status: nextStatus === 'cancelled_revoked' ? 'blocked' : 'failed',
          metadata: {
            jobId: phase1.jobId,
            versionId: phase1.versionId,
            fileVersion: phase1.fileVersion,
            policyVersion: phase1.effectivePolicy.policyVersion,
            decisionReason: errorCode.toLowerCase(),
            routeId: null,
            errorCode,
            outcome: nextStatus,
          },
        });
      });
    } catch {
      await recoverLeaseAndLedger(
        isConcurrency ? 'delete' : 'fail',
        errorCode.toLowerCase(),
        errorCode
      );
    }

    return {
      status: nextStatus,
      decisionReason: errorCode.toLowerCase(),
      routeId: null,
      retryable,
      ...(retryable ? { delaySeconds: isConcurrency ? 5 : 10 * phase1.attemptNumber } : {}),
    };
  }

  if (deps.onBeforeFinalCommit) {
    await deps.onBeforeFinalCommit();
  }

  // Phase 3: Re-verify live file + live policy + fresh `dataScopeNow` + lease ownership (C-2, C-3, H-8).
  try {
    return await withTenantTransaction(db, payload.tenantId, async (tx): Promise<ProcessAiJobResult> => {
      // Hold exclusive hierarchy lock before locking `files` / updating `tenants.authz_epoch` (`R3-P1-02` Cycle B).
      await lockTenantFolderHierarchy(tx, payload.tenantId);
      const now = new Date();
      const jobNow = await tx
        .selectFrom('ai_classification_jobs')
        .select(['id', 'lease_token', 'status'])
        .where('tenant_id', '=', payload.tenantId)
        .where('id', '=', phase1.jobId)
        .forUpdate()
        .executeTakeFirst();
      if (!jobNow || jobNow.status !== 'running' || jobNow.lease_token !== phase1.leaseToken) {
        await tx
          .updateTable('ai_usage_ledger')
          .set({
            outcome: 'stale_discarded',
            destination_zone: dispatchResult.zone,
            route_id: dispatchResult.routeId,
          })
          .where('tenant_id', '=', payload.tenantId)
          .where('id', '=', phase1.ledgerId)
          .where('outcome', '=', 'pending')
          .execute();
        return {
          status: 'stale_discarded',
          decisionReason: 'lease_lost',
          routeId: dispatchResult.routeId,
          retryable: false,
        };
      }

      const fileNow = await tx
        .selectFrom('files')
        .select([
          'id',
          'folder_id',
          'classification',
          'version',
          'current_version_id',
          'deleted_at',
          'upload_state',
          'created_at',
        ])
        .where('tenant_id', '=', payload.tenantId)
        .where('id', '=', phase1.fileId)
        .forUpdate()
        .executeTakeFirst();
      const quarantinedNow = fileNow
        ? await tx
            .selectFrom('file_tags')
            .select('tag')
            .where('tenant_id', '=', payload.tenantId)
            .where('file_id', '=', fileNow.id)
            .where('tag', '=', 'quarantined')
            .executeTakeFirst()
        : undefined;
      const livePolicyNow =
        fileNow && fileNow.deleted_at === null
          ? await resolveEffectiveFolderAiPolicyInTx(tx, payload.tenantId, fileNow.folder_id)
          : { ok: false as const, reason: 'folder_or_ancestor_unavailable' as const };
      const usedRoute = deps.aiRuntime?.registry.routes.find(
        (r) => r.id === dispatchResult.routeId
      );
      const allowedSetNow =
        livePolicyNow.ok && livePolicyNow.effectivePolicy.effectiveAllowedRouteIds !== null
          ? new Set(livePolicyNow.effectivePolicy.effectiveAllowedRouteIds)
          : null;
      const liveTenantPolicy: TenantAiPolicy | null = livePolicyNow.ok
        ? {
            ...livePolicyNow.tenantPolicy,
            mode: livePolicyNow.effectivePolicy.effectiveAiMode,
          }
        : null;
      const dataScopeNow =
        fileNow && livePolicyNow.ok && liveTenantPolicy
          ? classifyAiDataScope({
              fileClassification: fileNow.classification,
              ancestorFloorClassification:
                livePolicyNow.effectivePolicy.effectiveClassificationFloor,
              isQuarantined: Boolean(quarantinedNow),
              isDeleted: fileNow.deleted_at !== null,
              includesExcerpt: false,
              tenantPolicy: liveTenantPolicy,
            })
          : 'prohibited_unknown';

      const policyStillAllowsRoute =
        livePolicyNow.ok &&
        liveTenantPolicy !== null &&
        livePolicyNow.effectivePolicy.effectiveAiMode !== 'disabled' &&
        livePolicyNow.effectivePolicy.effectiveClassificationFloor === 'unset' &&
        Boolean(usedRoute) &&
        (!allowedSetNow || allowedSetNow.has(usedRoute!.id)) &&
        isRouteAllowedForScope(dataScopeNow, usedRoute!, liveTenantPolicy);

      const isStale =
        !fileNow ||
        fileNow.deleted_at !== null ||
        fileNow.upload_state !== 'active' ||
        Boolean(quarantinedNow) ||
        String(fileNow.version) !== phase1.fileVersion ||
        (fileNow.current_version_id !== null &&
          fileNow.current_version_id !== phase1.versionId) ||
        fileNow.folder_id !== phase1.folderId ||
        fileNow.classification !== 'unset' ||
        !policyStillAllowsRoute;

      if (isStale) {
        const reason =
          fileNow && fileNow.classification !== 'unset'
            ? 'classification_changed_during_inference'
            : livePolicyNow.ok &&
                livePolicyNow.effectivePolicy.effectiveClassificationFloor !== 'unset'
              ? 'ancestor_floor_escalated_during_inference'
              : !policyStillAllowsRoute
                ? 'policy_revoked_during_inference'
                : 'file_state_changed_during_inference';
        await tx
          .updateTable('ai_usage_ledger')
          .set({
            outcome: 'stale_discarded',
            destination_zone: dispatchResult.zone,
            route_id: dispatchResult.routeId,
          })
          .where('tenant_id', '=', payload.tenantId)
          .where('id', '=', phase1.ledgerId)
          .execute();
        await tx
          .updateTable('ai_classification_jobs')
          .set({
            status: 'stale_discarded',
            policy_version: livePolicyNow.ok
              ? livePolicyNow.effectivePolicy.policyVersion
              : phase1.effectivePolicy.policyVersion,
            decision_reason: reason,
            route_id: dispatchResult.routeId,
            destination_zone: dispatchResult.zone,
            lease_token: null,
            lease_expires_at: null,
            updated_at: now,
            completed_at: now,
          })
          .where('tenant_id', '=', payload.tenantId)
          .where('id', '=', phase1.jobId)
          .execute();
        await recordFolderAiAuditAndOutboxInTx(tx, deps, {
          tenantId: payload.tenantId,
          operationId: `ai-job-stale-${crypto.randomUUID()}`,
          targetType: 'file',
          targetId: phase1.fileId,
          actorId: phase1.requestedBy,
          actorEmail: phase1.requestedByEmail,
          action: 'ai.suggestion_discarded_stale',
          status: 'blocked',
          metadata: {
            jobId: phase1.jobId,
            versionId: phase1.versionId,
            fileVersion: phase1.fileVersion,
            policyVersion: livePolicyNow.ok
              ? livePolicyNow.effectivePolicy.policyVersion
              : phase1.effectivePolicy.policyVersion,
            decisionReason: reason,
            routeId: dispatchResult.routeId,
            destinationZone: dispatchResult.zone,
            outcome: 'stale_discarded',
          },
        });
        return {
          status: 'stale_discarded',
          decisionReason: reason,
          routeId: dispatchResult.routeId,
          retryable: false,
        };
      }

      const livePolicy = livePolicyNow.ok ? livePolicyNow : null;
      const autoEval = evaluateAutoApplyPolicy({
        currentClassification: fileNow.classification,
        ancestorFloorClassification:
          livePolicy?.effectivePolicy.effectiveClassificationFloor ?? 'unset',
        suggestedLabel: dispatchResult.suggestedLabel,
        confidence: dispatchResult.confidence,
        autoApplyThreshold: livePolicy?.tenantPolicy.autoApplyThreshold ?? null,
      });
      let canAutoApply = autoEval.canAutoApply;
      if (canAutoApply && autoEval.effectiveSuggestedLabel !== fileNow.classification) {
        const detached = await checkDetachedClassificationRetentionInTx(tx, payload.tenantId, {
          fromClassification: fileNow.classification,
          toClassification: autoEval.effectiveSuggestedLabel,
          createdAt: fileNow.created_at,
          fileId: fileNow.id,
        });
        if (detached.blocked) {
          canAutoApply = false;
        }
      }

      const candidateSuggestionId = crypto.randomUUID();
      const sugStatus: 'auto_applied' | 'pending_review' = canAutoApply
        ? 'auto_applied'
        : 'pending_review';
      const inserted = await tx
        .insertInto('ai_classification_suggestions')
        .values({
          id: candidateSuggestionId,
          tenant_id: payload.tenantId,
          operation_id: phase1.operationId,
          file_id: fileNow.id,
          file_version: fileNow.version,
          suggested_label: autoEval.effectiveSuggestedLabel,
          confidence: dispatchResult.confidence,
          reason: dispatchResult.reason,
          data_scope: dispatchResult.dataScope,
          destination_zone: dispatchResult.zone,
          route_id: dispatchResult.routeId,
          model_name: dispatchResult.model,
          status: sugStatus,
          requested_by: phase1.requestedBy,
          decided_by: canAutoApply ? phase1.requestedBy : null,
          decided_at: canAutoApply ? now : null,
        })
        .onConflict((oc) => oc.columns(['tenant_id', 'operation_id']).doNothing())
        .returning('id')
        .executeTakeFirst();

      if (!inserted) {
        // Conflict: NEVER write a dangling suggestion_id or mutate files (H-8).
        const existingSug = await tx
          .selectFrom('ai_classification_suggestions')
          .select(['id', 'file_id'])
          .where('tenant_id', '=', payload.tenantId)
          .where('operation_id', '=', phase1.operationId)
          .executeTakeFirst();
        const sameFile = existingSug && existingSug.file_id === fileNow.id;
        await tx
          .updateTable('ai_usage_ledger')
          .set({
            outcome: 'stale_discarded',
            destination_zone: dispatchResult.zone,
            route_id: dispatchResult.routeId,
          })
          .where('tenant_id', '=', payload.tenantId)
          .where('id', '=', phase1.ledgerId)
          .execute();
        await tx
          .updateTable('ai_classification_jobs')
          .set({
            status: 'stale_discarded',
            decision_reason: 'suggestion_operation_conflict',
            suggestion_id: sameFile ? existingSug.id : null,
            route_id: dispatchResult.routeId,
            destination_zone: dispatchResult.zone,
            lease_token: null,
            lease_expires_at: null,
            updated_at: now,
            completed_at: now,
          })
          .where('tenant_id', '=', payload.tenantId)
          .where('id', '=', phase1.jobId)
          .execute();
        await recordFolderAiAuditAndOutboxInTx(tx, deps, {
          tenantId: payload.tenantId,
          operationId: `ai-job-conflict-${crypto.randomUUID()}`,
          targetType: 'file',
          targetId: phase1.fileId,
          actorId: phase1.requestedBy,
          actorEmail: phase1.requestedByEmail,
          action: 'ai.suggestion_discarded_stale',
          status: 'blocked',
          metadata: {
            jobId: phase1.jobId,
            versionId: phase1.versionId,
            fileVersion: phase1.fileVersion,
            policyVersion:
              livePolicy?.effectivePolicy.policyVersion ?? phase1.effectivePolicy.policyVersion,
            decisionReason: 'suggestion_operation_conflict',
            routeId: dispatchResult.routeId,
            destinationZone: dispatchResult.zone,
            outcome: 'stale_discarded',
          },
        });
        return {
          status: 'stale_discarded',
          decisionReason: 'suggestion_operation_conflict',
          routeId: dispatchResult.routeId,
          retryable: false,
        };
      }

      const suggestionId = inserted.id;

      await tx
        .updateTable('ai_usage_ledger')
        .set({
          outcome: 'allowed',
          destination_zone: dispatchResult.zone,
          route_id: dispatchResult.routeId,
        })
        .where('tenant_id', '=', payload.tenantId)
        .where('id', '=', phase1.ledgerId)
        .execute();

      if (canAutoApply) {
        const updatedFile = await tx
          .updateTable('files')
          .set({
            classification: autoEval.effectiveSuggestedLabel,
            version: sql<string>`version + 1`,
            updated_by: phase1.requestedBy,
            updated_at: now,
          })
          .where('tenant_id', '=', payload.tenantId)
          .where('id', '=', fileNow.id)
          .returning(['version'])
          .executeTakeFirstOrThrow();

        await carryForwardFileObjectMappingInTx(
          tx,
          payload.tenantId,
          fileNow.id,
          fileNow.version,
          updatedFile.version,
          phase1.requestedBy
        );

        if (autoEval.effectiveSuggestedLabel === 'confidential') {
          await tx
            .updateTable('tenants')
            .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
            .where('id', '=', payload.tenantId)
            .execute();
        }

        await lockTenantSyncFeed(tx, payload.tenantId);
        await tx
          .insertInto('sync_changes')
          .values({
            tenant_id: payload.tenantId,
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

      const decisionReason = canAutoApply ? 'auto_applied' : 'suggestion_pending_review';
      await tx
        .updateTable('ai_classification_jobs')
        .set({
          status: 'completed',
          decision_reason: decisionReason,
          route_id: dispatchResult.routeId,
          destination_zone: dispatchResult.zone,
          suggestion_id: suggestionId,
          lease_token: null,
          lease_expires_at: null,
          updated_at: now,
          completed_at: now,
        })
        .where('tenant_id', '=', payload.tenantId)
        .where('id', '=', phase1.jobId)
        .execute();

      await recordFolderAiAuditAndOutboxInTx(tx, deps, {
        tenantId: payload.tenantId,
        operationId: `ai-job-completed-${crypto.randomUUID()}`,
        targetType: 'file',
        targetId: fileNow.id,
        actorId: phase1.requestedBy,
        actorEmail: phase1.requestedByEmail,
        action: 'ai.classification_job_completed',
        status: 'allowed',
        classification: canAutoApply
          ? autoEval.effectiveSuggestedLabel
          : fileNow.classification,
        metadata: {
          jobId: phase1.jobId,
          suggestionId,
          versionId: phase1.versionId,
          fileVersion: phase1.fileVersion,
          policyVersion:
            livePolicy?.effectivePolicy.policyVersion ?? phase1.effectivePolicy.policyVersion,
          decisionReason,
          routeId: dispatchResult.routeId,
          destinationZone: dispatchResult.zone,
          suggestedLabel: autoEval.effectiveSuggestedLabel,
          outcome: 'completed',
        },
      });

      return {
        status: 'completed',
        decisionReason,
        routeId: dispatchResult.routeId,
        retryable: false,
      };
    });
  } catch (phase3Err) {
    await recoverLeaseAndLedger('fail', 'phase3_commit_failed', 'PHASE3_COMMIT_FAILED');
    throw phase3Err;
  }
}

export async function getFileClassificationStatus(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  fileId: string
): Promise<{
  fileId: string;
  classification: ClassificationLabel;
  version: string;
  currentVersionId: string | null;
  effectivePolicy: EffectiveFolderAiPolicy | FileClassificationPolicySummary;
  latestJob: AiClassificationJobDto | FileClassificationJobSummaryDto | null;
  latestSuggestion: {
    id: string;
    fileVersion: string;
    suggestedLabel: 'confidential' | 'internal' | 'public';
    confidence: number;
    reason: string;
    routeId: string;
    destinationZone: AiDestinationZone;
    status: 'pending_review' | 'auto_applied' | 'accepted' | 'rejected';
    createdAt: string;
  } | null;
}> {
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
        'upload_state',
        'deleted_at',
      ])
      .where('tenant_id', '=', effectiveUser.tenantId)
      .where('id', '=', fileId)
      .where('deleted_at', 'is', null)
      .where('upload_state', '=', 'active')
      .executeTakeFirst();
    if (!fileRow) {
      throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
    }

    if (effectiveUser.apiToken) {
      const liveToken = await verifyApiTokenLiveInTx(tx, {
        tenantId: effectiveUser.tenantId,
        tokenId: effectiveUser.apiToken.id,
        userId: effectiveUser.id,
        requiredScope: 'files:metadata:read',
        folderId: fileRow.folder_id,
        lockMode: 'share',
      });
      if (!liveToken.ok) {
        if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
          throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
        }
        throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
      }
    }

    const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileId);
    if (
      !access ||
      !access.exists ||
      access.deletedAt !== null ||
      access.accessMode !== 'full' ||
      access.uploadState !== 'active'
    ) {
      throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
    }
    if (!can(access.capabilities, 'item.preview')) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Insufficient permissions to view file status');
    }

    // AccessKit `file_governance_read` isolates `guest` from `confidential` file governance data (H-3).
    const bundle = compileTenantAccessKitBundle(effectiveUser.tenantId);
    const govDecision = authorize(bundle.compiled, {
      principal: toPrincipalSnapshot(effectiveUser, epoch),
      resource: {
        type: 'file_governance_record',
        id: fileRow.id,
        tenantId: effectiveUser.tenantId,
        version: String(fileRow.version),
        attributes: {
          classification: fileRow.classification,
          uploadState: fileRow.upload_state,
        },
      },
      action: 'file_governance_read',
      expectedAccessEpoch: epoch,
    });
    if (govDecision.outcome !== 'allow') {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        `AccessKit denied file classification status read: ${govDecision.reasonCode}`
      );
    }

    const policyRes = await resolveEffectiveFolderAiPolicyInTx(
      tx,
      effectiveUser.tenantId,
      fileRow.folder_id
    );
    if (!policyRes.ok) {
      throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
    }

    const canViewFullPolicy =
      !effectiveUser.apiToken &&
      effectiveUser.userType !== 'guest' &&
      (effectiveUser.role === 'sys_admin' || effectiveUser.role === 'sec_admin');

    const latestJobRow = await tx
      .selectFrom('ai_classification_jobs')
      .selectAll()
      .where('tenant_id', '=', effectiveUser.tenantId)
      .where('file_id', '=', fileId)
      .orderBy('created_at', 'desc')
      .executeTakeFirst();

    const latestSuggestionRow = await tx
      .selectFrom('ai_classification_suggestions')
      .select([
        'id',
        'file_version',
        'suggested_label',
        'confidence',
        'reason',
        'route_id',
        'destination_zone',
        'status',
        'created_at',
      ])
      .where('tenant_id', '=', effectiveUser.tenantId)
      .where('file_id', '=', fileId)
      .orderBy('created_at', 'desc')
      .executeTakeFirst();

    return {
      fileId: fileRow.id,
      classification: fileRow.classification,
      version: String(fileRow.version),
      currentVersionId: fileRow.current_version_id,
      effectivePolicy: canViewFullPolicy
        ? policyRes.effectivePolicy
        : {
            classificationRequirement:
              policyRes.effectivePolicy.effectiveClassificationRequirement,
            effectiveClassificationFloor:
              policyRes.effectivePolicy.effectiveClassificationFloor,
            policyVersion: policyRes.effectivePolicy.policyVersion,
          },
      latestJob: latestJobRow
        ? canViewFullPolicy
          ? mapJobRow(latestJobRow)
          : mapJobSummaryRow(latestJobRow)
        : null,
      latestSuggestion: latestSuggestionRow
        ? {
            id: latestSuggestionRow.id,
            fileVersion: String(latestSuggestionRow.file_version),
            suggestedLabel: latestSuggestionRow.suggested_label,
            confidence: latestSuggestionRow.confidence,
            reason: latestSuggestionRow.reason,
            routeId: latestSuggestionRow.route_id,
            destinationZone: latestSuggestionRow.destination_zone,
            status: latestSuggestionRow.status,
            createdAt: latestSuggestionRow.created_at.toISOString(),
          }
        : null,
    };
  });
}
