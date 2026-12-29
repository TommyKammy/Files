import crypto from 'node:crypto';
import type { Checkpoint, JsonObject, Workflow } from '@draflow/core';
import {
  HOST_COMMAND_WAIT_KIND,
  type HostCommandOutcome,
  type HostCommandWaitRequest,
} from '@draflow/host-command';
import {
  APPROVAL_WAIT_KIND,
  type ApprovalDecision,
  type ApprovalReason,
} from '@draflow/human-task';
import type { RuleReference } from '@draflow/rule-node';
import type { ResolvedRuleDefinition, RuleDefinition } from '@draflow/rules';
import { sql, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import { AuditCapacityExceededError } from '../observability/audit-types.js';
import { validateTargetId } from '../security/denial-audit.js';
import { PUBLIC_LINK_GRANTEE_LABEL } from '../domain/external-share-expiry.js';
import { validateShareGrantExpiryPolicyInTx } from './permission-repository.js';
import { lockTenantSyncFeed } from './sync-repository.js';
import {
  checkDetachedClassificationRetentionInTx,
  checkDetachedFolderProtectionsInTx,
} from './legal-hold-repository.js';
import { carryForwardOrSnapshotVersionRetentionInTx } from './version-retention-repository.js';
import type {
  FileShareScope,
  GovernanceApprovalStatus,
  GovernanceOperationStatus,
  GovernancePurpose,
  GovernanceRunStatus,
  GovernanceTriggerEvent,
  OltpDatabase,
} from '../db/types.js';
import {
  can,
  pickStricterClassification,
  type Capability,
  type ClassificationLabel,
  type UserRole,
} from '../domain/capabilities.js';
import {
  assertGovernanceId,
  assertGovernancePurpose,
  assertGovernanceTriggerEvent,
  assertGovernanceWorkflowAllowed,
  buildApprovalResumeData,
  buildGovernanceWorkflowDefinition,
  buildHostCommandResumeData,
  computeApprovalReceiptDigest,
  computeCanonicalDigest,
  createGovernanceNodeRegistry,
  runDraflowStep,
  toResolvedRuleDefinition,
  validateAndFreezeRuleDefinition,
  validateGovernanceActionPayload,
  validateGovernanceEventFacts,
  type GovernanceActionPayload,
  type GovernanceEventFacts,
} from '../domain/draflow-governance.js';
import {
  enqueueOutboxEvent,
  type AuditScopeSnapshot,
  type OutboxCapacityPolicy,
  recordAuditLog,
} from '../outbox/outbox-service.js';
import {
  readDbClockTimestampInTx,
  resolveTargetAccess,
  type OltpAuthUser,
} from './authorization-repository.js';
import {
  lockIdempotencyKey,
  lockTenantFolderHierarchy,
  OltpDomainError,
} from './folder-repository.js';
import { ingestSourceActivityEvent } from './timeline-repository.js';

const GOVERNANCE_ADMIN_ROLES = new Set<UserRole>(['sys_admin', 'sec_admin']);
const PRIVILEGED_TRIGGER_EVENTS = new Set<GovernanceTriggerEvent>([
  'dlp.scan_completed',
  'file.classification_changed',
]);
const DEFAULT_APPROVAL_TTL_SECONDS = 24 * 60 * 60;
const MAX_APPROVAL_TTL_SECONDS = 30 * 24 * 60 * 60;

export interface GovernanceDeniedResult {
  denied: true;
  status: 403;
  code: string;
  message: string;
  auditRecorded?: true;
}

export interface GovernanceRuleRecord {
  ruleId: string;
  revision: number;
  contentDigest: string;
  definition: RuleDefinition;
  createdBy: string;
  createdAt: string;
}

export interface GovernanceWorkflowRecord {
  definitionId: string;
  revision: number;
  name: string;
  triggerEvent: GovernanceTriggerEvent;
  pinnedRuleId: string;
  pinnedRuleRevision: number;
  approvalPolicyId: string;
  approvalPolicyRevision: number;
  autoCommitWhenUnmatched: boolean;
  contentDigest: string;
  active: boolean;
  createdBy: string;
  createdAt: string;
}

export interface GovernanceOperationRecord {
  id: string;
  triggerEvent: GovernanceTriggerEvent;
  definitionId: string;
  definitionRevision: number;
  targetType: 'file';
  targetId: string;
  targetVersion: string;
  requestedBy: string;
  purpose: GovernancePurpose;
  actionPayload: Record<string, unknown>;
  status: GovernanceOperationStatus;
  attemptCount: number;
  result: Record<string, unknown> | null;
  failureCode: string | null;
  failureReason: string | null;
  committedAt: string | null;
  canceledAt: string | null;
  canceledBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface GovernanceRunRecord {
  id: string;
  operationId: string;
  definitionId: string;
  definitionRevision: number;
  status: GovernanceRunStatus;
  waitKind: string | null;
  ruleEvidence: Record<string, unknown> | null;
  errorMessage: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface GovernanceApprovalRecord {
  id: string;
  operationId: string;
  runId: string;
  approvalStepId: string;
  occurrence: number;
  policyId: string;
  policyRevision: number;
  definitionId: string;
  definitionRevision: number;
  targetType: 'file';
  targetId: string;
  targetVersion: string;
  purpose: GovernancePurpose;
  requestedBy: string;
  status: GovernanceApprovalStatus;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionReason: string | null;
  receiptDigest: string | null;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface GovernanceOperationBundle {
  operation: GovernanceOperationRecord;
  run: GovernanceRunRecord;
  approval: GovernanceApprovalRecord | null;
  replayed?: boolean;
  expired?: boolean;
  alreadyCanceled?: boolean;
}

type DbRuleRow = {
  tenant_id: string;
  rule_id: string;
  revision: number;
  content_digest: string;
  definition_json: Record<string, unknown>;
  created_by: string;
  created_at: Date;
};

type DbWorkflowRow = {
  tenant_id: string;
  definition_id: string;
  revision: number;
  name: string;
  trigger_event: GovernanceTriggerEvent;
  pinned_rule_id: string;
  pinned_rule_revision: number;
  approval_policy_id: string;
  approval_policy_revision: number;
  auto_commit_when_unmatched: boolean;
  workflow_json: Record<string, unknown>;
  content_digest: string;
  active: boolean;
  created_by: string;
  created_at: Date;
};

type DbOperationRow = {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  payload_hash: string;
  trigger_event: GovernanceTriggerEvent;
  definition_id: string;
  definition_revision: number;
  target_type: 'file';
  target_id: string;
  target_version: string;
  requested_by: string;
  purpose: GovernancePurpose;
  action_payload_json: Record<string, unknown>;
  status: GovernanceOperationStatus;
  attempt_count: number;
  result_json: Record<string, unknown> | null;
  failure_code: string | null;
  failure_reason: string | null;
  committed_at: Date | null;
  canceled_at: Date | null;
  canceled_by: string | null;
  created_at: Date;
  updated_at: Date;
};

type DbRunRow = {
  id: string;
  tenant_id: string;
  operation_id: string;
  definition_id: string;
  definition_revision: number;
  status: GovernanceRunStatus;
  wait_kind: string | null;
  wait_request_json: Record<string, unknown> | null;
  checkpoint_json: Record<string, unknown> | null;
  rule_evidence_json: Record<string, unknown> | null;
  run_data_json: Record<string, unknown> | null;
  error_message: string | null;
  created_at: Date;
  updated_at: Date;
};

type DbApprovalRow = {
  id: string;
  tenant_id: string;
  operation_id: string;
  run_id: string;
  approval_step_id: string;
  occurrence: number;
  policy_id: string;
  policy_revision: number;
  definition_id: string;
  definition_revision: number;
  target_type: 'file';
  target_id: string;
  target_version: string;
  purpose: GovernancePurpose;
  requested_by: string;
  status: GovernanceApprovalStatus;
  decided_by: string | null;
  decided_at: Date | null;
  decision_reason: string | null;
  receipt_digest: string | null;
  expires_at: Date;
  created_at: Date;
  updated_at: Date;
};

function toIso(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function toIsoOrNull(value: Date | string | null): string | null {
  return value === null ? null : toIso(value);
}

function mapOperationRow(row: DbOperationRow): GovernanceOperationRecord {
  return {
    id: row.id,
    triggerEvent: row.trigger_event,
    definitionId: row.definition_id,
    definitionRevision: row.definition_revision,
    targetType: row.target_type,
    targetId: row.target_id,
    targetVersion: String(row.target_version),
    requestedBy: row.requested_by,
    purpose: row.purpose,
    actionPayload: row.action_payload_json,
    status: row.status,
    attemptCount: row.attempt_count,
    result: row.result_json,
    failureCode: row.failure_code,
    failureReason: row.failure_reason,
    committedAt: toIsoOrNull(row.committed_at),
    canceledAt: toIsoOrNull(row.canceled_at),
    canceledBy: row.canceled_by,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function mapRunRow(row: DbRunRow): GovernanceRunRecord {
  return {
    id: row.id,
    operationId: row.operation_id,
    definitionId: row.definition_id,
    definitionRevision: row.definition_revision,
    status: row.status,
    waitKind: row.wait_kind,
    ruleEvidence: row.rule_evidence_json,
    errorMessage: row.error_message,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function mapApprovalRow(row: DbApprovalRow): GovernanceApprovalRecord {
  return {
    id: row.id,
    operationId: row.operation_id,
    runId: row.run_id,
    approvalStepId: row.approval_step_id,
    occurrence: row.occurrence,
    policyId: row.policy_id,
    policyRevision: row.policy_revision,
    definitionId: row.definition_id,
    definitionRevision: row.definition_revision,
    targetType: row.target_type,
    targetId: row.target_id,
    targetVersion: String(row.target_version),
    purpose: row.purpose,
    requestedBy: row.requested_by,
    status: row.status,
    decidedBy: row.decided_by,
    decidedAt: toIsoOrNull(row.decided_at),
    decisionReason: row.decision_reason,
    receiptDigest: row.receipt_digest,
    expiresAt: toIso(row.expires_at),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function scopeForFile(tenantId: string, fileId: string, actorId: string): AuditScopeSnapshot {
  return {
    tenantId,
    targetType: 'file',
    targetId: fileId,
    actorId,
    capturedAt: new Date().toISOString(),
  };
}

function scopeForTenant(
  tenantId: string,
  targetType: string,
  targetId: string,
  actorId: string
): AuditScopeSnapshot {
  return {
    tenantId,
    targetType,
    targetId,
    actorId,
    capturedAt: new Date().toISOString(),
  };
}

function needsHierarchyLock(
  purpose: GovernancePurpose,
  actionPayload: GovernanceActionPayload
): boolean {
  // Always hold exclusive hierarchy lock for quarantine (including in-place quarantine)
  // to stay deadlock-free with MCP shared-hierarchy verification (`R3-P1-02` Cycle B).
  // Also serialize external_partner share_allow commits with tenant external share expiry
  // policy updates (`Issue #46` P1-03).
  if (purpose === 'move' || purpose === 'quarantine') return true;
  if (purpose === 'share_allow') {
    return (actionPayload as { scope?: string } | null)?.scope === 'external_partner';
  }
  return false;
}

function isPgUniqueViolation(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code?: string }).code === '23505'
  );
}

async function loadActiveMemberUser(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string
): Promise<(OltpAuthUser & { displayName?: string }) | null> {
  const row = await tx
    .selectFrom('users')
    .select(['id', 'tenant_id', 'email', 'display_name', 'role', 'user_type', 'status'])
    .where('tenant_id', '=', tenantId)
    .where('id', '=', userId)
    .executeTakeFirst();
  if (!row || row.status !== 'active' || row.user_type === 'guest') {
    return null;
  }
  return {
    id: row.id,
    tenantId: row.tenant_id,
    email: row.email,
    displayName: row.display_name,
    role: row.role,
    userType: row.user_type,
    status: row.status,
  };
}

async function checkGovernanceAdminInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string
): Promise<OltpAuthUser | null> {
  const user = await loadActiveMemberUser(tx, tenantId, userId);
  if (!user || !GOVERNANCE_ADMIN_ROLES.has(user.role)) {
    return null;
  }
  return user;
}

async function checkActiveDestinationFolder(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  actor: OltpAuthUser,
  folderId: string,
  asOf?: Date
): Promise<{ ok: true } | { ok: false; code: string; reason: string }> {
  const folder = await tx
    .selectFrom('folders')
    .select(['id', 'deleted_at'])
    .where('tenant_id', '=', tenantId)
    .where('id', '=', folderId)
    .executeTakeFirst();
  if (!folder || folder.deleted_at !== null) {
    return {
      ok: false,
      code: 'DESTINATION_UNAVAILABLE',
      reason: 'Destination folder does not exist or is deleted',
    };
  }
  const deletedAncestor = await tx
    .selectFrom('folder_closures as fc')
    .innerJoin('folders as f', (join) =>
      join.onRef('f.tenant_id', '=', 'fc.tenant_id').onRef('f.id', '=', 'fc.ancestor_id')
    )
    .select('f.id')
    .where('fc.tenant_id', '=', tenantId)
    .where('fc.descendant_id', '=', folderId)
    .where('f.deleted_at', 'is not', null)
    .executeTakeFirst();
  if (deletedAncestor) {
    return {
      ok: false,
      code: 'DESTINATION_UNAVAILABLE',
      reason: 'Destination folder has a deleted ancestor',
    };
  }
  if (!GOVERNANCE_ADMIN_ROLES.has(actor.role)) {
    const destAccess = await resolveTargetAccess(tx, actor, 'folder', folderId, { asOf });
    if (
      !destAccess ||
      !destAccess.exists ||
      destAccess.deletedAt !== null ||
      destAccess.accessMode !== 'full' ||
      (!can(destAccess.capabilities, 'item.upload_new') &&
        !can(destAccess.capabilities, 'folder.create'))
    ) {
      return {
        ok: false,
        code: 'DESTINATION_FORBIDDEN',
        reason: 'Requester lacks write permission on destination folder',
      };
    }
  }
  return { ok: true };
}

function requiredCapabilityForPurpose(purpose: GovernancePurpose): Capability | 'admin_or_classification' {
  switch (purpose) {
    case 'move':
      return 'item.move';
    case 'tag':
      return 'metadata.edit';
    case 'share_allow':
      return 'share_link.create';
    case 'quarantine':
      return 'admin_or_classification';
  }
}

async function checkRequesterPurposeAccess(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  requester: OltpAuthUser,
  fileId: string,
  purpose: GovernancePurpose,
  asOf?: Date
): Promise<{ ok: true } | { ok: false; status: 403 | 404; code: string; reason: string }> {
  const access = await resolveTargetAccess(tx, requester, 'file', fileId, { asOf });
  if (
    !access ||
    !access.exists ||
    access.deletedAt !== null ||
    access.uploadState !== 'active'
  ) {
    return {
      ok: false,
      status: 404,
      code: 'FILE_NOT_FOUND',
      reason: 'Target file not found or inactive',
    };
  }
  if (access.accessMode !== 'full') {
    return {
      ok: false,
      status: 403,
      code: 'FORBIDDEN',
      reason: 'Full access required on target file',
    };
  }

  const req = requiredCapabilityForPurpose(purpose);
  if (req === 'admin_or_classification') {
    if (
      !GOVERNANCE_ADMIN_ROLES.has(requester.role) &&
      !can(access.capabilities, 'classification.edit')
    ) {
      return {
        ok: false,
        status: 403,
        code: 'FORBIDDEN',
        reason: 'classification.edit or security admin role required for quarantine',
      };
    }
    return { ok: true };
  }

  if (purpose === 'tag') {
    if (
      !can(access.capabilities, 'metadata.edit') &&
      !can(access.capabilities, 'item.edit_content')
    ) {
      return {
        ok: false,
        status: 403,
        code: 'FORBIDDEN',
        reason: 'metadata.edit or item.edit_content required to tag file',
      };
    }
    return { ok: true };
  }

  if (!can(access.capabilities, req)) {
    return {
      ok: false,
      status: 403,
      code: 'FORBIDDEN',
      reason: `${req} required for governance purpose ${purpose}`,
    };
  }
  return { ok: true };
}

function makePinnedRuleResolver(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): (ref: RuleReference) => Promise<ResolvedRuleDefinition | undefined> {
  return async (ref) => {
    const row = await tx
      .selectFrom('governance_rule_definitions')
      .select(['rule_id', 'revision', 'content_digest', 'definition_json'])
      .where('tenant_id', '=', tenantId)
      .where('rule_id', '=', ref.id)
      .where('revision', '=', ref.revision)
      .executeTakeFirst();
    if (!row) {
      return undefined;
    }
    return toResolvedRuleDefinition(
      row.definition_json as unknown as RuleDefinition,
      row.content_digest
    );
  };
}

function computeHostCommandId(params: {
  tenantId: string;
  operationId: string;
  commandType: string;
  step: string;
}): string {
  const hash = crypto
    .createHash('sha256')
    .update(
      JSON.stringify([
        params.tenantId,
        params.operationId,
        params.commandType,
        params.step,
      ])
    )
    .digest('hex')
    .slice(0, 32);
  return `cmd_${hash}`;
}

export async function publishGovernanceRule(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email'>,
  input: {
    rule: unknown;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    onAuditFailure?: () => void;
  },
  boss?: PgBoss
): Promise<GovernanceRuleRecord | GovernanceDeniedResult> {
  const admin = await checkGovernanceAdminInTx(tx, user.tenantId, user.id);
  if (!admin) {
    const rawRuleId =
      input.rule && typeof input.rule === 'object' && !Array.isArray(input.rule)
        ? (input.rule as { id?: unknown }).id
        : undefined;
    const ruleTargetIds = [validateTargetId(rawRuleId)].filter(
      (v): v is string => v !== null
    );
    await sql`SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: input.actorIp,
        action: 'governance.rule.publish_denied',
        targetType: 'tenant',
        targetId: user.tenantId,
        status: 'blocked',
        scopeSnapshot: scopeForTenant(user.tenantId, 'governance_rule', 'publish', user.id),
        correlationId: input.correlationId ?? null,
        metadata: {
          reason: 'requires_governance_admin',
          ...(ruleTargetIds.length > 0 ? { targetIds: ruleTargetIds } : {}),
        },
      });
      await sql`RELEASE SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest sec_admin or sys_admin required to publish governance rules',
      auditRecorded: true,
    };
  }

  const { definition, contentDigest } = validateAndFreezeRuleDefinition(input.rule);
  const now = new Date();
  try {
    await tx
      .insertInto('governance_rule_definitions')
      .values({
        tenant_id: user.tenantId,
        rule_id: definition.id,
        revision: definition.revision,
        content_digest: contentDigest,
        definition_json: definition as unknown as Record<string, unknown>,
        created_by: admin.id,
        created_at: now,
      })
      .execute();
  } catch (err) {
    if (isPgUniqueViolation(err)) {
      throw new OltpDomainError(
        'RULE_REVISION_EXISTS',
        409,
        `Rule "${definition.id}" revision ${definition.revision} already exists and is immutable`
      );
    }
    throw err;
  }

  const operationId = crypto.randomUUID();
  const scopeSnapshot = scopeForTenant(
    user.tenantId,
    'governance_rule',
    `${definition.id}@r${definition.revision}`,
    admin.id
  );
  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: admin.id,
    actorEmail: admin.email,
    actorIp: input.actorIp,
    action: 'governance.rule.published',
    targetType: 'governance_rule',
    targetId: `${definition.id}@r${definition.revision}`,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      ruleId: definition.id,
      revision: definition.revision,
      contentDigest,
    },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'governance.rule.published',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: admin.id,
        ruleId: definition.id,
        revision: definition.revision,
        contentDigest,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  return {
    ruleId: definition.id,
    revision: definition.revision,
    contentDigest,
    definition,
    createdBy: admin.id,
    createdAt: now.toISOString(),
  };
}

export async function publishGovernanceWorkflow(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email'>,
  input: {
    definitionId: unknown;
    revision: unknown;
    name: unknown;
    triggerEvent: unknown;
    pinnedRuleId: unknown;
    pinnedRuleRevision: unknown;
    approvalPolicyId: unknown;
    approvalPolicyRevision: unknown;
    autoCommitWhenUnmatched?: unknown;
    workflow?: unknown;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    onAuditFailure?: () => void;
  },
  boss?: PgBoss
): Promise<GovernanceWorkflowRecord | GovernanceDeniedResult> {
  const admin = await checkGovernanceAdminInTx(tx, user.tenantId, user.id);
  if (!admin) {
    const workflowTargetIds = [
      ...new Set(
        [input.definitionId, input.pinnedRuleId, input.approvalPolicyId]
          .map((v) => validateTargetId(typeof v === 'string' ? v.trim() : v))
          .filter((v): v is string => v !== null)
      ),
    ];
    await sql`SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: input.actorIp,
        action: 'governance.workflow.publish_denied',
        targetType: 'tenant',
        targetId: user.tenantId,
        status: 'blocked',
        scopeSnapshot: scopeForTenant(user.tenantId, 'governance_workflow', 'publish', user.id),
        correlationId: input.correlationId ?? null,
        metadata: {
          reason: 'requires_governance_admin',
          ...(workflowTargetIds.length > 0 ? { targetIds: workflowTargetIds } : {}),
        },
      });
      await sql`RELEASE SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest sec_admin or sys_admin required to publish governance workflows',
      auditRecorded: true,
    };
  }

  const definitionId = assertGovernanceId(input.definitionId, 'definitionId');
  const pinnedRuleId = assertGovernanceId(input.pinnedRuleId, 'pinnedRuleId');
  const approvalPolicyId = assertGovernanceId(input.approvalPolicyId, 'approvalPolicyId');
  const triggerEvent = assertGovernanceTriggerEvent(input.triggerEvent);

  if (
    typeof input.revision !== 'number' ||
    !Number.isSafeInteger(input.revision) ||
    input.revision < 1
  ) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'revision must be a positive integer');
  }
  if (
    typeof input.pinnedRuleRevision !== 'number' ||
    !Number.isSafeInteger(input.pinnedRuleRevision) ||
    input.pinnedRuleRevision < 1
  ) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'pinnedRuleRevision must be a positive integer'
    );
  }
  if (
    typeof input.approvalPolicyRevision !== 'number' ||
    !Number.isSafeInteger(input.approvalPolicyRevision) ||
    input.approvalPolicyRevision < 1
  ) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'approvalPolicyRevision must be a positive integer'
    );
  }
  if (typeof input.name !== 'string' || input.name.trim().length === 0 || input.name.length > 120) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'name must be 1..120 characters');
  }
  const autoCommitWhenUnmatched = Boolean(input.autoCommitWhenUnmatched);

  const ruleRow = (await tx
    .selectFrom('governance_rule_definitions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('rule_id', '=', pinnedRuleId)
    .where('revision', '=', input.pinnedRuleRevision)
    .executeTakeFirst()) as DbRuleRow | undefined;
  if (!ruleRow) {
    throw new OltpDomainError(
      'RULE_NOT_FOUND',
      404,
      `Pinned rule "${pinnedRuleId}" revision ${input.pinnedRuleRevision} not found`
    );
  }

  let workflow: Workflow;
  let contentDigest: string;
  if (input.workflow !== undefined) {
    const candidate = input.workflow as Workflow;
    const registry = createGovernanceNodeRegistry(makePinnedRuleResolver(tx, user.tenantId));
    assertGovernanceWorkflowAllowed(candidate, registry, {
      ruleId: pinnedRuleId,
      revision: input.pinnedRuleRevision,
      contentDigest: ruleRow.content_digest,
    });
    workflow = candidate;
    contentDigest = computeCanonicalDigest(workflow);
  } else {
    const built = buildGovernanceWorkflowDefinition({
      definitionId,
      revision: input.revision,
      name: input.name.trim(),
      pinnedRuleId,
      pinnedRuleRevision: input.pinnedRuleRevision,
      pinnedRuleContentDigest: ruleRow.content_digest,
      approvalPolicyId,
      approvalPolicyRevision: input.approvalPolicyRevision,
      autoCommitWhenUnmatched,
    });
    workflow = built.workflow;
    contentDigest = built.contentDigest;
  }

  const now = new Date();
  try {
    await tx
      .insertInto('governance_workflow_definitions')
      .values({
        tenant_id: user.tenantId,
        definition_id: definitionId,
        revision: input.revision,
        name: input.name.trim(),
        trigger_event: triggerEvent,
        pinned_rule_id: pinnedRuleId,
        pinned_rule_revision: input.pinnedRuleRevision,
        approval_policy_id: approvalPolicyId,
        approval_policy_revision: input.approvalPolicyRevision,
        auto_commit_when_unmatched: autoCommitWhenUnmatched,
        workflow_json: workflow as unknown as Record<string, unknown>,
        content_digest: contentDigest,
        active: true,
        created_by: admin.id,
        created_at: now,
      })
      .execute();
  } catch (err) {
    if (isPgUniqueViolation(err)) {
      throw new OltpDomainError(
        'WORKFLOW_REVISION_EXISTS',
        409,
        `Workflow "${definitionId}" revision ${input.revision} already exists and is immutable`
      );
    }
    throw err;
  }

  const operationId = crypto.randomUUID();
  const scopeSnapshot = scopeForTenant(
    user.tenantId,
    'governance_workflow',
    `${definitionId}@r${input.revision}`,
    admin.id
  );
  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: admin.id,
    actorEmail: admin.email,
    actorIp: input.actorIp,
    action: 'governance.workflow.published',
    targetType: 'governance_workflow',
    targetId: `${definitionId}@r${input.revision}`,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      definitionId,
      revision: input.revision,
      triggerEvent,
      pinnedRuleId,
      pinnedRuleRevision: input.pinnedRuleRevision,
      approvalPolicyId,
      approvalPolicyRevision: input.approvalPolicyRevision,
      autoCommitWhenUnmatched,
      contentDigest,
    },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'governance.workflow.published',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: admin.id,
        definitionId,
        revision: input.revision,
        triggerEvent,
        contentDigest,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  return {
    definitionId,
    revision: input.revision,
    name: input.name.trim(),
    triggerEvent,
    pinnedRuleId,
    pinnedRuleRevision: input.pinnedRuleRevision,
    approvalPolicyId,
    approvalPolicyRevision: input.approvalPolicyRevision,
    autoCommitWhenUnmatched,
    contentDigest,
    active: true,
    createdBy: admin.id,
    createdAt: now.toISOString(),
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

async function computeDestinationClassificationFloor(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  targetFolderId: string
): Promise<ClassificationLabel> {
  const rows = await sql<{ classification: ClassificationLabel }>`
    SELECT f.classification
      FROM folder_closures fc
      JOIN folders f
        ON f.tenant_id = fc.tenant_id
       AND f.id = fc.ancestor_id
     WHERE fc.tenant_id = ${tenantId}
       AND fc.descendant_id = ${targetFolderId}
       AND f.deleted_at IS NULL
  `.execute(tx);
  let floor: ClassificationLabel = 'unset';
  for (const row of rows.rows) {
    floor = pickStricterClassification(floor, row.classification);
  }
  return floor;
}

async function bumpTenantAuthzEpochInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<void> {
  await sql`
    UPDATE tenants
       SET authz_epoch = authz_epoch + 1,
           updated_at = now()
     WHERE id = ${tenantId}
  `.execute(tx);
}

export async function carryForwardFileObjectMappingInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  fileId: string,
  previousVersion: string,
  nextVersion: string,
  actorId: string
): Promise<void> {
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
    .where('tenant_id', '=', tenantId)
    .where('file_id', '=', fileId)
    .where('file_version', '=', previousVersion)
    .executeTakeFirst();
  if (!prevObj) {
    return;
  }
  const now = new Date();
  const nextVersionId = crypto.randomUUID();
  const inserted = await tx
    .insertInto('file_objects')
    .values({
      tenant_id: tenantId,
      file_id: fileId,
      file_version: nextVersion,
      version_id: nextVersionId,
      mime_type: prevObj.mime_type,
      object_key: prevObj.object_key,
      content_sha256: prevObj.content_sha256,
      blob_sha256: prevObj.blob_sha256,
      size_bytes: prevObj.size_bytes,
      created_by: actorId,
      created_at: now,
    })
    .onConflict((oc) => oc.columns(['tenant_id', 'file_id', 'file_version']).doNothing())
    .returning('version_id')
    .executeTakeFirst();
  const resolvedVersionId =
    inserted?.version_id ??
    (
      await tx
        .selectFrom('file_objects')
        .select('version_id')
        .where('tenant_id', '=', tenantId)
        .where('file_id', '=', fileId)
        .where('file_version', '=', nextVersion)
        .executeTakeFirst()
    )?.version_id;
  if (resolvedVersionId) {
    await tx
      .updateTable('files')
      .set({ current_version_id: resolvedVersionId })
      .where('tenant_id', '=', tenantId)
      .where('id', '=', fileId)
      .where('version', '=', nextVersion)
      .execute();
    const fileMeta = await tx
      .selectFrom('files')
      .select(['folder_id', 'classification'])
      .where('tenant_id', '=', tenantId)
      .where('id', '=', fileId)
      .executeTakeFirst();
    if (fileMeta) {
      await carryForwardOrSnapshotVersionRetentionInTx(tx, {
        tenantId,
        fileId,
        sourceVersionId: prevObj.version_id,
        targetVersionId: resolvedVersionId,
        targetFileVersion: nextVersion,
        folderId: fileMeta.folder_id,
        classification: fileMeta.classification,
        anchoredAt: now,
      });
    }
  }
}

async function executeHostBusinessCommitInTx(
  tx: Transaction<OltpDatabase>,
  params: {
    tenantId: string;
    operation: DbOperationRow;
    approval: DbApprovalRow | null;
    requireApprovalReceipt: boolean;
    actorIp?: string;
    correlationId?: string;
    now: Date;
    boss?: PgBoss;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  }
): Promise<Exclude<HostCommandOutcome, { status: 'retryable' }>> {
  const { tenantId, operation, approval, requireApprovalReceipt, now } = params;

  let approverUser: OltpAuthUser | null = null;
  if (requireApprovalReceipt) {
    if (!approval || approval.status !== 'approved' || !approval.decided_by || !approval.receipt_digest) {
      return {
        status: 'refused',
        reason: 'MISSING_APPROVAL_RECEIPT: valid committed approval receipt is required',
      };
    }
    const expectedDigest = computeApprovalReceiptDigest({
      tenantId,
      operationId: operation.id,
      approvalStepId: approval.approval_step_id,
      occurrence: approval.occurrence,
      definitionId: operation.definition_id,
      definitionRevision: operation.definition_revision,
      targetType: operation.target_type,
      targetId: operation.target_id,
      targetVersion: String(operation.target_version),
      purpose: operation.purpose,
      decidedBy: approval.decided_by,
      status: approval.status,
      decisionReason: approval.decision_reason,
    });
    if (
      approval.tenant_id !== tenantId ||
      approval.operation_id !== operation.id ||
      approval.definition_id !== operation.definition_id ||
      approval.definition_revision !== operation.definition_revision ||
      approval.target_id !== operation.target_id ||
      String(approval.target_version) !== String(operation.target_version) ||
      approval.purpose !== operation.purpose ||
      approval.receipt_digest !== expectedDigest
    ) {
      return {
        status: 'refused',
        reason: 'APPROVAL_RECEIPT_MISMATCH: approval receipt does not match bound operation',
      };
    }
    if (approval.decided_by === operation.requested_by) {
      return {
        status: 'refused',
        reason: 'SELF_APPROVAL_FORBIDDEN: requester cannot approve own operation',
      };
    }
    approverUser = await checkGovernanceAdminInTx(tx, tenantId, approval.decided_by);
    if (!approverUser) {
      return {
        status: 'refused',
        reason: 'APPROVER_AUTHZ_REVOKED: approver is no longer an active governance admin',
      };
    }
  }

  // Re-verify requester active status and CURRENT permissions on target file
  const requester = await loadActiveMemberUser(tx, tenantId, operation.requested_by);
  if (!requester) {
    return {
      status: 'refused',
      reason: 'REQUESTER_AUTHZ_REVOKED: requester is no longer an active member',
    };
  }

  const fileRow = await tx
    .selectFrom('files')
    .select(['id', 'folder_id', 'version', 'classification', 'deleted_at', 'upload_state', 'created_at'])
    .where('tenant_id', '=', tenantId)
    .where('id', '=', operation.target_id)
    .forUpdate()
    .executeTakeFirst();

  if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
    return {
      status: 'refused',
      reason: 'TARGET_NOT_FOUND: target file was deleted or is inactive',
    };
  }

  if (String(fileRow.version) !== String(operation.target_version)) {
    return {
      status: 'refused',
      reason: `TARGET_VERSION_MISMATCH: expected v${operation.target_version}, current is v${fileRow.version}`,
    };
  }

  const reqAccess = await checkRequesterPurposeAccess(
    tx,
    tenantId,
    requester,
    operation.target_id,
    operation.purpose,
    now
  );
  if (!reqAccess.ok) {
    return {
      status: 'refused',
      reason: `REQUESTER_AUTHZ_REVOKED: ${reqAccess.reason}`,
    };
  }

  const payload = operation.action_payload_json as unknown as GovernanceActionPayload;
  let resultData: JsonObject;

  switch (operation.purpose) {
    case 'move': {
      const { targetFolderId } = payload as { targetFolderId: string };
      const destCheck = await checkActiveDestinationFolder(
        tx,
        tenantId,
        requester,
        targetFolderId,
        now
      );
      if (!destCheck.ok) {
        return {
          status: 'refused',
          reason: `${destCheck.code}: ${destCheck.reason}`,
        };
      }
      if (fileRow.folder_id && targetFolderId !== fileRow.folder_id) {
        const detached = await checkDetachedFolderProtectionsInTx(tx, tenantId, {
          fromFolderId: fileRow.folder_id,
          toFolderId: targetFolderId,
          includeSelf: true,
          movingItemCreatedAt: fileRow.created_at,
          movingFileId: fileRow.id,
          now: params.now,
        });
        if (detached.blocked) {
          return {
            status: 'refused',
            reason:
              detached.reason === 'legal_hold'
                ? `LEGAL_HOLD_ACTIVE: Cannot move file out of active legal hold「${detached.holdName ?? ''}」`
                : `RETENTION_POLICY_ACTIVE: Cannot move file out of active retention policy「${detached.policyName ?? ''}」`,
          };
        }
      }
      const destFloor = await computeDestinationClassificationFloor(
        tx,
        tenantId,
        targetFolderId
      );
      const nextClassification = pickStricterClassification(
        fileRow.classification,
        destFloor
      );
      if (nextClassification !== fileRow.classification) {
        const detachedClassRetention = await checkDetachedClassificationRetentionInTx(
          tx,
          tenantId,
          {
            fromClassification: fileRow.classification,
            toClassification: nextClassification,
            createdAt: fileRow.created_at,
            fileId: fileRow.id,
            now: params.now,
          }
        );
        if (detachedClassRetention.blocked) {
          return {
            status: 'refused',
            reason: `RETENTION_POLICY_ACTIVE: Cannot reclassify file out of active retention policy「${detachedClassRetention.policyName ?? ''}」`,
          };
        }
      }
      const nextVersion = BigInt(fileRow.version) + 1n;
      await tx
        .updateTable('files')
        .set({
          folder_id: targetFolderId,
          classification: nextClassification,
          version: nextVersion.toString(),
          updated_by: requester.id,
          updated_at: now,
        })
        .where('tenant_id', '=', tenantId)
        .where('id', '=', operation.target_id)
        .execute();
      await carryForwardFileObjectMappingInTx(
        tx,
        tenantId,
        operation.target_id,
        String(fileRow.version),
        nextVersion.toString(),
        requester.id
      );
      if (fileRow.folder_id !== targetFolderId) {
        await bumpTenantAuthzEpochInTx(tx, tenantId);
      }
      await lockTenantSyncFeed(tx, tenantId);
      await tx
        .insertInto('sync_changes')
        .values({
          tenant_id: tenantId,
          entity_type: 'file',
          entity_id: operation.target_id,
          folder_id: targetFolderId,
          action: 'file.updated',
          payload_json: {
            version: nextVersion.toString(),
            reason: 'move',
            previousFolderId: fileRow.folder_id,
          },
        })
        .execute();
      resultData = {
        action: 'move',
        fileId: operation.target_id,
        previousFolderId: fileRow.folder_id,
        targetFolderId,
        previousClassification: fileRow.classification,
        classification: nextClassification,
        newVersion: nextVersion.toString(),
      };
      break;
    }
    case 'tag': {
      const { tags } = payload as { tags: string[] };
      for (const tag of tags) {
        await tx
          .insertInto('file_tags')
          .values({
            tenant_id: tenantId,
            file_id: operation.target_id,
            tag,
            applied_by: requester.id,
            operation_id: operation.id,
            created_at: now,
          })
          .onConflict((oc) => oc.columns(['tenant_id', 'file_id', 'tag']).doNothing())
          .execute();
      }
      const nextVersion = BigInt(fileRow.version) + 1n;
      await tx
        .updateTable('files')
        .set({
          version: nextVersion.toString(),
          updated_by: requester.id,
          updated_at: now,
        })
        .where('tenant_id', '=', tenantId)
        .where('id', '=', operation.target_id)
        .execute();
      await carryForwardFileObjectMappingInTx(
        tx,
        tenantId,
        operation.target_id,
        String(fileRow.version),
        nextVersion.toString(),
        requester.id
      );
      await lockTenantSyncFeed(tx, tenantId);
      await tx
        .insertInto('sync_changes')
        .values({
          tenant_id: tenantId,
          entity_type: 'file',
          entity_id: operation.target_id,
          folder_id: fileRow.folder_id,
          action: 'file.updated',
          payload_json: {
            version: nextVersion.toString(),
            reason: 'tag',
          },
        })
        .execute();
      resultData = {
        action: 'tag',
        fileId: operation.target_id,
        tags,
        newVersion: nextVersion.toString(),
      };
      break;
    }
    case 'share_allow': {
      if (await isFileQuarantinedInTx(tx, tenantId, operation.target_id)) {
        return {
          status: 'refused',
          reason: 'FILE_QUARANTINED: target file is quarantined and cannot be shared',
        };
      }
      const { scope, expiresInHours } = payload as {
        scope: FileShareScope;
        expiresInHours?: number;
      };
      const expiresAt = expiresInHours
        ? new Date(now.getTime() + expiresInHours * 3600 * 1000)
        : null;
      const expiryCheck = await validateShareGrantExpiryPolicyInTx(tx, tenantId, { scope, expiresAt, now });
      if (!expiryCheck.ok) return { status: 'refused', reason: `${expiryCheck.code}: ${expiryCheck.message}` };
      const grantId = crypto.randomUUID();
      await tx
        .insertInto('file_share_grants')
        .values({
          id: grantId,
          tenant_id: tenantId,
          file_id: operation.target_id,
          scope,
          granted_by: requester.id,
          approved_by: approverUser?.id ?? null,
          operation_id: operation.id,
          expires_at: expiresAt,
          revoked_at: null,
          created_at: now,
        })
        .onConflict((oc) => oc.columns(['tenant_id', 'operation_id']).doNothing())
        .execute();
      resultData = {
        action: 'share_allow',
        fileId: operation.target_id,
        grantId,
        scope,
        ...(scope === 'external_partner' ? { granteeLabel: PUBLIC_LINK_GRANTEE_LABEL } : {}),
        expiresAt: expiresAt ? expiresAt.toISOString() : null,
      };
      break;
    }
    case 'quarantine': {
      const { targetFolderId, reasonCode } = payload as {
        targetFolderId?: string;
        reasonCode?: string;
      };
      if (targetFolderId) {
        const destCheck = await checkActiveDestinationFolder(
          tx,
          tenantId,
          requester,
          targetFolderId,
          now
        );
        if (!destCheck.ok) {
          return {
            status: 'refused',
            reason: `${destCheck.code}: ${destCheck.reason}`,
          };
        }
        if (fileRow.folder_id && targetFolderId !== fileRow.folder_id) {
          const detached = await checkDetachedFolderProtectionsInTx(tx, tenantId, {
            fromFolderId: fileRow.folder_id,
            toFolderId: targetFolderId,
            includeSelf: true,
            movingItemCreatedAt: fileRow.created_at,
            movingFileId: fileRow.id,
            now: params.now,
          });
          if (detached.blocked) {
            return {
              status: 'refused',
              reason:
                detached.reason === 'legal_hold'
                  ? `LEGAL_HOLD_ACTIVE: Cannot move file out of active legal hold「${detached.holdName ?? ''}」`
                  : `RETENTION_POLICY_ACTIVE: Cannot move file out of active retention policy「${detached.policyName ?? ''}」`,
            };
          }
        }
      }
      if (fileRow.classification !== 'confidential') {
        const detachedClassRetention = await checkDetachedClassificationRetentionInTx(
          tx,
          tenantId,
          {
            fromClassification: fileRow.classification,
            toClassification: 'confidential',
            createdAt: fileRow.created_at,
            fileId: fileRow.id,
            now: params.now,
          }
        );
        if (detachedClassRetention.blocked) {
          return {
            status: 'refused',
            reason: `RETENTION_POLICY_ACTIVE: Cannot reclassify file out of active retention policy「${detachedClassRetention.policyName ?? ''}」`,
          };
        }
      }
      const nextVersion = BigInt(fileRow.version) + 1n;
      await tx
        .updateTable('files')
        .set({
          classification: 'confidential',
          ...(targetFolderId ? { folder_id: targetFolderId } : {}),
          version: nextVersion.toString(),
          updated_by: requester.id,
          updated_at: now,
        })
        .where('tenant_id', '=', tenantId)
        .where('id', '=', operation.target_id)
        .execute();
      await carryForwardFileObjectMappingInTx(
        tx,
        tenantId,
        operation.target_id,
        String(fileRow.version),
        nextVersion.toString(),
        requester.id
      );
      // Always invalidate sync clients (both authz_epoch and sync_changes feed),
      // even when quarantining in place without changing the parent folder.
      await bumpTenantAuthzEpochInTx(tx, tenantId);
      await lockTenantSyncFeed(tx, tenantId);
      await tx
        .insertInto('sync_changes')
        .values({
          tenant_id: tenantId,
          entity_type: 'file',
          entity_id: operation.target_id,
          folder_id: targetFolderId ?? fileRow.folder_id,
          action: 'file.quarantined',
          payload_json: {
            version: nextVersion.toString(),
            reasonCode: reasonCode ?? null,
            previousFolderId: fileRow.folder_id,
          },
        })
        .execute();
      await tx
        .insertInto('file_tags')
        .values({
          tenant_id: tenantId,
          file_id: operation.target_id,
          tag: 'quarantined',
          applied_by: approverUser?.id ?? requester.id,
          operation_id: operation.id,
          created_at: now,
        })
        .onConflict((oc) => oc.columns(['tenant_id', 'file_id', 'tag']).doNothing())
        .execute();
      const revokedGrants = await tx
        .updateTable('file_share_grants')
        .set({ revoked_at: now })
        .where('tenant_id', '=', tenantId)
        .where('file_id', '=', operation.target_id)
        .where('revoked_at', 'is', null)
        .returning('id')
        .execute();
      resultData = {
        action: 'quarantine',
        fileId: operation.target_id,
        classification: 'confidential',
        targetFolderId: targetFolderId ?? fileRow.folder_id,
        reasonCode: reasonCode ?? null,
        revokedShareGrantCount: revokedGrants.length,
        newVersion: nextVersion.toString(),
      };
      break;
    }
  }

  return {
    status: 'succeeded',
    data: resultData,
    replayed: false,
  };
}

function parseFailureCode(reason: string): string {
  const idx = reason.indexOf(':');
  return idx > 0 ? reason.slice(0, idx).trim() : 'HOST_REFUSED';
}

export async function triggerGovernanceEvent(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email'>,
  input: {
    idempotencyKey: unknown;
    triggerEvent: unknown;
    targetFileId: unknown;
    purpose: unknown;
    actionPayload: unknown;
    eventFacts?: unknown;
    definitionId?: unknown;
    definitionRevision?: unknown;
    approvalTtlSeconds?: unknown;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    onAuditFailure?: () => void;
  },
  boss?: PgBoss
): Promise<GovernanceOperationBundle | GovernanceDeniedResult> {
  if (
    typeof input.idempotencyKey !== 'string' ||
    input.idempotencyKey.trim().length === 0 ||
    input.idempotencyKey.length > 128
  ) {
    throw new OltpDomainError(
      'INVALID_IDEMPOTENCY_KEY',
      400,
      'Idempotency-Key must be 1..128 characters'
    );
  }
  const idempotencyKey = input.idempotencyKey.trim();
  const triggerEvent = assertGovernanceTriggerEvent(input.triggerEvent);
  const purpose = assertGovernancePurpose(input.purpose);
  if (typeof input.targetFileId !== 'string' || input.targetFileId.trim().length === 0) {
    throw new OltpDomainError('INVALID_REQUEST', 400, 'targetFileId is required');
  }
  const targetFileId = input.targetFileId.trim();
  const actionPayload = validateGovernanceActionPayload(purpose, input.actionPayload);
  const eventFacts = validateGovernanceEventFacts(input.eventFacts);

  let approvalTtlSeconds = DEFAULT_APPROVAL_TTL_SECONDS;
  if (input.approvalTtlSeconds !== undefined) {
    if (
      typeof input.approvalTtlSeconds !== 'number' ||
      !Number.isSafeInteger(input.approvalTtlSeconds) ||
      input.approvalTtlSeconds < 1 ||
      input.approvalTtlSeconds > MAX_APPROVAL_TTL_SECONDS
    ) {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        `approvalTtlSeconds must be an integer between 1 and ${MAX_APPROVAL_TTL_SECONDS}`
      );
    }
    approvalTtlSeconds = input.approvalTtlSeconds;
  }

  let explicitDefinitionId: string | undefined;
  let explicitDefinitionRevision: number | undefined;
  if (input.definitionId !== undefined || input.definitionRevision !== undefined) {
    explicitDefinitionId = assertGovernanceId(input.definitionId, 'definitionId');
    if (
      typeof input.definitionRevision !== 'number' ||
      !Number.isSafeInteger(input.definitionRevision) ||
      input.definitionRevision < 1
    ) {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        'definitionRevision must be a positive integer when definitionId is specified'
      );
    }
    explicitDefinitionRevision = input.definitionRevision;
  }

  const payloadHash = computeCanonicalDigest({
    triggerEvent,
    targetFileId,
    purpose,
    actionPayload,
    eventFacts,
    definitionId: explicitDefinitionId ?? null,
    definitionRevision: explicitDefinitionRevision ?? null,
    approvalTtlSeconds,
  });

  await lockIdempotencyKey(tx, user.tenantId, `gov:${idempotencyKey}`);

  const existingOp = (await tx
    .selectFrom('governance_operations')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('idempotency_key', '=', idempotencyKey)
    .executeTakeFirst()) as DbOperationRow | undefined;

  if (existingOp) {
    if (existingOp.payload_hash !== payloadHash || existingOp.requested_by !== user.id) {
      throw new OltpDomainError(
        'IDEMPOTENCY_CONFLICT',
        409,
        'Idempotency-Key was already used with a different governance request payload'
      );
    }
    const caller = await loadActiveMemberUser(tx, user.tenantId, user.id);
    if (!caller) {
      return {
        denied: true,
        status: 403,
        code: 'FORBIDDEN',
        message: 'Caller is no longer active',
      };
    }
    if (!GOVERNANCE_ADMIN_ROLES.has(caller.role)) {
      const access = await resolveTargetAccess(tx, caller, 'file', existingOp.target_id);
      if (
        !access ||
        !access.exists ||
        access.deletedAt !== null ||
        access.uploadState !== 'active' ||
        access.accessMode !== 'full' ||
        !can(access.capabilities, 'item.preview')
      ) {
        return {
          denied: true,
          status: 403,
          code: 'FORBIDDEN',
          message: 'Caller no longer has preview access to target file',
        };
      }
    }
    const runRow = (await tx
      .selectFrom('governance_workflow_runs')
      .selectAll()
      .where('tenant_id', '=', user.tenantId)
      .where('operation_id', '=', existingOp.id)
      .orderBy('created_at', 'desc')
      .executeTakeFirstOrThrow()) as DbRunRow;
    const approvalRow = (await tx
      .selectFrom('governance_approval_requests')
      .selectAll()
      .where('tenant_id', '=', user.tenantId)
      .where('operation_id', '=', existingOp.id)
      .orderBy('created_at', 'desc')
      .executeTakeFirst()) as DbApprovalRow | undefined;
    return {
      operation: mapOperationRow(existingOp),
      run: mapRunRow(runRow),
      approval: approvalRow ? mapApprovalRow(approvalRow) : null,
      replayed: true,
    };
  }

  const requester = await loadActiveMemberUser(tx, user.tenantId, user.id);
  if (!requester) {
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest member required to trigger governance events',
    };
  }

  const safeTargetFileId = validateTargetId(targetFileId) ?? 'unknown';
  const eventTargetIds = [
    ...new Set(
      [
        targetFileId,
        explicitDefinitionId ??
          (typeof input.definitionId === 'string' ? input.definitionId.trim() : null),
        (actionPayload as Record<string, unknown> | undefined)?.targetFolderId,
        (actionPayload as Record<string, unknown> | undefined)?.granteeId,
      ]
        .map((v) => validateTargetId(v))
        .filter((v): v is string => v !== null)
    ),
  ];

  if (PRIVILEGED_TRIGGER_EVENTS.has(triggerEvent) && !GOVERNANCE_ADMIN_ROLES.has(requester.role)) {
    await sql`SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        actorId: requester.id,
        actorEmail: requester.email,
        actorIp: input.actorIp,
        action: 'governance.operation.denied',
        targetType: 'file',
        targetId: safeTargetFileId,
        status: 'blocked',
        scopeSnapshot: scopeForFile(user.tenantId, safeTargetFileId, requester.id),
        correlationId: input.correlationId ?? null,
        metadata: {
          triggerEvent,
          purpose,
          reason: 'privileged_trigger_event',
          targetIds: eventTargetIds,
        },
      });
      await sql`RELEASE SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'PRIVILEGED_TRIGGER_EVENT',
      message: 'Only sec_admin or sys_admin may trigger system governance events',
      auditRecorded: true,
    };
  }

  if (
    !GOVERNANCE_ADMIN_ROLES.has(requester.role) &&
    Object.keys(eventFacts).some((k) => /^dlp/i.test(k))
  ) {
    await sql`SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        actorId: requester.id,
        actorEmail: requester.email,
        actorIp: input.actorIp,
        action: 'governance.operation.denied',
        targetType: 'file',
        targetId: safeTargetFileId,
        status: 'blocked',
        scopeSnapshot: scopeForFile(user.tenantId, safeTargetFileId, requester.id),
        correlationId: input.correlationId ?? null,
        metadata: {
          triggerEvent,
          purpose,
          reason: 'untrusted_dlp_event_facts',
          targetIds: eventTargetIds,
        },
      });
      await sql`RELEASE SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'UNTRUSTED_EVENT_FACTS',
      message: 'Only sec_admin or sys_admin may supply DLP scanner eventFacts',
      auditRecorded: true,
    };
  }

  const verifyRequesterAccessInTx = async (
    activeRequester: OltpAuthUser,
    asOf?: Date
  ): Promise<
    | {
        denied: true;
        status: 403;
        code: string;
        message: string;
        auditRecorded: true;
      }
    | null
  > => {
    const accessCheck = await checkRequesterPurposeAccess(
      tx,
      user.tenantId,
      activeRequester,
      targetFileId,
      purpose,
      asOf
    );
    if (accessCheck.ok) {
      return null;
    }
    if (accessCheck.status === 404) {
      throw new OltpDomainError(accessCheck.code, 404, accessCheck.reason);
    }
    await sql`SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        actorId: activeRequester.id,
        actorEmail: activeRequester.email,
        actorIp: input.actorIp,
        action: 'governance.operation.denied',
        targetType: 'file',
        targetId: safeTargetFileId,
        status: 'blocked',
        scopeSnapshot: scopeForFile(user.tenantId, safeTargetFileId, activeRequester.id),
        correlationId: input.correlationId ?? null,
        metadata: { purpose, reason: accessCheck.reason, targetIds: eventTargetIds },
      });
      await sql`RELEASE SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: accessCheck.code,
      message: accessCheck.reason,
      auditRecorded: true,
    };
  };

  const preLockDeny = await verifyRequesterAccessInTx(requester);
  if (preLockDeny) {
    return preLockDeny;
  }

  // Serialize moves/quarantine-moves with concurrent folder hierarchy changes
  // (`moveFolderSubtree`, `createFolder`, `createFilesNote`) BEFORE acquiring file locks.
  if (needsHierarchyLock(purpose, actionPayload)) {
    await lockTenantFolderHierarchy(tx, user.tenantId);
  }

  // Lock file row to pin authoritative target_version
  const fileRow = await tx
    .selectFrom('files')
    .select(['id', 'version', 'classification', 'folder_id', 'deleted_at', 'upload_state'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', targetFileId)
    .forUpdate()
    .executeTakeFirst();
  if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
    throw new OltpDomainError('FILE_NOT_FOUND', 404, 'Target file not found');
  }

  const postLockNow = await readDbClockTimestampInTx(tx);

  // R9-P2-03: Re-verify active requester and purpose access AFTER hierarchy/file locks
  // so expired permissions cannot persist pending operations, workflow runs, or approvals.
  const liveRequester = await loadActiveMemberUser(tx, user.tenantId, user.id);
  if (!liveRequester) {
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest member required to trigger governance events',
    };
  }
  const postLockDeny = await verifyRequesterAccessInTx(liveRequester, postLockNow);
  if (postLockDeny) {
    return postLockDeny;
  }

  if (purpose === 'move') {
    const destCheck = await checkActiveDestinationFolder(
      tx,
      user.tenantId,
      requester,
      (actionPayload as { targetFolderId: string }).targetFolderId,
      postLockNow
    );
    if (!destCheck.ok) {
      throw new OltpDomainError(destCheck.code, destCheck.code === 'DESTINATION_FORBIDDEN' ? 403 : 404, destCheck.reason);
    }
  } else if (purpose === 'quarantine' && (actionPayload as { targetFolderId?: string }).targetFolderId) {
    const destCheck = await checkActiveDestinationFolder(
      tx,
      user.tenantId,
      requester,
      (actionPayload as { targetFolderId: string }).targetFolderId,
      postLockNow
    );
    if (!destCheck.ok) {
      throw new OltpDomainError(destCheck.code, destCheck.code === 'DESTINATION_FORBIDDEN' ? 403 : 404, destCheck.reason);
    }
  }

  if (
    purpose === 'share_allow' &&
    (await isFileQuarantinedInTx(tx, user.tenantId, targetFileId))
  ) {
    await sql`SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        actorId: requester.id,
        actorEmail: requester.email,
        actorIp: input.actorIp,
        action: 'governance.operation.denied',
        targetType: 'file',
        targetId: safeTargetFileId,
        status: 'blocked',
        scopeSnapshot: scopeForFile(user.tenantId, safeTargetFileId, requester.id),
        correlationId: input.correlationId ?? null,
        metadata: {
          triggerEvent,
          purpose,
          reason: 'file_quarantined',
          targetIds: eventTargetIds,
        },
      });
      await sql`RELEASE SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'FILE_QUARANTINED',
      message: 'Cannot request sharing grant for a quarantined file',
      auditRecorded: true,
    };
  }

  let wfQuery = tx
    .selectFrom('governance_workflow_definitions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('trigger_event', '=', triggerEvent);
  if (explicitDefinitionId && explicitDefinitionRevision !== undefined) {
    wfQuery = wfQuery
      .where('definition_id', '=', explicitDefinitionId)
      .where('revision', '=', explicitDefinitionRevision);
  } else {
    wfQuery = wfQuery.where('active', '=', true).orderBy('revision', 'desc');
  }
  const workflowRow = (await wfQuery.executeTakeFirst()) as DbWorkflowRow | undefined;
  if (!workflowRow) {
    throw new OltpDomainError(
      'WORKFLOW_NOT_FOUND',
      404,
      `No governance workflow definition found for trigger "${triggerEvent}"`
    );
  }

  const now = postLockNow;
  const operationId = crypto.randomUUID();
  const runId = crypto.randomUUID();
  const pinnedTargetVersion = String(fileRow.version);

  const insertedOp = (await tx
    .insertInto('governance_operations')
    .values({
      id: operationId,
      tenant_id: user.tenantId,
      idempotency_key: idempotencyKey,
      payload_hash: payloadHash,
      trigger_event: triggerEvent,
      definition_id: workflowRow.definition_id,
      definition_revision: workflowRow.revision,
      target_type: 'file',
      target_id: targetFileId,
      target_version: pinnedTargetVersion,
      requested_by: requester.id,
      purpose,
      action_payload_json: actionPayload as Record<string, unknown>,
      status: 'running',
      attempt_count: 1,
      result_json: null,
      failure_code: null,
      failure_reason: null,
      committed_at: null,
      canceled_at: null,
      canceled_by: null,
      created_at: now,
      updated_at: now,
    })
    .returningAll()
    .executeTakeFirstOrThrow()) as DbOperationRow;

  const insertedRun = (await tx
    .insertInto('governance_workflow_runs')
    .values({
      id: runId,
      tenant_id: user.tenantId,
      operation_id: operationId,
      definition_id: workflowRow.definition_id,
      definition_revision: workflowRow.revision,
      status: 'running',
      wait_kind: null,
      wait_request_json: null,
      checkpoint_json: null,
      rule_evidence_json: null,
      run_data_json: null,
      error_message: null,
      created_at: now,
      updated_at: now,
    })
    .returningAll()
    .executeTakeFirstOrThrow()) as DbRunRow;

  const workflow = workflowRow.workflow_json as unknown as Workflow;
  const triggerPayload: JsonObject = {
    ...eventFacts,
    operationId,
    triggerEvent,
    purpose,
    targetFileId,
    targetVersion: pinnedTargetVersion,
    classification: fileRow.classification,
  };

  const step = await runDraflowStep({
    runId,
    workflow,
    resolveRule: makePinnedRuleResolver(tx, user.tenantId),
    triggerPayload,
  });

  if (step.runResult.status === 'error') {
    const errMsg = step.runResult.error?.message ?? 'Draflow execution failed';
    const failedRun = (await tx
      .updateTable('governance_workflow_runs')
      .set({
        status: 'failed',
        rule_evidence_json: step.ruleEvidence,
        error_message: errMsg,
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', runId)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbRunRow;
    const failedOp = (await tx
      .updateTable('governance_operations')
      .set({
        status: 'failed',
        failure_code: 'WORKFLOW_ERROR',
        failure_reason: errMsg.slice(0, 500),
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', operationId)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbOperationRow;
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId,
      actorId: requester.id,
      actorEmail: requester.email,
      actorIp: input.actorIp,
      action: 'governance.operation.failed',
      targetType: 'file',
      targetId: targetFileId,
      status: 'failed',
      scopeSnapshot: scopeForFile(user.tenantId, targetFileId, requester.id),
      correlationId: input.correlationId ?? null,
      metadata: { definitionId: workflowRow.definition_id, revision: workflowRow.revision },
    });
    return {
      operation: mapOperationRow(failedOp),
      run: mapRunRow(failedRun),
      approval: null,
    };
  }

  // Case A: waiting for human approval
  if (step.runResult.status === 'waiting' && step.waitKind === APPROVAL_WAIT_KIND && step.approvalWait && step.checkpoint) {
    if (step.approvalWait.operationId !== operationId) {
      throw new OltpDomainError(
        'INVALID_WORKFLOW_STATE',
        422,
        `Approval wait operationId mismatch (expected ${operationId}, got ${step.approvalWait.operationId})`
      );
    }
    const approvalId = crypto.randomUUID();
    const expiresAt = new Date(now.getTime() + approvalTtlSeconds * 1000);
    const updatedRun = (await tx
      .updateTable('governance_workflow_runs')
      .set({
        status: 'waiting_approval',
        wait_kind: APPROVAL_WAIT_KIND,
        wait_request_json: step.approvalWait as unknown as Record<string, unknown>,
        checkpoint_json: step.checkpoint as unknown as Record<string, unknown>,
        rule_evidence_json: step.ruleEvidence,
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', runId)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbRunRow;

    const approvalRow = (await tx
      .insertInto('governance_approval_requests')
      .values({
        id: approvalId,
        tenant_id: user.tenantId,
        operation_id: operationId,
        run_id: runId,
        approval_step_id: step.approvalWait.approvalStepId,
        occurrence: step.approvalWait.occurrence,
        policy_id: step.approvalWait.policyId,
        policy_revision: step.approvalWait.policyRevision,
        definition_id: workflowRow.definition_id,
        definition_revision: workflowRow.revision,
        target_type: 'file',
        target_id: targetFileId,
        target_version: pinnedTargetVersion,
        purpose,
        requested_by: requester.id,
        status: 'pending',
        decided_by: null,
        decided_at: null,
        decision_reason: null,
        receipt_digest: null,
        expires_at: expiresAt,
        created_at: now,
        updated_at: now,
      })
      .returningAll()
      .executeTakeFirstOrThrow()) as DbApprovalRow;

    const updatedOp = (await tx
      .updateTable('governance_operations')
      .set({ status: 'pending_approval', updated_at: now })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', operationId)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbOperationRow;

    const scopeSnapshot = scopeForFile(user.tenantId, targetFileId, requester.id);
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId,
      actorId: requester.id,
      actorEmail: requester.email,
      actorIp: input.actorIp,
      action: 'governance.operation.triggered',
      targetType: 'file',
      targetId: targetFileId,
      status: 'allowed',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        triggerEvent,
        purpose,
        definitionId: workflowRow.definition_id,
        definitionRevision: workflowRow.revision,
        approvalId,
        outcome: 'pending_approval',
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId: `${operationId}:approval_requested`,
        eventType: 'governance.approval.requested',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: requester.id,
          operationId,
          approvalId,
          targetFileId,
          targetVersion: pinnedTargetVersion,
          purpose,
          definitionId: workflowRow.definition_id,
          definitionRevision: workflowRow.revision,
        },
      },
      boss,
      { capacityPolicy: input.auditCapacityPolicy }
    );
    await ingestSourceActivityEvent(tx, {
      tenantId: user.tenantId,
      itemType: 'file',
      itemId: targetFileId,
      family: 'activity',
      eventType: 'governance.approval_requested',
      actorKind: 'service',
      actorId: requester.id,
      actorLabel:
        (requester as OltpAuthUser & { displayName?: string }).displayName || requester.id,
      summary: `ガバナンス承認を申請しました (${purpose})`,
      sourceName: 'draflow',
      sourceEventId: `approval_requested:${approvalId}`,
      occurredAt: now,
    });

    return {
      operation: mapOperationRow(updatedOp),
      run: mapRunRow(updatedRun),
      approval: mapApprovalRow(approvalRow),
      replayed: false,
    };
  }

  // Case B: unmatched + autoCommitWhenUnmatched -> host command wait immediately
  if (step.runResult.status === 'waiting' && step.waitKind === HOST_COMMAND_WAIT_KIND && step.commandWait && step.checkpoint) {
    if (step.commandWait.operationId !== operationId) {
      throw new OltpDomainError(
        'INVALID_WORKFLOW_STATE',
        422,
        `Host command wait operationId mismatch (expected ${operationId}, got ${step.commandWait.operationId})`
      );
    }
    const commandOutcome = await executeHostBusinessCommitInTx(tx, {
      tenantId: user.tenantId,
      operation: insertedOp,
      approval: null,
      requireApprovalReceipt: false,
      actorIp: input.actorIp,
      correlationId: input.correlationId,
      now: postLockNow,
      boss,
      auditCapacityPolicy: input.auditCapacityPolicy,
    });

    const commandId = computeHostCommandId({
      tenantId: user.tenantId,
      operationId,
      commandType: step.commandWait.type,
      step: step.commandWait.step,
    });
    const resumed = await runDraflowStep({
      runId,
      workflow,
      resolveRule: makePinnedRuleResolver(tx, user.tenantId),
      checkpoint: step.checkpoint,
      resume: {
        reason: 'result',
        data: buildHostCommandResumeData({
          commandId,
          type: step.commandWait.type,
          step: step.commandWait.step,
          operationId,
          outcome: commandOutcome,
        }),
      },
    });

    const opStatus: GovernanceOperationStatus =
      commandOutcome.status === 'succeeded' ? 'committed' : 'refused';
    const updatedRun = (await tx
      .updateTable('governance_workflow_runs')
      .set({
        status: resumed.runResult.status === 'success' ? 'succeeded' : 'failed',
        wait_kind: null,
        wait_request_json: null,
        checkpoint_json: null,
        rule_evidence_json: step.ruleEvidence,
        run_data_json: resumed.runResult.runData as unknown as Record<string, unknown>,
        error_message: resumed.runResult.error?.message ?? null,
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', runId)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbRunRow;

    const updatedOp = (await tx
      .updateTable('governance_operations')
      .set({
        status: opStatus,
        result_json:
          commandOutcome.status === 'succeeded'
            ? (commandOutcome.data as Record<string, unknown>)
            : null,
        failure_code:
          commandOutcome.status === 'refused' ? parseFailureCode(commandOutcome.reason) : null,
        failure_reason: commandOutcome.status === 'refused' ? commandOutcome.reason : null,
        committed_at: commandOutcome.status === 'succeeded' ? now : null,
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', operationId)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbOperationRow;

    const scopeSnapshot = scopeForFile(user.tenantId, targetFileId, requester.id);
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId,
      actorId: requester.id,
      actorEmail: requester.email,
      actorIp: input.actorIp,
      action:
        commandOutcome.status === 'succeeded'
          ? 'governance.operation.committed'
          : 'governance.operation.refused',
      targetType: 'file',
      targetId: targetFileId,
      status: commandOutcome.status === 'succeeded' ? 'allowed' : 'blocked',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        triggerEvent,
        purpose,
        autoCommitted: true,
        definitionId: workflowRow.definition_id,
        definitionRevision: workflowRow.revision,
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId: `${operationId}:${opStatus}`,
        eventType:
          commandOutcome.status === 'succeeded'
            ? 'governance.operation.committed'
            : 'governance.operation.refused',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: requester.id,
          operationId,
          purpose,
          targetFileId,
          status: opStatus,
        },
      },
      boss,
      { capacityPolicy: input.auditCapacityPolicy }
    );
    await ingestSourceActivityEvent(tx, {
      tenantId: user.tenantId,
      itemType: 'file',
      itemId: targetFileId,
      family: 'activity',
      eventType:
        commandOutcome.status === 'succeeded'
          ? 'governance.operation_committed'
          : 'governance.operation_refused',
      actorKind: 'service',
      actorId: requester.id,
      actorLabel: 'Files Governance Host',
      summary:
        commandOutcome.status === 'succeeded'
          ? `ガバナンス処理を自動実行・確定しました (${purpose})`
          : `ホスト再検証によりガバナンス自動処理を拒否しました (${parseFailureCode(commandOutcome.reason)})`,
      sourceName: 'draflow',
      sourceEventId: `operation_result:${operationId}`,
      occurredAt: now,
    });
    return {
      operation: mapOperationRow(updatedOp),
      run: mapRunRow(updatedRun),
      approval: null,
      replayed: false,
    };
  }

  // Case C: completed without approval or command (unmatched + !autoCommitWhenUnmatched)
  const updatedRun = (await tx
    .updateTable('governance_workflow_runs')
    .set({
      status: 'succeeded',
      wait_kind: null,
      rule_evidence_json: step.ruleEvidence,
      run_data_json: step.runResult.runData as unknown as Record<string, unknown>,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', runId)
    .returningAll()
    .executeTakeFirstOrThrow()) as DbRunRow;

  const updatedOp = (await tx
    .updateTable('governance_operations')
    .set({
      status: 'committed',
      result_json: { action: 'noop', ruleMatched: false },
      committed_at: now,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', operationId)
    .returningAll()
    .executeTakeFirstOrThrow()) as DbOperationRow;

  const scopeSnapshot = scopeForFile(user.tenantId, targetFileId, requester.id);
  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: requester.id,
    actorEmail: requester.email,
    actorIp: input.actorIp,
    action: 'governance.operation.noop',
    targetType: 'file',
    targetId: targetFileId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      triggerEvent,
      purpose,
      ruleMatched: false,
      definitionId: workflowRow.definition_id,
      definitionRevision: workflowRow.revision,
    },
  });

  return {
    operation: mapOperationRow(updatedOp),
    run: mapRunRow(updatedRun),
    approval: null,
    replayed: false,
  };
}

export async function decideGovernanceApproval(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email'>,
  input: {
    requestId: string;
    decision: 'approved' | 'rejected';
    expectedTargetVersion?: string;
    requireExpectedVersion?: boolean;
    reason?: ApprovalReason;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    onAuditFailure?: () => void;
  },
  boss?: PgBoss
): Promise<GovernanceOperationBundle | GovernanceDeniedResult> {
  const admin = await checkGovernanceAdminInTx(tx, user.tenantId, user.id);
  if (!admin) {
    const safeRequestId = validateTargetId(input.requestId) ?? 'unknown';
    await sql`SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: input.actorIp,
        action: 'governance.approval.denied',
        targetType: 'governance_approval',
        targetId: safeRequestId,
        status: 'blocked',
        scopeSnapshot: scopeForTenant(
          user.tenantId,
          'governance_approval',
          safeRequestId,
          user.id
        ),
        correlationId: input.correlationId ?? null,
        metadata: { reason: 'requires_governance_admin' },
      });
      await sql`RELEASE SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest sec_admin or sys_admin required to decide governance approvals',
      auditRecorded: true,
    };
  }

  // Locate operationId first so we always lock in strict order:
  // governance_operations -> governance_workflow_runs -> governance_approval_requests
  const lookup = await tx
    .selectFrom('governance_approval_requests')
    .select(['id', 'operation_id', 'run_id'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.requestId)
    .executeTakeFirst();
  if (!lookup) {
    throw new OltpDomainError('APPROVAL_NOT_FOUND', 404, 'Approval request not found');
  }

  const operation = (await tx
    .selectFrom('governance_operations')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', lookup.operation_id)
    .forUpdate()
    .executeTakeFirstOrThrow()) as DbOperationRow;

  const runRow = (await tx
    .selectFrom('governance_workflow_runs')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', lookup.run_id)
    .forUpdate()
    .executeTakeFirstOrThrow()) as DbRunRow;

  const approval = (await tx
    .selectFrom('governance_approval_requests')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', lookup.id)
    .forUpdate()
    .executeTakeFirstOrThrow()) as DbApprovalRow;

  // Separation of duties: requester can never approve or reject their own request
  if (admin.id === operation.requested_by) {
    await sql`SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        operationId: operation.id,
        actorId: admin.id,
        actorEmail: admin.email,
        actorIp: input.actorIp,
        action: 'governance.approval.denied',
        targetType: 'file',
        targetId: operation.target_id,
        status: 'blocked',
        scopeSnapshot: scopeForFile(user.tenantId, operation.target_id, admin.id),
        correlationId: input.correlationId ?? null,
        metadata: { approvalId: approval.id, reason: 'self_approval_forbidden' },
      });
      await sql`RELEASE SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'SELF_APPROVAL_FORBIDDEN',
      message: 'Requester cannot decide their own governance approval request',
      auditRecorded: true,
    };
  }

  if (operation.status !== 'pending_approval' || approval.status !== 'pending') {
    throw new OltpDomainError(
      'OPERATION_ALREADY_TERMINAL',
      409,
      `Approval request is already in terminal state (operation=${operation.status}, approval=${approval.status})`
    );
  }

  if (input.requireExpectedVersion && input.expectedTargetVersion === undefined) {
    throw new OltpDomainError(
      'EXPECTED_VERSION_REQUIRED',
      400,
      'expectedTargetVersion is required'
    );
  }
  if (
    input.expectedTargetVersion !== undefined &&
    (String(approval.target_version) !== input.expectedTargetVersion ||
      String(operation.target_version) !== input.expectedTargetVersion)
  ) {
    throw new OltpDomainError(
      'VERSION_CONFLICT',
      409,
      `Approval target version conflict: expected v${input.expectedTargetVersion}, approval targets v${approval.target_version}`,
      { details: { currentTargetVersion: String(approval.target_version) } }
    );
  }

  if (!runRow.checkpoint_json) {
    throw new OltpDomainError(
      'MISSING_CHECKPOINT',
      500,
      'Workflow run checkpoint missing for approval resumption'
    );
  }

  // Always load the pinned workflow revision stored on the operation/run (never latest!)
  const workflowRow = (await tx
    .selectFrom('governance_workflow_definitions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('definition_id', '=', runRow.definition_id)
    .where('revision', '=', runRow.definition_revision)
    .executeTakeFirstOrThrow()) as DbWorkflowRow;
  const workflow = workflowRow.workflow_json as unknown as Workflow;

  const now = await readDbClockTimestampInTx(tx);
  const scopeSnapshot = scopeForFile(user.tenantId, operation.target_id, admin.id);

  // Expiry check: commit expired transition cleanly so HTTP returns 409 APPROVAL_EXPIRED
  if (now.getTime() > approval.expires_at.getTime()) {
    const expiredApproval = (await tx
      .updateTable('governance_approval_requests')
      .set({
        status: 'expired',
        decided_at: now,
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', approval.id)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbApprovalRow;

    const expiredStep = await runDraflowStep({
      runId: runRow.id,
      workflow,
      resolveRule: makePinnedRuleResolver(tx, user.tenantId),
      checkpoint: runRow.checkpoint_json as unknown as Checkpoint,
      resume: {
        reason: 'result',
        data: buildApprovalResumeData({
          requestId: approval.id,
          operationId: operation.id,
          approvalStepId: approval.approval_step_id,
          occurrence: approval.occurrence,
          result: 'expired',
          decidedAt: now.getTime(),
          recordRef: `approval:${approval.id}:expired`,
        }),
      },
    });

    const expiredRun = (await tx
      .updateTable('governance_workflow_runs')
      .set({
        status: expiredStep.runResult.status === 'success' ? 'succeeded' : 'failed',
        wait_kind: null,
        wait_request_json: null,
        checkpoint_json: null,
        run_data_json: expiredStep.runResult.runData as unknown as Record<string, unknown>,
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', runRow.id)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbRunRow;

    const expiredOp = (await tx
      .updateTable('governance_operations')
      .set({
        status: 'expired',
        failure_code: 'APPROVAL_EXPIRED',
        failure_reason: 'Approval request expired before decision',
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', operation.id)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbOperationRow;

    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId: operation.id,
      actorId: admin.id,
      actorEmail: admin.email,
      actorIp: input.actorIp,
      action: 'governance.approval.expired',
      targetType: 'file',
      targetId: operation.target_id,
      status: 'blocked',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: { approvalId: approval.id },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId: `${operation.id}:expired`,
        eventType: 'governance.approval.expired',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: admin.id,
          operationId: operation.id,
          approvalId: approval.id,
        },
      },
      boss,
      { capacityPolicy: input.auditCapacityPolicy }
    );
    return {
      operation: mapOperationRow(expiredOp),
      run: mapRunRow(expiredRun),
      approval: mapApprovalRow(expiredApproval),
      expired: true,
    };
  }

  const decisionReason = input.decision === 'rejected' ? input.reason ?? null : null;
  const receiptDigest = computeApprovalReceiptDigest({
    tenantId: user.tenantId,
    operationId: operation.id,
    approvalStepId: approval.approval_step_id,
    occurrence: approval.occurrence,
    definitionId: operation.definition_id,
    definitionRevision: operation.definition_revision,
    targetType: operation.target_type,
    targetId: operation.target_id,
    targetVersion: String(operation.target_version),
    purpose: operation.purpose,
    decidedBy: admin.id,
    status: input.decision,
    decisionReason,
  });

  const decidedApproval = (await tx
    .updateTable('governance_approval_requests')
    .set({
      status: input.decision,
      decided_by: admin.id,
      decided_at: now,
      decision_reason: decisionReason,
      receipt_digest: receiptDigest,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', approval.id)
    .returningAll()
    .executeTakeFirstOrThrow()) as DbApprovalRow;

  const approvalDecision: ApprovalDecision = {
    requestId: approval.id,
    operationId: operation.id,
    approvalStepId: approval.approval_step_id,
    occurrence: approval.occurrence,
    result: input.decision,
    decidedAt: now.getTime(),
    recordRef: `approval:${approval.id}:${receiptDigest.slice(0, 16)}`,
    ...(decisionReason === 'returned' ? { reason: 'returned' } : {}),
  };

  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId: operation.id,
    actorId: admin.id,
    actorEmail: admin.email,
    actorIp: input.actorIp,
    action: 'governance.approval.decided',
    targetType: 'file',
    targetId: operation.target_id,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      approvalId: approval.id,
      decision: input.decision,
      reason: decisionReason,
      receiptDigest,
      definitionId: workflowRow.definition_id,
      definitionRevision: workflowRow.revision,
    },
  });

  // Serialize approved moves/quarantine-moves with concurrent folder hierarchy changes
  // BEFORE locking target file row so global lock order remains strictly acyclic:
  // governance_operations -> runs -> approvals -> hierarchy -> folders -> files -> tenants -> timeline_scopes.
  if (
    input.decision === 'approved' &&
    needsHierarchyLock(
      operation.purpose,
      operation.action_payload_json as unknown as GovernanceActionPayload
    )
  ) {
    await lockTenantFolderHierarchy(tx, user.tenantId);
  }

  // Lock target file row before acquiring timeline_scopes lock so lock ordering
  // matches triggerGovernanceEvent (files -> timeline_scopes) and prevents deadlocks.
  await tx
    .selectFrom('files')
    .select('id')
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', operation.target_id)
    .forUpdate()
    .executeTakeFirst();

  // Record approval decision as its own timeline activity (distinct from business commit!)
  await ingestSourceActivityEvent(tx, {
    tenantId: user.tenantId,
    itemType: 'file',
    itemId: operation.target_id,
    family: 'activity',
    eventType: 'governance.approval_decided',
    actorKind: 'user',
    actorId: admin.id,
    actorLabel: (admin as OltpAuthUser & { displayName?: string }).displayName || admin.id,
    summary:
      input.decision === 'approved'
        ? `ガバナンス申請を承認しました (${operation.purpose})`
        : decisionReason === 'returned'
          ? `ガバナンス申請を差し戻しました (${operation.purpose})`
          : `ガバナンス申請を却下しました (${operation.purpose})`,
    sourceName: 'draflow',
    sourceEventId: `approval_decided:${approval.id}`,
    occurredAt: now,
  });

  const resumedAfterApproval = await runDraflowStep({
    runId: runRow.id,
    workflow,
    resolveRule: makePinnedRuleResolver(tx, user.tenantId),
    checkpoint: runRow.checkpoint_json as unknown as Checkpoint,
    resume: {
      reason: 'result',
      data: buildApprovalResumeData(approvalDecision),
    },
  });

  // Rejected branch: business state stays untouched
  if (input.decision === 'rejected') {
    const finalRun = (await tx
      .updateTable('governance_workflow_runs')
      .set({
        status: resumedAfterApproval.runResult.status === 'success' ? 'succeeded' : 'failed',
        wait_kind: null,
        wait_request_json: null,
        checkpoint_json: null,
        run_data_json: resumedAfterApproval.runResult.runData as unknown as Record<string, unknown>,
        error_message: resumedAfterApproval.runResult.error?.message ?? null,
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', runRow.id)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbRunRow;

    const finalOp = (await tx
      .updateTable('governance_operations')
      .set({
        status: 'rejected',
        failure_code: decisionReason === 'returned' ? 'RETURNED' : 'REJECTED',
        failure_reason:
          decisionReason === 'returned'
            ? 'Approval request returned for revision'
            : 'Approval request rejected by approver',
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', operation.id)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbOperationRow;

    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId: `${operation.id}:rejected`,
        eventType: 'governance.approval.rejected',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: admin.id,
          operationId: operation.id,
          approvalId: approval.id,
          reason: decisionReason,
        },
      },
      boss,
      { capacityPolicy: input.auditCapacityPolicy }
    );

    return {
      operation: mapOperationRow(finalOp),
      run: mapRunRow(finalRun),
      approval: mapApprovalRow(decidedApproval),
    };
  }

  // Approved branch: host verifies approval receipt + target_version + current authz
  // before committing business action inside this transaction.
  if (
    resumedAfterApproval.runResult.status !== 'waiting' ||
    resumedAfterApproval.waitKind !== HOST_COMMAND_WAIT_KIND ||
    !resumedAfterApproval.commandWait ||
    !resumedAfterApproval.checkpoint
  ) {
    throw new OltpDomainError(
      'INVALID_WORKFLOW_STATE',
      500,
      'Expected Draflow approval branch to suspend on host command commit'
    );
  }
  if (resumedAfterApproval.commandWait.operationId !== operation.id) {
    throw new OltpDomainError(
      'INVALID_WORKFLOW_STATE',
      500,
      `Host command wait operationId mismatch (expected ${operation.id}, got ${resumedAfterApproval.commandWait.operationId})`
    );
  }

  const postLockNow = await readDbClockTimestampInTx(tx);
  const commandOutcome = await executeHostBusinessCommitInTx(tx, {
    tenantId: user.tenantId,
    operation,
    approval: decidedApproval,
    requireApprovalReceipt: true,
    actorIp: input.actorIp,
    correlationId: input.correlationId,
    now: postLockNow,
    boss,
    auditCapacityPolicy: input.auditCapacityPolicy,
  });

  const commandId = computeHostCommandId({
    tenantId: user.tenantId,
    operationId: operation.id,
    commandType: resumedAfterApproval.commandWait.type,
    step: resumedAfterApproval.commandWait.step,
  });

  const finalStep = await runDraflowStep({
    runId: runRow.id,
    workflow,
    resolveRule: makePinnedRuleResolver(tx, user.tenantId),
    checkpoint: resumedAfterApproval.checkpoint,
    resume: {
      reason: 'result',
      data: buildHostCommandResumeData({
        commandId,
        type: resumedAfterApproval.commandWait.type,
        step: resumedAfterApproval.commandWait.step,
        operationId: operation.id,
        outcome: commandOutcome,
      }),
    },
  });

  const finalOpStatus: GovernanceOperationStatus =
    commandOutcome.status === 'succeeded' ? 'committed' : 'refused';

  const finalRun = (await tx
    .updateTable('governance_workflow_runs')
    .set({
      status: finalStep.runResult.status === 'success' ? 'succeeded' : 'failed',
      wait_kind: null,
      wait_request_json: null,
      checkpoint_json: null,
      run_data_json: finalStep.runResult.runData as unknown as Record<string, unknown>,
      error_message: finalStep.runResult.error?.message ?? null,
      updated_at: postLockNow,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', runRow.id)
    .returningAll()
    .executeTakeFirstOrThrow()) as DbRunRow;

  const finalOp = (await tx
    .updateTable('governance_operations')
    .set({
      status: finalOpStatus,
      result_json:
        commandOutcome.status === 'succeeded'
          ? (commandOutcome.data as Record<string, unknown>)
          : null,
      failure_code:
        commandOutcome.status === 'refused' ? parseFailureCode(commandOutcome.reason) : null,
      failure_reason: commandOutcome.status === 'refused' ? commandOutcome.reason : null,
      committed_at: commandOutcome.status === 'succeeded' ? postLockNow : null,
      updated_at: postLockNow,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', operation.id)
    .returningAll()
    .executeTakeFirstOrThrow()) as DbOperationRow;

  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId: operation.id,
    actorId: admin.id,
    actorEmail: admin.email,
    actorIp: input.actorIp,
    action:
      commandOutcome.status === 'succeeded'
        ? 'governance.operation.committed'
        : 'governance.operation.refused',
    targetType: 'file',
    targetId: operation.target_id,
    status: commandOutcome.status === 'succeeded' ? 'allowed' : 'blocked',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      approvalId: approval.id,
      receiptDigest,
      purpose: operation.purpose,
      targetVersion: String(operation.target_version),
      commandStatus: commandOutcome.status,
      ...(commandOutcome.status === 'refused' ? { reason: commandOutcome.reason } : {}),
    },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId: `${operation.id}:${finalOpStatus}`,
      eventType:
        commandOutcome.status === 'succeeded'
          ? 'governance.operation.committed'
          : 'governance.operation.refused',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: admin.id,
        operationId: operation.id,
        approvalId: approval.id,
        targetFileId: operation.target_id,
        status: finalOpStatus,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );
  await ingestSourceActivityEvent(tx, {
    tenantId: user.tenantId,
    itemType: 'file',
    itemId: operation.target_id,
    family: 'activity',
    eventType:
      commandOutcome.status === 'succeeded'
        ? 'governance.operation_committed'
        : 'governance.operation_refused',
    actorKind: 'service',
    actorId: admin.id,
    actorLabel: 'Files Governance Host',
    summary:
      commandOutcome.status === 'succeeded'
        ? `ガバナンス処理を実行・確定しました (${operation.purpose})`
        : `ホスト再検証によりガバナンス処理を拒否しました (${parseFailureCode(commandOutcome.reason)})`,
    sourceName: 'draflow',
    sourceEventId: `operation_result:${operation.id}`,
    occurredAt: postLockNow,
  });

  return {
    operation: mapOperationRow(finalOp),
    run: mapRunRow(finalRun),
    approval: mapApprovalRow(decidedApproval),
  };
}

export async function cancelGovernanceOperation(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email'>,
  input: {
    operationId: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    onAuditFailure?: () => void;
  },
  boss?: PgBoss
): Promise<GovernanceOperationBundle | GovernanceDeniedResult> {
  const caller = await loadActiveMemberUser(tx, user.tenantId, user.id);
  if (!caller) {
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest member required',
    };
  }

  const operation = (await tx
    .selectFrom('governance_operations')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.operationId)
    .forUpdate()
    .executeTakeFirst()) as DbOperationRow | undefined;
  if (!operation) {
    throw new OltpDomainError('OPERATION_NOT_FOUND', 404, 'Governance operation not found');
  }

  if (caller.id !== operation.requested_by && !GOVERNANCE_ADMIN_ROLES.has(caller.role)) {
    await sql`SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        operationId: operation.id,
        actorId: caller.id,
        actorEmail: caller.email,
        actorIp: input.actorIp,
        action: 'governance.operation.cancel_denied',
        targetType: 'file',
        targetId: operation.target_id,
        status: 'blocked',
        scopeSnapshot: scopeForFile(user.tenantId, operation.target_id, caller.id),
        correlationId: input.correlationId ?? null,
        metadata: { reason: 'not_requester_or_admin' },
      });
      await sql`RELEASE SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT draflow_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Only the requester or a governance admin can cancel this operation',
      auditRecorded: true,
    };
  }

  const runRow = (await tx
    .selectFrom('governance_workflow_runs')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('operation_id', '=', operation.id)
    .orderBy('created_at', 'desc')
    .forUpdate()
    .executeTakeFirstOrThrow()) as DbRunRow;

  const approval = (await tx
    .selectFrom('governance_approval_requests')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('operation_id', '=', operation.id)
    .orderBy('created_at', 'desc')
    .forUpdate()
    .executeTakeFirst()) as DbApprovalRow | undefined;

  if (operation.status === 'committed') {
    throw new OltpDomainError(
      'OPERATION_ALREADY_COMMITTED',
      409,
      'Cannot cancel an operation that has already been committed'
    );
  }
  if (operation.status === 'canceled') {
    return {
      operation: mapOperationRow(operation),
      run: mapRunRow(runRow),
      approval: approval ? mapApprovalRow(approval) : null,
      alreadyCanceled: true,
    };
  }
  if (operation.status !== 'pending_approval') {
    throw new OltpDomainError(
      'OPERATION_ALREADY_TERMINAL',
      409,
      `Operation is already in terminal state: ${operation.status}`
    );
  }

  const now = await readDbClockTimestampInTx(tx);
  let updatedApproval: DbApprovalRow | null = approval ?? null;
  let finalRun = runRow;

  if (approval) {
    updatedApproval = (await tx
      .updateTable('governance_approval_requests')
      .set({
        status: 'canceled',
        decided_by: caller.id,
        decided_at: now,
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', approval.id)
      .returningAll()
      .executeTakeFirstOrThrow()) as DbApprovalRow;

    if (runRow.checkpoint_json) {
      const workflowRow = (await tx
        .selectFrom('governance_workflow_definitions')
        .selectAll()
        .where('tenant_id', '=', user.tenantId)
        .where('definition_id', '=', runRow.definition_id)
        .where('revision', '=', runRow.definition_revision)
        .executeTakeFirstOrThrow()) as DbWorkflowRow;
      const canceledStep = await runDraflowStep({
        runId: runRow.id,
        workflow: workflowRow.workflow_json as unknown as Workflow,
        resolveRule: makePinnedRuleResolver(tx, user.tenantId),
        checkpoint: runRow.checkpoint_json as unknown as Checkpoint,
        resume: {
          reason: 'result',
          data: buildApprovalResumeData({
            requestId: approval.id,
            operationId: operation.id,
            approvalStepId: approval.approval_step_id,
            occurrence: approval.occurrence,
            result: 'canceled',
            decidedAt: now.getTime(),
            recordRef: `approval:${approval.id}:canceled`,
          }),
        },
      });
      finalRun = (await tx
        .updateTable('governance_workflow_runs')
        .set({
          status: 'canceled',
          wait_kind: null,
          wait_request_json: null,
          checkpoint_json: null,
          run_data_json: canceledStep.runResult.runData as unknown as Record<string, unknown>,
          updated_at: now,
        })
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', runRow.id)
        .returningAll()
        .executeTakeFirstOrThrow()) as DbRunRow;
    }
  }

  const finalOp = (await tx
    .updateTable('governance_operations')
    .set({
      status: 'canceled',
      canceled_at: now,
      canceled_by: caller.id,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', operation.id)
    .returningAll()
    .executeTakeFirstOrThrow()) as DbOperationRow;

  const scopeSnapshot = scopeForFile(user.tenantId, operation.target_id, caller.id);
  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId: operation.id,
    actorId: caller.id,
    actorEmail: caller.email,
    actorIp: input.actorIp,
    action: 'governance.operation.canceled',
    targetType: 'file',
    targetId: operation.target_id,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: { approvalId: updatedApproval?.id ?? null },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId: `${operation.id}:canceled`,
      eventType: 'governance.operation.canceled',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: caller.id,
        operationId: operation.id,
        canceledBy: caller.id,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );
  // Lock target file row before acquiring timeline_scopes lock so lock ordering
  // matches triggerGovernanceEvent (files -> timeline_scopes) and prevents deadlocks.
  await tx
    .selectFrom('files')
    .select('id')
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', operation.target_id)
    .forUpdate()
    .executeTakeFirst();

  await ingestSourceActivityEvent(tx, {
    tenantId: user.tenantId,
    itemType: 'file',
    itemId: operation.target_id,
    family: 'activity',
    eventType: 'governance.operation_canceled',
    actorKind: 'user',
    actorId: caller.id,
    actorLabel: (caller as OltpAuthUser & { displayName?: string }).displayName || caller.id,
    summary: `ガバナンス申請を取り消しました (${operation.purpose})`,
    sourceName: 'draflow',
    sourceEventId: `operation_canceled:${operation.id}`,
    occurredAt: now,
  });

  return {
    operation: mapOperationRow(finalOp),
    run: mapRunRow(finalRun),
    approval: updatedApproval ? mapApprovalRow(updatedApproval) : null,
  };
}

export async function getGovernanceOperation(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email'>,
  operationId: string
): Promise<GovernanceOperationBundle | GovernanceDeniedResult> {
  const caller = await loadActiveMemberUser(tx, user.tenantId, user.id);
  if (!caller) {
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest member required',
    };
  }

  const operation = (await tx
    .selectFrom('governance_operations')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', operationId)
    .executeTakeFirst()) as DbOperationRow | undefined;
  if (!operation) {
    throw new OltpDomainError('OPERATION_NOT_FOUND', 404, 'Governance operation not found');
  }

  if (!GOVERNANCE_ADMIN_ROLES.has(caller.role)) {
    if (caller.id !== operation.requested_by) {
      return {
        denied: true,
        status: 403,
        code: 'FORBIDDEN',
        message: 'Forbidden: cannot inspect another user governance operation',
      };
    }
    const access = await resolveTargetAccess(tx, caller, 'file', operation.target_id);
    if (
      !access ||
      !access.exists ||
      access.deletedAt !== null ||
      access.uploadState !== 'active' ||
      access.accessMode !== 'full' ||
      !can(access.capabilities, 'item.preview')
    ) {
      return {
        denied: true,
        status: 403,
        code: 'FORBIDDEN',
        message: 'Forbidden: caller no longer has preview access to target file',
      };
    }
  }

  const runRow = (await tx
    .selectFrom('governance_workflow_runs')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('operation_id', '=', operation.id)
    .orderBy('created_at', 'desc')
    .executeTakeFirstOrThrow()) as DbRunRow;
  const approval = (await tx
    .selectFrom('governance_approval_requests')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('operation_id', '=', operation.id)
    .orderBy('created_at', 'desc')
    .executeTakeFirst()) as DbApprovalRow | undefined;

  return {
    operation: mapOperationRow(operation),
    run: mapRunRow(runRow),
    approval: approval ? mapApprovalRow(approval) : null,
  };
}

export async function listGovernanceApprovals(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email'>,
  filters?: { status?: GovernanceApprovalStatus; limit?: number }
): Promise<{ approvals: GovernanceApprovalRecord[] } | GovernanceDeniedResult> {
  const admin = await checkGovernanceAdminInTx(tx, user.tenantId, user.id);
  if (!admin) {
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest sec_admin or sys_admin required to list approval requests',
    };
  }
  const limit = Math.min(Math.max(filters?.limit ?? 50, 1), 100);
  let query = tx
    .selectFrom('governance_approval_requests')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .orderBy('created_at', 'desc')
    .limit(limit);
  if (filters?.status) {
    query = query.where('status', '=', filters.status);
  }
  const rows = (await query.execute()) as DbApprovalRow[];
  return { approvals: rows.map(mapApprovalRow) };
}

export async function listGovernanceRules(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email'>,
  filters?: { limit?: number }
): Promise<{ rules: GovernanceRuleRecord[] } | GovernanceDeniedResult> {
  const admin = await checkGovernanceAdminInTx(tx, user.tenantId, user.id);
  if (!admin) {
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest sec_admin or sys_admin required to list governance rules',
    };
  }
  const limit = Math.min(Math.max(filters?.limit ?? 50, 1), 100);
  const rows = await tx
    .selectFrom('governance_rule_definitions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .orderBy('created_at', 'desc')
    .orderBy('revision', 'desc')
    .limit(limit)
    .execute();
  return {
    rules: rows.map((row) => ({
      ruleId: row.rule_id,
      revision: row.revision,
      contentDigest: row.content_digest,
      definition: row.definition_json as unknown as RuleDefinition,
      createdBy: row.created_by,
      createdAt: toIso(row.created_at),
    })),
  };
}

export async function listGovernanceWorkflows(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email'>,
  filters?: { limit?: number }
): Promise<{ workflows: GovernanceWorkflowRecord[] } | GovernanceDeniedResult> {
  const admin = await checkGovernanceAdminInTx(tx, user.tenantId, user.id);
  if (!admin) {
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Active non-guest sec_admin or sys_admin required to list governance workflows',
    };
  }
  const limit = Math.min(Math.max(filters?.limit ?? 50, 1), 100);
  const rows = await tx
    .selectFrom('governance_workflow_definitions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .orderBy('created_at', 'desc')
    .orderBy('revision', 'desc')
    .limit(limit)
    .execute();
  return {
    workflows: rows.map((row) => ({
      definitionId: row.definition_id,
      revision: row.revision,
      name: row.name,
      triggerEvent: row.trigger_event,
      pinnedRuleId: row.pinned_rule_id,
      pinnedRuleRevision: row.pinned_rule_revision,
      approvalPolicyId: row.approval_policy_id,
      approvalPolicyRevision: row.approval_policy_revision,
      autoCommitWhenUnmatched: Boolean(row.auto_commit_when_unmatched),
      contentDigest: row.content_digest,
      active: Boolean(row.active),
      createdBy: row.created_by,
      createdAt: toIso(row.created_at),
    })),
  };
}

export async function recordFileUpdatedSyncChangeInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    fileId: string;
    folderId: string | null;
    name: string;
    extension: string | null;
    classification: ClassificationLabel;
    version: string;
    currentVersionId: string | null;
    updatedAt: Date;
  }
): Promise<void> {
  const versionNum = Number(input.version);
  await tx
    .insertInto('sync_changes')
    .values({
      tenant_id: input.tenantId,
      entity_type: 'file',
      entity_id: input.fileId,
      folder_id: input.folderId,
      action: 'file.updated',
      payload_json: {
        folderId: input.folderId,
        name: input.name,
        extension: input.extension,
        classification: input.classification,
        currentVersionNum: versionNum,
        ...(input.currentVersionId ? { currentVersionId: input.currentVersionId } : {}),
        metaVersion: versionNum,
        updatedAt: input.updatedAt.toISOString(),
      },
    })
    .execute();
}
