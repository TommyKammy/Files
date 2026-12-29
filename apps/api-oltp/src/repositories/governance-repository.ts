import crypto from 'node:crypto';
import { sql, type Kysely, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import {
  authorize,
  type AuthorizationDecision,
  type ResourceSnapshot,
  type Scalar,
} from '@accesskit/core';
import {
  enforceRead,
  enforceWrite,
  type LoadedResource,
  type ReadEnforcement,
  type Subject,
  type WriteEnforcement,
} from '@accesskit/enforcement';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import { can } from '../domain/capabilities.js';
import {
  classifyPolicyTransition,
  computeMaxExpiryCutoff,
  parseExternalShareMaxExpiryDays,
  PUBLIC_LINK_GRANTEE_LABEL,
  validatePolicyChangeReason,
  type ExternalShareExpiryMode,
  type ExternalShareExpiryPolicy,
} from '../domain/external-share-expiry.js';
import {
  lockTenantFolderHierarchy,
  lockTenantSyncFeed,
  OltpDomainError,
} from './folder-repository.js';
import {
  AuditCapacityExceededError,
  type AuditScopeSnapshot,
  enqueueOutboxEvent,
  type OutboxCapacityPolicy,
  recordAuditLog,
  recordFieldWriteDeniedAudit,
} from '../outbox/outbox-service.js';
import {
  DLP_RULE_WRITABLE_KEYS,
  TENANT_POLICY_WRITABLE_KEYS,
} from '../security/request-contract-keys.js';
import { validateTargetId } from '../security/denial-audit.js';
import {
  compileTenantAccessKitBundle,
  formatAccessEpoch,
  toPrincipalSnapshot,
} from '../security/accesskit-policy.js';
import {
  readDbClockTimestampInTx,
  resolveTargetAccess,
  signOpaqueCursorPayload,
  verifyOpaqueCursorSignature,
  type OltpAuthUser,
} from './authorization-repository.js';
import { verifyApiTokenLiveInTx } from './api-token-repository.js';

export interface GovernanceSubjectHook {
  onBeforeFinalCheck?: () => Promise<void> | void;
}

export async function loadPrincipalSubject(
  db: Kysely<OltpDatabase>,
  tenantId: string,
  userId: string
): Promise<Subject | undefined> {
  return withTenantTransaction(db, tenantId, async (tx) => {
    return loadPrincipalSubjectInTx(tx, tenantId, userId);
  });
}

async function loadPrincipalSubjectInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string
): Promise<Subject | undefined> {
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
      'u.permission_epoch',
      't.authz_epoch',
    ])
    .where('u.tenant_id', '=', tenantId)
    .where('u.id', '=', userId)
    .executeTakeFirst();

  if (!row) return undefined;

  const accessEpoch = formatAccessEpoch(row.authz_epoch, row.permission_epoch);
  const authUser: OltpAuthUser = {
    id: row.id,
    tenantId: row.tenant_id,
    email: row.email,
    role: row.role,
    userType: row.user_type,
    status: row.status,
  };
  return {
    principal: toPrincipalSnapshot(authUser, accessEpoch),
    expectedAccessEpoch: accessEpoch,
  };
}

export async function bumpUserPermissionEpoch(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string
): Promise<string> {
  const res = await tx
    .updateTable('users')
    .set({
      permission_epoch: sql<string>`permission_epoch + 1`,
      updated_at: new Date(),
    })
    .where('tenant_id', '=', tenantId)
    .where('id', '=', userId)
    .returning('permission_epoch')
    .executeTakeFirstOrThrow();
  return res.permission_epoch;
}

export async function bumpTenantAuthzEpoch(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<string> {
  const res = await tx
    .updateTable('tenants')
    .set({
      authz_epoch: sql<string>`authz_epoch + 1`,
      updated_at: new Date(),
    })
    .where('id', '=', tenantId)
    .returning('authz_epoch')
    .executeTakeFirstOrThrow();
  return res.authz_epoch;
}

function toLoadedTenantPolicy(row: {
  tenant_id: string;
  advanced_roles_enabled: boolean;
  enforce_company_only_links: boolean;
  require_watermark_confidential: boolean;
  max_link_expiration_days: number;
  trash_retention_days: number;
  version: string;
  updated_by: string | null;
}): LoadedResource {
  const versionNum = Number.parseInt(row.version, 10);
  const resource: ResourceSnapshot = {
    type: 'tenant_policy',
    id: row.tenant_id,
    tenantId: row.tenant_id,
    version: String(row.version),
    attributes: {
      locked: false,
    },
  };
  return {
    resource,
    values: {
      tenantId: row.tenant_id,
      advancedRolesEnabled: row.advanced_roles_enabled,
      enforceCompanyOnlyLinks: row.enforce_company_only_links,
      requireWatermarkConfidential: row.require_watermark_confidential,
      maxLinkExpirationDays: row.max_link_expiration_days,
      trashRetentionDays: row.trash_retention_days,
      updatedBy: row.updated_by ?? '',
      version: Number.isSafeInteger(versionNum) ? versionNum : 1,
    },
  };
}

function toDlpRuleResourceSnapshot(row: {
  id: string;
  tenant_id: string;
  enabled: boolean;
  severity: 'low' | 'medium' | 'high';
  system_managed: boolean;
  owner_id: string;
  version: string;
}): ResourceSnapshot {
  return {
    type: 'dlp_rule',
    id: row.id,
    tenantId: row.tenant_id,
    version: String(row.version),
    attributes: {
      enabled: row.enabled,
      severity: row.severity,
      systemManaged: row.system_managed,
      ownerId: row.owner_id,
    },
  };
}

function toLoadedDlpRule(row: {
  id: string;
  tenant_id: string;
  name: string;
  pattern: string;
  action: 'alert' | 'quarantine' | 'block';
  severity: 'low' | 'medium' | 'high';
  enabled: boolean;
  system_managed: boolean;
  owner_id: string;
  diagnostic_hint: string;
  version: string;
}): LoadedResource {
  const versionNum = Number.parseInt(row.version, 10);
  return {
    resource: toDlpRuleResourceSnapshot(row),
    values: {
      id: row.id,
      name: row.name,
      pattern: row.pattern,
      action: row.action,
      severity: row.severity,
      enabled: row.enabled,
      systemManaged: row.system_managed,
      ownerId: row.owner_id,
      diagnosticHint: row.diagnostic_hint,
      version: Number.isSafeInteger(versionNum) ? versionNum : 1,
    },
  };
}

type RefusalReasonCode = Extract<
  AuthorizationDecision,
  { outcome: 'deny' | 'error' }
>['reasonCode'];

async function authorizeGovernancePreFlight(
  db: Kysely<OltpDatabase>,
  bundle: ReturnType<typeof compileTenantAccessKitBundle>,
  params: {
    user: OltpAuthUser;
    resourceType: string;
    resourceId: string;
    action: string;
    minimalAttributes: Readonly<Record<string, Scalar>>;
    callerExpectedEpoch?: string;
  }
): Promise<
  | { allowed: true; subject: Subject }
  | { allowed: false; reasonCode: RefusalReasonCode; staleRetry: boolean }
> {
  const initialSubject = await loadPrincipalSubject(
    db,
    params.user.tenantId,
    params.user.id
  );
  if (!initialSubject) {
    return { allowed: false, reasonCode: 'INACTIVE', staleRetry: false };
  }

  let activeSubject: Subject = initialSubject;

  const evaluate = (subject: Subject, expectedAccessEpoch: string) =>
    authorize(bundle.compiled, {
      principal: subject.principal,
      resource: {
        type: params.resourceType,
        id: params.resourceId,
        tenantId: params.user.tenantId,
        version: '0',
        attributes: params.minimalAttributes,
      },
      action: params.action,
      expectedAccessEpoch,
    });

  let staleRetry = false;
  let decision = evaluate(
    activeSubject,
    params.callerExpectedEpoch ?? activeSubject.expectedAccessEpoch
  );

  if (decision.outcome === 'deny' && decision.reasonCode === 'STALE_CONTEXT') {
    staleRetry = true;
    const refreshed = await loadPrincipalSubject(
      db,
      params.user.tenantId,
      params.user.id
    );
    if (!refreshed) {
      return { allowed: false, reasonCode: 'INACTIVE', staleRetry: false };
    }
    activeSubject = refreshed;
    decision = evaluate(
      activeSubject,
      params.callerExpectedEpoch ?? activeSubject.expectedAccessEpoch
    );
  }

  if (decision.outcome !== 'allow') {
    return {
      allowed: false,
      reasonCode: decision.reasonCode,
      staleRetry,
    };
  }

  return { allowed: true, subject: activeSubject };
}

function makePreFlightReadRefusal(
  reasonCode: RefusalReasonCode,
  staleRetry: boolean
): ReadEnforcement {
  return {
    status: 'refused',
    stage: 'authorize',
    reasonCode,
    staleRetry,
    evidence: {
      operation: 'read',
      outcome: 'refused',
      stage: 'authorize',
      reasonCode,
      ...(staleRetry ? { retry: 'authorize' } : {}),
      metricsFailures: 0,
    },
  };
}

function makePreFlightWriteRefusal(
  reasonCode: RefusalReasonCode,
  staleRetry: boolean
): WriteEnforcement {
  return {
    status: 'refused',
    stage: 'authorize',
    reasonCode,
    staleRetry,
    evidence: {
      operation: 'write',
      outcome: 'refused',
      stage: 'authorize',
      reasonCode,
      ...(staleRetry ? { retry: 'authorize' } : {}),
      metricsFailures: 0,
    },
  };
}

export async function enforceTenantPolicyRead(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    callerExpectedEpoch?: string;
    signal?: AbortSignal;
    hooks?: GovernanceSubjectHook;
  }
): Promise<ReadEnforcement> {
  const bundle = compileTenantAccessKitBundle(params.user.tenantId);
  const preFlight = await authorizeGovernancePreFlight(db, bundle, {
    user: params.user,
    resourceType: 'tenant_policy',
    resourceId: params.user.tenantId,
    action: 'tenant_policy_read',
    minimalAttributes: { locked: false },
    callerExpectedEpoch: params.callerExpectedEpoch,
  });
  if (!preFlight.allowed) {
    return makePreFlightReadRefusal(preFlight.reasonCode, preFlight.staleRetry);
  }

  return enforceRead({
    compiled: bundle.compiled,
    protection: bundle.tenantPolicyReadProtection,
    resourceId: params.user.tenantId,
    principal: preFlight.subject.principal,
    expectedAccessEpoch: params.callerExpectedEpoch ?? preFlight.subject.expectedAccessEpoch,
    signal: params.signal,
    load: async () => {
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const row = await tx
          .selectFrom('tenant_policies')
          .select([
            'tenant_id',
            'advanced_roles_enabled',
            'enforce_company_only_links',
            'require_watermark_confidential',
            'max_link_expiration_days',
            'trash_retention_days',
            'version',
            'updated_by',
          ])
          .where('tenant_id', '=', params.user.tenantId)
          .executeTakeFirst();
        return row ? toLoadedTenantPolicy(row) : undefined;
      });
    },
    refreshPrincipal: async () =>
      loadPrincipalSubject(db, params.user.tenantId, params.user.id),
    finalCheck: async (ctx) => {
      await params.hooks?.onBeforeFinalCheck?.();
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const state = await tx
          .selectFrom('users as u')
          .innerJoin('tenants as t', 't.id', 'u.tenant_id')
          .innerJoin('tenant_policies as tp', 'tp.tenant_id', 't.id')
          .select([
            'u.status',
            'u.permission_epoch',
            't.authz_epoch',
            'tp.version as policy_version',
          ])
          .where('u.tenant_id', '=', params.user.tenantId)
          .where('u.id', '=', params.user.id)
          .executeTakeFirst();

        if (!state || state.status !== 'active') return false;
        const latestEpoch = formatAccessEpoch(state.authz_epoch, state.permission_epoch);
        if (latestEpoch !== ctx.accessEpoch) return 'stale';
        if (String(state.policy_version) !== ctx.resourceVersion) return 'stale';
        return true;
      });
    },
  });
}

const AUDITED_GOVERNANCE_AUTHZ_REFUSAL_REASONS = new Set<string>([
  'NO_GRANT',
  'MANDATORY_DENY',
  'DENY',
  'NOT_ALLOWED',
  'FORBIDDEN',
  'TENANT_MISMATCH',
  'FIELD_NOT_ALLOWED',
  'FIELD_NOT_WRITABLE',
  'PROHIBITED_FIELD',
  'HARD_PROHIBITED_FIELD',
  'UNKNOWN_FIELD',
]);

async function auditGovernanceFieldWriteRefusal(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    action: string;
    targetType: string;
    targetId: string;
    input: unknown;
    writableKeys: ReadonlySet<string>;
    reasonCode: string;
    correlationId?: string;
    onAuditFailure?: () => void;
  }
): Promise<boolean> {
  if (!AUDITED_GOVERNANCE_AUTHZ_REFUSAL_REASONS.has(params.reasonCode)) return false;
  const requestedFields =
    params.input && typeof params.input === 'object' && !Array.isArray(params.input)
      ? Object.keys(params.input as Record<string, unknown>)
      : [];
  const restricted = requestedFields.filter((k) => !params.writableKeys.has(k));
  const deniedFields = restricted.length > 0 ? restricted : requestedFields;
  if (deniedFields.length === 0) return false;
  const safeTargetId = validateTargetId(params.targetId) ?? 'unknown';
  try {
    await recordFieldWriteDeniedAudit(db, {
      tenantId: params.user.tenantId,
      actorId: params.user.id,
      actorEmail: params.user.email,
      action: params.action,
      targetType: params.targetType,
      targetId: safeTargetId,
      deniedFields,
      requestedFields,
      reason: params.reasonCode,
      correlationId: params.correlationId ?? null,
    });
    return true;
  } catch (err) {
    if (err instanceof AuditCapacityExceededError) throw err;
    if (params.onAuditFailure) {
      params.onAuditFailure();
      return true;
    }
    return false;
  }
}

export class GovernanceVersionConflictError extends Error {
  readonly code = 'VERSION_CONFLICT';
  readonly currentVersion: string;

  constructor(message: string, currentVersion: string) {
    super(message);
    this.name = 'GovernanceVersionConflictError';
    this.currentVersion = currentVersion;
  }
}

export class GovernanceExpectedVersionRequiredError extends Error {
  readonly code = 'EXPECTED_VERSION_REQUIRED';

  constructor(message = 'expectedVersion is required') {
    super(message);
    this.name = 'GovernanceExpectedVersionRequiredError';
  }
}

export async function enforceTenantPolicyUpdate(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    input: unknown;
    expectedVersion?: string;
    requireExpectedVersion?: boolean;
    callerExpectedEpoch?: string;
    boss?: PgBoss;
    signal?: AbortSignal;
    hooks?: GovernanceSubjectHook;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    onAuditHandled?: () => void;
    onAuditFailure?: () => void;
  }
): Promise<WriteEnforcement> {
  const bundle = compileTenantAccessKitBundle(params.user.tenantId);
  const preFlight = await authorizeGovernancePreFlight(db, bundle, {
    user: params.user,
    resourceType: 'tenant_policy',
    resourceId: params.user.tenantId,
    action: 'tenant_policy_update',
    minimalAttributes: { locked: false },
    callerExpectedEpoch: params.callerExpectedEpoch,
  });
  if (!preFlight.allowed) {
    const handled = await auditGovernanceFieldWriteRefusal(db, {
      user: params.user,
      action: 'governance.tenant_policy.field_write_denied',
      targetType: 'tenant_policy',
      targetId: params.user.tenantId,
      input: params.input,
      writableKeys: TENANT_POLICY_WRITABLE_KEYS,
      reasonCode: preFlight.reasonCode,
      correlationId: params.correlationId,
      onAuditFailure: params.onAuditFailure,
    });
    if (handled) params.onAuditHandled?.();
    return makePreFlightWriteRefusal(preFlight.reasonCode, preFlight.staleRetry);
  }

  let capacityError: AuditCapacityExceededError | undefined;
  let versionRequiredError: GovernanceExpectedVersionRequiredError | undefined;
  let versionConflictError: GovernanceVersionConflictError | undefined;
  let committedAccessEpoch: string | undefined;
  const result = await enforceWrite({
    compiled: bundle.compiled,
    resourceType: 'tenant_policy',
    action: 'tenant_policy_update',
    resourceId: params.user.tenantId,
    principal: preFlight.subject.principal,
    expectedAccessEpoch: params.callerExpectedEpoch ?? preFlight.subject.expectedAccessEpoch,
    input: params.input,
    signal: params.signal,
    load: async () => {
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const row = await tx
          .selectFrom('tenant_policies')
          .select(['tenant_id', 'version'])
          .where('tenant_id', '=', params.user.tenantId)
          .executeTakeFirst();
        if (!row) return undefined;
        return {
          type: 'tenant_policy',
          id: row.tenant_id,
          tenantId: row.tenant_id,
          version: String(row.version),
          attributes: { locked: false },
        } satisfies ResourceSnapshot;
      });
    },
    refreshPrincipal: async () =>
      loadPrincipalSubject(db, params.user.tenantId, params.user.id),
    commit: async (command) => {
      await params.hooks?.onBeforeFinalCheck?.();
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        // Lock `users` -> `tenants` (both FOR NO KEY UPDATE) to match scim-repository.ts
        // and auth-session-repository.ts while staying compatible with FK KEY SHARE locks
        // and still serializing permission_epoch / authz_epoch updates.
        const userRow = await tx
          .selectFrom('users')
          .select(['id', 'status', 'permission_epoch'])
          .where('tenant_id', '=', params.user.tenantId)
          .where('id', '=', params.user.id)
          .forNoKeyUpdate()
          .executeTakeFirst();

        const tenantRow = await tx
          .selectFrom('tenants')
          .select(['id', 'authz_epoch'])
          .where('id', '=', params.user.tenantId)
          .forNoKeyUpdate()
          .executeTakeFirst();

        const policyRow = await tx
          .selectFrom('tenant_policies')
          .selectAll()
          .where('tenant_id', '=', params.user.tenantId)
          .forUpdate()
          .executeTakeFirst();

        if (!tenantRow || !userRow || !policyRow || userRow.status !== 'active') {
          return { status: 'rejected' } as const;
        }

        const latestEpoch = formatAccessEpoch(
          tenantRow.authz_epoch,
          userRow.permission_epoch
        );
        if (latestEpoch !== command.accessEpoch) {
          return { status: 'rejected' } as const;
        }
        if (params.requireExpectedVersion && params.expectedVersion === undefined) {
          versionRequiredError = new GovernanceExpectedVersionRequiredError();
          return { status: 'rejected' } as const;
        }
        if (
          params.expectedVersion !== undefined &&
          String(policyRow.version) !== params.expectedVersion
        ) {
          versionConflictError = new GovernanceVersionConflictError(
            `Tenant policy version conflict: expected v${params.expectedVersion}, current is v${policyRow.version}`,
            String(policyRow.version)
          );
          return { status: 'rejected' } as const;
        }
        if (String(policyRow.version) !== command.target.version) {
          return { status: 'rejected' } as const;
        }

        const changes = command.changes;
        if (Object.keys(changes).length === 0) {
          return { status: 'rejected' } as const;
        }
        if (
          changes.maxLinkExpirationDays !== undefined &&
          (typeof changes.maxLinkExpirationDays !== 'number' ||
            !Number.isSafeInteger(changes.maxLinkExpirationDays) ||
            changes.maxLinkExpirationDays < 1 ||
            changes.maxLinkExpirationDays > 3650)
        ) {
          return { status: 'rejected' } as const;
        }
        if (
          changes.trashRetentionDays !== undefined &&
          (typeof changes.trashRetentionDays !== 'number' ||
            !Number.isSafeInteger(changes.trashRetentionDays) ||
            changes.trashRetentionDays < 1 ||
            changes.trashRetentionDays > 365)
        ) {
          return { status: 'rejected' } as const;
        }

        const nextValues: Record<string, unknown> = {
          updated_by: params.user.id,
          updated_at: new Date(),
          version: sql<string>`version + 1`,
        };
        if (typeof changes.advancedRolesEnabled === 'boolean') {
          nextValues.advanced_roles_enabled = changes.advancedRolesEnabled;
        }
        if (typeof changes.enforceCompanyOnlyLinks === 'boolean') {
          nextValues.enforce_company_only_links = changes.enforceCompanyOnlyLinks;
        }
        if (typeof changes.requireWatermarkConfidential === 'boolean') {
          nextValues.require_watermark_confidential =
            changes.requireWatermarkConfidential;
        }
        if (typeof changes.maxLinkExpirationDays === 'number') {
          nextValues.max_link_expiration_days = changes.maxLinkExpirationDays;
        }
        if (typeof changes.trashRetentionDays === 'number') {
          nextValues.trash_retention_days = changes.trashRetentionDays;
        }

        const updated = await tx
          .updateTable('tenant_policies')
          .set(nextValues)
          .where('tenant_id', '=', params.user.tenantId)
          .returningAll()
          .executeTakeFirstOrThrow();

        const operationId = crypto.randomUUID();
        const changedFields = Object.keys(changes).sort();
        const scopeSnapshot: AuditScopeSnapshot = {
          tenantId: params.user.tenantId,
          targetType: 'tenant_policy',
          targetId: params.user.tenantId,
          capturedAt: new Date().toISOString(),
        };
        await recordAuditLog(tx, {
          tenantId: params.user.tenantId,
          operationId,
          actorId: params.user.id,
          actorEmail: params.user.email,
          action: 'governance.tenant_policy.update',
          targetType: 'tenant_policy',
          targetId: params.user.tenantId,
          status: 'allowed',
          scopeSnapshot,
          correlationId: params.correlationId ?? null,
          metadata: {
            changedFields,
            previousVersion: String(policyRow.version),
            newVersion: String(updated.version),
          },
        });
        try {
          await enqueueOutboxEvent(
            tx,
            {
              tenantId: params.user.tenantId,
              operationId,
              eventType: 'governance.tenant_policy.update',
              sink: 'retraced',
              scopeSnapshot,
              payload: {
                targetType: 'tenant_policy',
                targetId: params.user.tenantId,
                actorId: params.user.id,
                changedFields,
                version: String(updated.version),
              },
            },
            params.boss,
            { capacityPolicy: params.auditCapacityPolicy }
          );
        } catch (err) {
          if (err instanceof AuditCapacityExceededError) {
            capacityError = err;
          }
          throw err;
        }

        return {
          status: 'committed' as const,
          after: toLoadedTenantPolicy(updated),
        };
      });
    },
    respond: {
      protection: bundle.tenantPolicyReadProtection,
      finalCheck: async (ctx) => {
        return withTenantTransaction(db, params.user.tenantId, async (tx) => {
          const state = await tx
            .selectFrom('users as u')
            .innerJoin('tenants as t', 't.id', 'u.tenant_id')
            .innerJoin('tenant_policies as tp', 'tp.tenant_id', 't.id')
            .select([
              'u.status',
              'u.permission_epoch',
              't.authz_epoch',
              'tp.version as policy_version',
            ])
            .where('u.tenant_id', '=', params.user.tenantId)
            .where('u.id', '=', params.user.id)
            .executeTakeFirst();
          if (!state || state.status !== 'active') return false;
          const latestEpoch = formatAccessEpoch(
            state.authz_epoch,
            state.permission_epoch
          );
          if (latestEpoch !== ctx.accessEpoch) return 'stale';
          if (String(state.policy_version) !== ctx.resourceVersion) return 'stale';
          return true;
        });
      },
    },
  });
  if (capacityError) {
    throw capacityError;
  }
  if (versionRequiredError) {
    throw versionRequiredError;
  }
  if (versionConflictError) {
    throw versionConflictError;
  }
  if (result.status === 'refused') {
    const handled = await auditGovernanceFieldWriteRefusal(db, {
      user: params.user,
      action: 'governance.tenant_policy.field_write_denied',
      targetType: 'tenant_policy',
      targetId: params.user.tenantId,
      input: params.input,
      writableKeys: TENANT_POLICY_WRITABLE_KEYS,
      reasonCode: result.reasonCode,
      correlationId: params.correlationId,
      onAuditFailure: params.onAuditFailure,
    });
    if (handled) params.onAuditHandled?.();
  }
  return result;
}

export async function enforceDlpRuleRead(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    ruleId: string;
    callerExpectedEpoch?: string;
    signal?: AbortSignal;
    hooks?: GovernanceSubjectHook;
  }
): Promise<ReadEnforcement> {
  const bundle = compileTenantAccessKitBundle(params.user.tenantId);
  const preFlight = await authorizeGovernancePreFlight(db, bundle, {
    user: params.user,
    resourceType: 'dlp_rule',
    resourceId: params.ruleId,
    action: 'dlp_rule_read',
    minimalAttributes: {
      enabled: true,
      severity: 'low',
      systemManaged: false,
      ownerId: '',
    },
    callerExpectedEpoch: params.callerExpectedEpoch,
  });
  if (!preFlight.allowed) {
    return makePreFlightReadRefusal(preFlight.reasonCode, preFlight.staleRetry);
  }

  return enforceRead({
    compiled: bundle.compiled,
    protection: bundle.dlpRuleReadProtection,
    resourceId: params.ruleId,
    principal: preFlight.subject.principal,
    expectedAccessEpoch: params.callerExpectedEpoch ?? preFlight.subject.expectedAccessEpoch,
    signal: params.signal,
    load: async () => {
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const row = await tx
          .selectFrom('dlp_rules')
          .select([
            'id',
            'tenant_id',
            'name',
            'pattern',
            'action',
            'severity',
            'enabled',
            'system_managed',
            'owner_id',
            'diagnostic_hint',
            'version',
          ])
          .where('tenant_id', '=', params.user.tenantId)
          .where('id', '=', params.ruleId)
          .where('deleted_at', 'is', null)
          .executeTakeFirst();
        return row ? toLoadedDlpRule(row) : undefined;
      });
    },
    refreshPrincipal: async () =>
      loadPrincipalSubject(db, params.user.tenantId, params.user.id),
    finalCheck: async (ctx) => {
      await params.hooks?.onBeforeFinalCheck?.();
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const state = await tx
          .selectFrom('users as u')
          .innerJoin('tenants as t', 't.id', 'u.tenant_id')
          .select(['u.status', 'u.permission_epoch', 't.authz_epoch'])
          .where('u.tenant_id', '=', params.user.tenantId)
          .where('u.id', '=', params.user.id)
          .executeTakeFirst();
        if (!state || state.status !== 'active') return false;

        const rule = await tx
          .selectFrom('dlp_rules')
          .select(['version', 'deleted_at'])
          .where('tenant_id', '=', params.user.tenantId)
          .where('id', '=', params.ruleId)
          .executeTakeFirst();
        if (!rule || rule.deleted_at !== null) return false;

        const latestEpoch = formatAccessEpoch(state.authz_epoch, state.permission_epoch);
        if (latestEpoch !== ctx.accessEpoch) return 'stale';
        if (String(rule.version) !== ctx.resourceVersion) return 'stale';
        return true;
      });
    },
  });
}

export async function enforceDlpRuleUpdate(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    ruleId: string;
    input: unknown;
    expectedVersion?: string;
    requireExpectedVersion?: boolean;
    callerExpectedEpoch?: string;
    boss?: PgBoss;
    signal?: AbortSignal;
    hooks?: GovernanceSubjectHook;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    onAuditHandled?: () => void;
    onAuditFailure?: () => void;
  }
): Promise<WriteEnforcement> {
  const bundle = compileTenantAccessKitBundle(params.user.tenantId);
  const preFlight = await authorizeGovernancePreFlight(db, bundle, {
    user: params.user,
    resourceType: 'dlp_rule',
    resourceId: params.ruleId,
    action: 'dlp_rule_update',
    minimalAttributes: {
      enabled: true,
      severity: 'low',
      systemManaged: false,
      ownerId: '',
    },
    callerExpectedEpoch: params.callerExpectedEpoch,
  });
  if (!preFlight.allowed) {
    const handled = await auditGovernanceFieldWriteRefusal(db, {
      user: params.user,
      action: 'governance.dlp_rule.field_write_denied',
      targetType: 'dlp_rule',
      targetId: params.ruleId,
      input: params.input,
      writableKeys: DLP_RULE_WRITABLE_KEYS,
      reasonCode: preFlight.reasonCode,
      correlationId: params.correlationId,
      onAuditFailure: params.onAuditFailure,
    });
    if (handled) params.onAuditHandled?.();
    return makePreFlightWriteRefusal(preFlight.reasonCode, preFlight.staleRetry);
  }

  let capacityError: AuditCapacityExceededError | undefined;
  let versionRequiredError: GovernanceExpectedVersionRequiredError | undefined;
  let versionConflictError: GovernanceVersionConflictError | undefined;
  let committedAccessEpoch: string | undefined;
  const result = await enforceWrite({
    compiled: bundle.compiled,
    resourceType: 'dlp_rule',
    action: 'dlp_rule_update',
    resourceId: params.ruleId,
    principal: preFlight.subject.principal,
    expectedAccessEpoch: params.callerExpectedEpoch ?? preFlight.subject.expectedAccessEpoch,
    input: params.input,
    signal: params.signal,
    load: async () => {
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const row = await tx
          .selectFrom('dlp_rules')
          .select([
            'id',
            'tenant_id',
            'enabled',
            'severity',
            'system_managed',
            'owner_id',
            'version',
          ])
          .where('tenant_id', '=', params.user.tenantId)
          .where('id', '=', params.ruleId)
          .where('deleted_at', 'is', null)
          .executeTakeFirst();
        return row ? toDlpRuleResourceSnapshot(row) : undefined;
      });
    },
    refreshPrincipal: async () =>
      loadPrincipalSubject(db, params.user.tenantId, params.user.id),
    commit: async (command) => {
      await params.hooks?.onBeforeFinalCheck?.();
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        // Lock `users` -> `tenants` (both FOR NO KEY UPDATE) to match scim-repository.ts
        // and auth-session-repository.ts while staying compatible with FK KEY SHARE locks
        // and still serializing permission_epoch / authz_epoch updates.
        const userRow = await tx
          .selectFrom('users')
          .select(['id', 'status', 'permission_epoch'])
          .where('tenant_id', '=', params.user.tenantId)
          .where('id', '=', params.user.id)
          .forNoKeyUpdate()
          .executeTakeFirst();

        const tenantRow = await tx
          .selectFrom('tenants')
          .select(['id', 'authz_epoch'])
          .where('id', '=', params.user.tenantId)
          .forNoKeyUpdate()
          .executeTakeFirst();

        const ruleRow = await tx
          .selectFrom('dlp_rules')
          .selectAll()
          .where('tenant_id', '=', params.user.tenantId)
          .where('id', '=', params.ruleId)
          .where('deleted_at', 'is', null)
          .forUpdate()
          .executeTakeFirst();

        if (!tenantRow || !userRow || !ruleRow || userRow.status !== 'active') {
          return { status: 'rejected' } as const;
        }

        const latestEpoch = formatAccessEpoch(
          tenantRow.authz_epoch,
          userRow.permission_epoch
        );
        if (latestEpoch !== command.accessEpoch) {
          return { status: 'rejected' } as const;
        }
        if (params.requireExpectedVersion && params.expectedVersion === undefined) {
          versionRequiredError = new GovernanceExpectedVersionRequiredError();
          return { status: 'rejected' } as const;
        }
        if (
          params.expectedVersion !== undefined &&
          String(ruleRow.version) !== params.expectedVersion
        ) {
          versionConflictError = new GovernanceVersionConflictError(
            `DLP rule version conflict: expected v${params.expectedVersion}, current is v${ruleRow.version}`,
            String(ruleRow.version)
          );
          return { status: 'rejected' } as const;
        }
        if (String(ruleRow.version) !== command.target.version) {
          return { status: 'rejected' } as const;
        }

        const changes = command.changes;
        if (Object.keys(changes).length === 0) {
          return { status: 'rejected' } as const;
        }
        if (
          changes.name !== undefined &&
          (typeof changes.name !== 'string' ||
            changes.name.trim().length === 0 ||
            changes.name.length > 128)
        ) {
          return { status: 'rejected' } as const;
        }
        if (changes.pattern !== undefined) {
          // Enforce protocol length bounds only here; authoritative regex syntax
          // validation (inline flags, named captures, escaped backslashes, lookarounds,
          // backreferences) runs in the Rust `regex::RegexBuilder` DLP engine.
          if (
            typeof changes.pattern !== 'string' ||
            changes.pattern.trim().length === 0 ||
            changes.pattern.length > 120
          ) {
            return { status: 'rejected' } as const;
          }
        }
        if (
          changes.action !== undefined &&
          changes.action !== 'alert' &&
          changes.action !== 'quarantine' &&
          changes.action !== 'block'
        ) {
          return { status: 'rejected' } as const;
        }
        if (
          changes.severity !== undefined &&
          changes.severity !== 'low' &&
          changes.severity !== 'medium' &&
          changes.severity !== 'high'
        ) {
          return { status: 'rejected' } as const;
        }

        const nextValues: Record<string, unknown> = {
          updated_at: new Date(),
          version: sql<string>`version + 1`,
        };
        if (typeof changes.name === 'string') nextValues.name = changes.name;
        if (typeof changes.pattern === 'string') nextValues.pattern = changes.pattern;
        if (
          changes.action === 'alert' ||
          changes.action === 'quarantine' ||
          changes.action === 'block'
        ) {
          nextValues.action = changes.action;
        }
        if (
          changes.severity === 'low' ||
          changes.severity === 'medium' ||
          changes.severity === 'high'
        ) {
          nextValues.severity = changes.severity;
        }
        if (typeof changes.enabled === 'boolean') {
          nextValues.enabled = changes.enabled;
        }

        const updated = await tx
          .updateTable('dlp_rules')
          .set(nextValues)
          .where('tenant_id', '=', params.user.tenantId)
          .where('id', '=', params.ruleId)
          .returningAll()
          .executeTakeFirstOrThrow();

        const nextTenantEpoch = await bumpTenantAuthzEpoch(tx, params.user.tenantId);
        committedAccessEpoch = formatAccessEpoch(nextTenantEpoch, userRow.permission_epoch);

        const operationId = crypto.randomUUID();
        const changedFields = Object.keys(changes).sort();
        const scopeSnapshot: AuditScopeSnapshot = {
          tenantId: params.user.tenantId,
          targetType: 'dlp_rule',
          targetId: params.ruleId,
          capturedAt: new Date().toISOString(),
        };
        await recordAuditLog(tx, {
          tenantId: params.user.tenantId,
          operationId,
          actorId: params.user.id,
          actorEmail: params.user.email,
          action: 'governance.dlp_rule.update',
          targetType: 'dlp_rule',
          targetId: params.ruleId,
          status: 'allowed',
          scopeSnapshot,
          correlationId: params.correlationId ?? null,
          metadata: {
            changedFields,
            previousVersion: String(ruleRow.version),
            newVersion: String(updated.version),
          },
        });
        try {
          await enqueueOutboxEvent(
            tx,
            {
              tenantId: params.user.tenantId,
              operationId,
              eventType: 'governance.dlp_rule.update',
              sink: 'retraced',
              scopeSnapshot,
              payload: {
                targetType: 'dlp_rule',
                targetId: params.ruleId,
                actorId: params.user.id,
                changedFields,
                version: String(updated.version),
              },
            },
            params.boss,
            { capacityPolicy: params.auditCapacityPolicy }
          );
        } catch (err) {
          if (err instanceof AuditCapacityExceededError) {
            capacityError = err;
          }
          throw err;
        }

        return {
          status: 'committed' as const,
          after: toLoadedDlpRule(updated),
        };
      });
    },
    respond: {
      protection: bundle.dlpRuleReadProtection,
      finalCheck: async (ctx) => {
        return withTenantTransaction(db, params.user.tenantId, async (tx) => {
          const state = await tx
            .selectFrom('users as u')
            .innerJoin('tenants as t', 't.id', 'u.tenant_id')
            .select(['u.status', 'u.permission_epoch', 't.authz_epoch'])
            .where('u.tenant_id', '=', params.user.tenantId)
            .where('u.id', '=', params.user.id)
            .executeTakeFirst();
          if (!state || state.status !== 'active') return false;

          const rule = await tx
            .selectFrom('dlp_rules')
            .select(['version', 'deleted_at'])
            .where('tenant_id', '=', params.user.tenantId)
            .where('id', '=', params.ruleId)
            .executeTakeFirst();
          if (!rule || rule.deleted_at !== null) return false;

          const latestEpoch = formatAccessEpoch(
            state.authz_epoch,
            state.permission_epoch
          );
          if (latestEpoch !== (committedAccessEpoch ?? ctx.accessEpoch)) return 'stale';
          if (String(rule.version) !== ctx.resourceVersion) return 'stale';
          return true;
        });
      },
    },
  });
  if (capacityError) {
    throw capacityError;
  }
  if (versionRequiredError) {
    throw versionRequiredError;
  }
  if (versionConflictError) {
    throw versionConflictError;
  }
  if (result.status === 'refused') {
    const handled = await auditGovernanceFieldWriteRefusal(db, {
      user: params.user,
      action: 'governance.dlp_rule.field_write_denied',
      targetType: 'dlp_rule',
      targetId: params.ruleId,
      input: params.input,
      writableKeys: DLP_RULE_WRITABLE_KEYS,
      reasonCode: result.reasonCode,
      correlationId: params.correlationId,
      onAuditFailure: params.onAuditFailure,
    });
    if (handled) params.onAuditHandled?.();
  }
  return result;
}

export type FileGovernanceReadResult =
  | { status: 'not_found' }
  | { status: 'acl_denied'; reason: string; auditRecorded?: true }
  | { status: 'accesskit'; enforcement: ReadEnforcement };

/**
 * AND Composition (ADR-0003):
 * 1) Files hierarchical Closure Table + 8-role capability check (`resolveTargetAccess`)
 * 2) AccessKit `enforceRead` (mandatory denies + bound projection + `finalCheck` epoch/ACL recheck)
 * Both gates MUST allow before sealed bytes are delivered.
 */
export async function enforceFileGovernanceRead(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    fileId: string;
    callerExpectedEpoch?: string;
    correlationId?: string;
    onAuditFailure?: () => void;
    signal?: AbortSignal;
    hooks?: GovernanceSubjectHook;
  }
): Promise<FileGovernanceReadResult> {
  const preAcl = await withTenantTransaction(db, params.user.tenantId, async (tx) => {
    const access = await resolveTargetAccess(
      tx,
      params.user,
      'file',
      params.fileId
    );
    if (!access || !access.exists || access.deletedAt !== null || access.uploadState !== 'active') {
      return { kind: 'not_found' as const };
    }
    if (access.accessMode !== 'full' || !can(access.capabilities, 'item.preview')) {
      return { kind: 'acl_denied' as const };
    }
    return { kind: 'allowed' as const };
  });

  if (preAcl.kind === 'not_found') {
    return { status: 'not_found' };
  }
  if (preAcl.kind === 'acl_denied') {
    try {
      await withTenantTransaction(db, params.user.tenantId, (tx) =>
        recordAuditLog(tx, {
          tenantId: params.user.tenantId,
          actorId: params.user.id,
          actorEmail: params.user.email,
          action: 'file.governance.read',
          targetType: 'file',
          targetId: params.fileId,
          status: 'blocked',
          correlationId: params.correlationId ?? null,
          metadata: { reason: 'FILES_CLOSURE_ACL_DENIED' },
        })
      );
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      params.onAuditFailure?.();
    }
    return {
      status: 'acl_denied',
      reason: 'Files Closure ACL denied metadata access',
      auditRecorded: true,
    };
  }

  const bundle = compileTenantAccessKitBundle(params.user.tenantId);
  const subject = await loadPrincipalSubject(db, params.user.tenantId, params.user.id);
  if (!subject) {
    return {
      status: 'accesskit',
      enforcement: makePreFlightReadRefusal('INACTIVE', false),
    };
  }
  if (
    params.callerExpectedEpoch !== undefined &&
    params.callerExpectedEpoch !== subject.expectedAccessEpoch
  ) {
    return {
      status: 'accesskit',
      enforcement: makePreFlightReadRefusal('STALE_CONTEXT', true),
    };
  }
  const principal = subject.principal;
  const expectedEpoch = params.callerExpectedEpoch ?? subject.expectedAccessEpoch;

  const enforcement = await enforceRead({
    compiled: bundle.compiled,
    protection: bundle.fileGovernanceReadProtection,
    resourceId: params.fileId,
    principal,
    expectedAccessEpoch: expectedEpoch,
    signal: params.signal,
    load: async () => {
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const access = await resolveTargetAccess(
          tx,
          params.user,
          'file',
          params.fileId
        );
        if (
          !access ||
          !access.exists ||
          access.deletedAt !== null ||
          access.uploadState !== 'active' ||
          access.accessMode !== 'full' ||
          !can(access.capabilities, 'item.preview') ||
          !access.effectiveRole
        ) {
          return undefined;
        }
        const fileRow = await tx
          .selectFrom('files')
          .select([
            'id',
            'tenant_id',
            'folder_id',
            'name',
            'classification',
            'size_bytes',
            'upload_state',
            'version',
            'deleted_at',
          ])
          .where('tenant_id', '=', params.user.tenantId)
          .where('id', '=', params.fileId)
          .where('upload_state', '=', 'active')
          .where('deleted_at', 'is', null)
          .executeTakeFirst();
        if (!fileRow) return undefined;

        const sizeNum = Number.parseInt(fileRow.size_bytes, 10);
        const verNum = Number.parseInt(fileRow.version, 10);
        return {
          resource: {
            type: 'file_governance_record',
            id: fileRow.id,
            tenantId: fileRow.tenant_id,
            version: String(fileRow.version),
            attributes: {
              classification: fileRow.classification,
              uploadState: fileRow.upload_state,
            },
          },
          values: {
            id: fileRow.id,
            folderId: fileRow.folder_id ?? '',
            name: fileRow.name,
            classification: fileRow.classification,
            sizeBytes: Number.isSafeInteger(sizeNum) ? sizeNum : 0,
            uploadState: fileRow.upload_state,
            effectiveRole: access.effectiveRole,
            version: Number.isSafeInteger(verNum) ? verNum : 1,
          },
        } satisfies LoadedResource;
      });
    },
    refreshPrincipal: async () =>
      loadPrincipalSubject(db, params.user.tenantId, params.user.id),
    finalCheck: async (ctx) => {
      await params.hooks?.onBeforeFinalCheck?.();
      return withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const state = await tx
          .selectFrom('users as u')
          .innerJoin('tenants as t', 't.id', 'u.tenant_id')
          .select(['u.status', 'u.permission_epoch', 't.authz_epoch'])
          .where('u.tenant_id', '=', params.user.tenantId)
          .where('u.id', '=', params.user.id)
          .executeTakeFirst();
        if (!state || state.status !== 'active') return false;

        const access = await resolveTargetAccess(
          tx,
          params.user,
          'file',
          params.fileId
        );
        if (
          !access ||
          !access.exists ||
          access.deletedAt !== null ||
          access.uploadState !== 'active' ||
          access.accessMode !== 'full' ||
          !can(access.capabilities, 'item.preview')
        ) {
          return false;
        }

        const fileRow = await tx
          .selectFrom('files')
          .select(['folder_id', 'version', 'deleted_at', 'upload_state'])
          .where('tenant_id', '=', params.user.tenantId)
          .where('id', '=', params.fileId)
          .executeTakeFirst();
        if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
          return false;
        }
        if (params.user.apiToken) {
          const liveToken = await verifyApiTokenLiveInTx(tx, {
            tenantId: params.user.tenantId,
            tokenId: params.user.apiToken.id,
            userId: params.user.id,
            requiredScope: 'files:metadata:read',
            folderId: fileRow.folder_id,
            lockMode: 'share',
          });
          if (!liveToken.ok) return false;
        }

        const latestEpoch = formatAccessEpoch(
          state.authz_epoch,
          state.permission_epoch
        );
        if (latestEpoch !== ctx.accessEpoch) return 'stale';
        if (String(fileRow.version) !== ctx.resourceVersion) return 'stale';
        return true;
      });
    },
  });

  return { status: 'accesskit', enforcement };
}

// ---------------------------------------------------------------------------
// External Share Expiry Policy (`C-03b` / Issue #46)
// Relaxation reasons are stored ONLY in `tenant_policy_change_history` and
// MUST NEVER be copied into `audit_logs` or `outbox_events`.
// ---------------------------------------------------------------------------

export interface ExternalShareExpiryPolicyHistoryItem {
  id: string;
  operationId: string;
  actorId: string;
  actorEmail: string | null;
  policyField: string;
  previousMode: ExternalShareExpiryMode;
  newMode: ExternalShareExpiryMode;
  previousMaxDays: number | null;
  newMaxDays: number | null;
  reason: string | null;
  affectedShareCount: number;
  createdAt: string;
}

export interface ExternalShareExpiryPolicyDto {
  tenantId: string;
  mode: ExternalShareExpiryMode;
  maxDays: number | null;
  version: string;
  updatedBy: string | null;
  updatedAt: string;
  recentHistory: ExternalShareExpiryPolicyHistoryItem[];
}

export interface ExternalShareImpactItem {
  shareType: 'permission' | 'share_grant';
  id: string;
  targetType: 'folder' | 'file';
  targetId: string;
  targetName: string;
  granteeLabel: string;
  role: string;
  expiresAt: string | null;
}

export interface ActiveExternalShareGrantItem {
  id: string;
  fileId: string;
  fileName: string;
  scope: 'external_partner';
  granteeLabel: string;
  grantedBy: string;
  grantedByName: string;
  expiresAt: string | null;
  createdAt: string;
}

export interface ActiveExternalShareGrantsListDto {
  totalCount: number;
  items: ActiveExternalShareGrantItem[];
  hasMore: boolean;
  nextCursor: string | null;
}

interface ActiveShareGrantPaginationCursor {
  op: 'admin_external_share_grants';
  tenantId: string;
  actorId: string;
  accessEpoch: string;
  order: 'created_at_desc_id_desc';
  createdAt: string;
  id: string;
  expiresAtMs: number;
}

const ACTIVE_SHARE_GRANT_CURSOR_TTL_MS = 15 * 60 * 1000;
const STRICT_UTC_ISO_MICROS_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?Z$/;

function isValidStrictUtcIsoTimestamp(value: string): boolean {
  const m = STRICT_UTC_ISO_MICROS_RE.exec(value);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
    return false;
  }
  const probe = new Date(Date.UTC(year, month - 1, day, 0, 0, 0));
  return (
    probe.getUTCFullYear() === year &&
    probe.getUTCMonth() === month - 1 &&
    probe.getUTCDate() === day
  );
}

function sanitizeGrantorDisplayName(displayName: string | null, fallbackId: string): string {
  const trimmed = displayName?.trim() ?? '';
  if (!trimmed || trimmed.includes('@')) {
    return `メンバー (${fallbackId.slice(0, 8)})`;
  }
  return trimmed;
}

function encodeActiveShareGrantCursor(cursor: ActiveShareGrantPaginationCursor): string {
  const payloadB64 = Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url');
  return `${payloadB64}.${signOpaqueCursorPayload(payloadB64)}`;
}

function decodeActiveShareGrantCursor(raw: string): ActiveShareGrantPaginationCursor | null {
  if (!raw || raw.length > 1088) return null;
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
    const parsed = JSON.parse(
      Buffer.from(payloadB64, 'base64url').toString('utf8')
    ) as Partial<ActiveShareGrantPaginationCursor>;
    if (
      parsed.op !== 'admin_external_share_grants' ||
      typeof parsed.tenantId !== 'string' ||
      parsed.tenantId.length === 0 ||
      parsed.tenantId.length > 128 ||
      typeof parsed.actorId !== 'string' ||
      parsed.actorId.length === 0 ||
      parsed.actorId.length > 128 ||
      typeof parsed.accessEpoch !== 'string' ||
      parsed.accessEpoch.length === 0 ||
      parsed.accessEpoch.length > 128 ||
      parsed.order !== 'created_at_desc_id_desc' ||
      typeof parsed.createdAt !== 'string' ||
      !isValidStrictUtcIsoTimestamp(parsed.createdAt) ||
      typeof parsed.id !== 'string' ||
      parsed.id.length === 0 ||
      parsed.id.length > 128 ||
      typeof parsed.expiresAtMs !== 'number' ||
      !Number.isSafeInteger(parsed.expiresAtMs)
    ) {
      return null;
    }
    return {
      op: parsed.op,
      tenantId: parsed.tenantId,
      actorId: parsed.actorId,
      accessEpoch: parsed.accessEpoch,
      order: parsed.order,
      createdAt: parsed.createdAt,
      id: parsed.id,
      expiresAtMs: parsed.expiresAtMs,
    };
  } catch {
    return null;
  }
}

interface PreviewPaginationCursor {
  shareType: 'permission' | 'share_grant';
  createdAt: string;
  id: string;
  impactDigest: string;
  inventoryDigest: string;
  policyVersion: string;
  mode: ExternalShareExpiryMode;
  maxDays: number | null;
}

const DEFAULT_PREVIEW_PAGE_LIMIT = 100;
const MAX_PREVIEW_PAGE_LIMIT = 200;
const IMPACT_DIGEST_HEX_RE = /^[0-9a-f]{64}$/;
const NUMERIC_VERSION_RE = /^[0-9]+$/;
const SYNC_CHANGE_INSERT_CHUNK_SIZE = 500;

function encodePreviewCursor(cursor: PreviewPaginationCursor): string {
  return Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url');
}

function decodePreviewCursor(raw: string): PreviewPaginationCursor | null {
  if (!raw || raw.length > 1280) return null;
  try {
    const parsed = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8')) as Partial<PreviewPaginationCursor>;
    if (
      (parsed.shareType !== 'permission' && parsed.shareType !== 'share_grant') ||
      typeof parsed.createdAt !== 'string' ||
      !Number.isFinite(Date.parse(parsed.createdAt)) ||
      typeof parsed.id !== 'string' ||
      parsed.id.length === 0 ||
      parsed.id.length > 128 ||
      typeof parsed.impactDigest !== 'string' ||
      !IMPACT_DIGEST_HEX_RE.test(parsed.impactDigest) ||
      typeof parsed.inventoryDigest !== 'string' ||
      !IMPACT_DIGEST_HEX_RE.test(parsed.inventoryDigest) ||
      typeof parsed.policyVersion !== 'string' ||
      !NUMERIC_VERSION_RE.test(parsed.policyVersion) ||
      (parsed.mode !== 'required' && parsed.mode !== 'optional' && parsed.mode !== 'disabled') ||
      !(
        parsed.maxDays === null ||
        (typeof parsed.maxDays === 'number' &&
          Number.isSafeInteger(parsed.maxDays) &&
          parsed.maxDays >= 1 &&
          parsed.maxDays <= 3650)
      ) ||
      (parsed.mode === 'disabled' && parsed.maxDays !== null)
    ) {
      return null;
    }
    return {
      shareType: parsed.shareType,
      createdAt: parsed.createdAt,
      id: parsed.id,
      impactDigest: parsed.impactDigest,
      inventoryDigest: parsed.inventoryDigest,
      policyVersion: parsed.policyVersion,
      mode: parsed.mode,
      maxDays: parsed.maxDays,
    };
  } catch {
    return null;
  }
}

async function computeExternalShareImpactSnapshotInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  params: {
    policyVersion: string;
    proposedPolicy: ExternalShareExpiryPolicy;
    cutoff: Date | null;
    includeInventoryDigest?: boolean;
  }
) {
  const needsNoExpiryScan = params.proposedPolicy.mode === 'required';
  const scanNoExpiryForInventory = needsNoExpiryScan || Boolean(params.includeInventoryDigest);
  const noExpiryPermRows = scanNoExpiryForInventory
    ? (
        await sql<{ id: string; version: string }>`
          SELECT p.id, p.version::text AS version
            FROM permissions p
           WHERE ${externalPermissionWhereSql(tenantId, 'p')}
             AND p.expires_at IS NULL
           ORDER BY p.id ASC
        `.execute(tx)
      ).rows
    : [];
  const noExpiryGrantRows = scanNoExpiryForInventory
    ? (
        await sql<{ id: string }>`
          SELECT sg.id
            FROM file_share_grants sg
           WHERE sg.tenant_id = ${tenantId}
             AND sg.scope = 'external_partner'
             AND sg.revoked_at IS NULL
             AND sg.expires_at IS NULL
           ORDER BY sg.id ASC
        `.execute(tx)
      ).rows
    : [];

  const exceedingPermRows = params.cutoff
    ? (
        await sql<{ id: string; version: string; expires_at: Date }>`
          SELECT p.id, p.version::text AS version, p.expires_at
            FROM permissions p
           WHERE ${externalPermissionWhereSql(tenantId, 'p')}
             AND p.expires_at IS NOT NULL
             AND p.expires_at > ${params.cutoff}
           ORDER BY p.id ASC
        `.execute(tx)
      ).rows
    : [];
  const exceedingGrantRows = params.cutoff
    ? (
        await sql<{ id: string; expires_at: Date }>`
          SELECT sg.id, sg.expires_at
            FROM file_share_grants sg
           WHERE sg.tenant_id = ${tenantId}
             AND sg.scope = 'external_partner'
             AND sg.revoked_at IS NULL
             AND sg.expires_at IS NOT NULL
             AND sg.expires_at > ${params.cutoff}
           ORDER BY sg.id ASC
        `.execute(tx)
      ).rows
    : [];

  // impactDigest binds ONLY the apply-affected set (no-expiry rows contribute only under `required`).
  const digestPayload = {
    policyVersion: params.policyVersion,
    mode: params.proposedPolicy.mode,
    maxDays: params.proposedPolicy.maxDays,
    noExpiryPerms: needsNoExpiryScan ? noExpiryPermRows.map((r) => [r.id, r.version]) : [],
    noExpiryGrants: needsNoExpiryScan ? noExpiryGrantRows.map((r) => r.id) : [],
    exceedingPerms: exceedingPermRows.map((r) => [
      r.id,
      r.version,
      new Date(r.expires_at).toISOString(),
    ]),
    exceedingGrants: exceedingGrantRows.map((r) => [
      r.id,
      new Date(r.expires_at).toISOString(),
    ]),
  };
  const impactDigest = crypto
    .createHash('sha256')
    .update(JSON.stringify(digestPayload), 'utf8')
    .digest('hex');

  // R3-P2-01: inventoryDigest binds ALL non-expiring inventory displayed by preview across all 3 modes.
  const inventoryDigest = crypto
    .createHash('sha256')
    .update(
      JSON.stringify({
        policyVersion: params.policyVersion,
        noExpiryPerms: noExpiryPermRows.map((r) => [r.id, r.version]),
        noExpiryGrants: noExpiryGrantRows.map((r) => r.id),
      }),
      'utf8'
    )
    .digest('hex');

  return {
    impactDigest,
    inventoryDigest,
    affectedNoExpiryPermissionsCount: noExpiryPermRows.length,
    affectedNoExpiryShareGrantsCount: noExpiryGrantRows.length,
    affectedExceedingPermissionsCount: exceedingPermRows.length,
    affectedExceedingShareGrantsCount: exceedingGrantRows.length,
    totalNoExpiryCount: noExpiryPermRows.length + noExpiryGrantRows.length,
    totalExceedingCount: exceedingPermRows.length + exceedingGrantRows.length,
  };
}

function externalPermissionWhereSql(tenantId: string, alias = 'p') {
  const p = sql.raw(alias);
  return sql<boolean>`(
    ${p}.tenant_id = ${tenantId}
    AND (
      (
        ${p}.grantee_type = 'user'
        AND EXISTS (
          SELECT 1
            FROM users gu
           WHERE gu.tenant_id = ${p}.tenant_id
             AND gu.id = ${p}.grantee_id
             AND gu.user_type = 'guest'
        )
      )
      OR (
        ${p}.grantee_type = 'group'
        AND EXISTS (
          SELECT 1
            FROM group_members gm
            JOIN users gu
              ON gu.tenant_id = gm.tenant_id
             AND gu.id = gm.user_id
           WHERE gm.tenant_id = ${p}.tenant_id
             AND gm.group_id = ${p}.grantee_id
             AND gu.user_type = 'guest'
        )
      )
    )
  )`;
}

function assertPreFlightAllowed(
  preFlight:
    | { allowed: true; subject: Subject }
    | { allowed: false; reasonCode: RefusalReasonCode; staleRetry: boolean },
  forbiddenMessage: string
): Subject {
  if (preFlight.allowed) {
    return preFlight.subject;
  }
  if (preFlight.reasonCode === 'STALE_CONTEXT') {
    throw new OltpDomainError(
      'STALE_ACCESS_EPOCH',
      409,
      'Caller access epoch is stale; reload policy before retrying'
    );
  }
  throw new OltpDomainError('FORBIDDEN', 403, forbiddenMessage);
}

export async function getExternalShareExpiryPolicy(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    callerExpectedEpoch?: string;
    onAfterPolicyRead?: () => Promise<void> | void;
  }
): Promise<ExternalShareExpiryPolicyDto> {
  if (params.user.apiToken) {
    throw new OltpDomainError('FORBIDDEN', 403, 'API tokens cannot access external share expiry policy');
  }
  const bundle = compileTenantAccessKitBundle(params.user.tenantId);
  const preFlight = await authorizeGovernancePreFlight(db, bundle, {
    user: params.user,
    resourceType: 'external_share_expiry_policy',
    resourceId: params.user.tenantId,
    action: 'external_share_expiry_policy_read',
    minimalAttributes: { locked: false },
    callerExpectedEpoch: params.callerExpectedEpoch,
  });
  const activeSubject = assertPreFlightAllowed(
    preFlight,
    'Only tenant admins can view external share expiry policy'
  );

  const readRes = await enforceRead({
    compiled: bundle.compiled,
    protection: bundle.externalShareExpiryPolicyReadProtection,
    resourceId: params.user.tenantId,
    principal: activeSubject.principal,
    expectedAccessEpoch: params.callerExpectedEpoch ?? activeSubject.expectedAccessEpoch,
    load: async () =>
      withTenantTransaction(
        db,
        params.user.tenantId,
        async (tx) => {
          const policyRow = await tx
            .selectFrom('tenant_policies')
            .select([
              'tenant_id',
              'external_share_expiry_mode',
              'external_share_max_expiry_days',
              'version',
              'updated_by',
              'updated_at',
            ])
            .where('tenant_id', '=', params.user.tenantId)
            .executeTakeFirst();
          if (!policyRow) return undefined;

          await params.onAfterPolicyRead?.();

          const historyRows = await tx
            .selectFrom('tenant_policy_change_history')
            .select([
              'id',
              'operation_id',
              'actor_id',
              'actor_email',
              'policy_field',
              'previous_mode',
              'new_mode',
              'previous_max_days',
              'new_max_days',
              'reason',
              'affected_share_count',
              'created_at',
            ])
            .where('tenant_id', '=', params.user.tenantId)
            .orderBy('created_at', 'desc')
            .orderBy('id', 'desc')
            .limit(20)
            .execute();

          const recentHistory = historyRows.map((h) => ({
            id: h.id,
            operationId: h.operation_id,
            actorId: h.actor_id,
            actorEmail: h.actor_email,
            policyField: h.policy_field,
            previousMode: h.previous_mode,
            newMode: h.new_mode,
            previousMaxDays: h.previous_max_days,
            newMaxDays: h.new_max_days,
            reason: h.reason,
            affectedShareCount: Number(h.affected_share_count),
            createdAt: new Date(h.created_at).toISOString(),
          }));

          const versionStr = String(policyRow.version);
          const resource: ResourceSnapshot = {
            type: 'external_share_expiry_policy',
            id: policyRow.tenant_id,
            tenantId: policyRow.tenant_id,
            version: versionStr,
            attributes: { locked: false },
          };
          return {
            resource,
            values: {
              tenantId: policyRow.tenant_id,
              mode: policyRow.external_share_expiry_mode,
              ...(policyRow.external_share_max_expiry_days !== null
                ? { maxDays: policyRow.external_share_max_expiry_days }
                : {}),
              version: versionStr,
              updatedBy: policyRow.updated_by ?? '',
              updatedAt: new Date(policyRow.updated_at).toISOString(),
              recentHistoryJson: JSON.stringify(recentHistory),
            },
          } satisfies LoadedResource;
        },
        { isolationLevel: 'repeatable read' }
      ),
    refreshPrincipal: async () =>
      loadPrincipalSubject(db, params.user.tenantId, params.user.id),
    finalCheck: async (ctx) =>
      withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const state = await tx
          .selectFrom('users as u')
          .innerJoin('tenants as t', 't.id', 'u.tenant_id')
          .innerJoin('tenant_policies as tp', 'tp.tenant_id', 't.id')
          .select([
            'u.status',
            'u.permission_epoch',
            't.authz_epoch',
            'tp.version as policy_version',
          ])
          .where('u.tenant_id', '=', params.user.tenantId)
          .where('u.id', '=', params.user.id)
          .executeTakeFirst();

        if (!state || state.status !== 'active') return false;
        const latestEpoch = formatAccessEpoch(state.authz_epoch, state.permission_epoch);
        if (latestEpoch !== ctx.accessEpoch) return 'stale';
        if (String(state.policy_version) !== ctx.resourceVersion) return 'stale';
        return true;
      }),
  });

  if (readRes.status !== 'deliver') {
    if (readRes.reasonCode === 'NOT_FOUND') {
      throw new OltpDomainError(
        'EXTERNAL_SHARE_POLICY_UNAVAILABLE',
        503,
        'Tenant external share expiry policy is unavailable'
      );
    }
    if (readRes.reasonCode === 'STALE_CONTEXT') {
      throw new OltpDomainError(
        'STALE_ACCESS_EPOCH',
        409,
        'External share expiry policy changed concurrently; please retry'
      );
    }
    if (readRes.reasonCode === 'LIMIT_EXCEEDED') {
      throw new OltpDomainError(
        'RESPONSE_LIMIT_EXCEEDED',
        500,
        'External share expiry policy response exceeded the projection limit'
      );
    }
    throw new OltpDomainError('FORBIDDEN', 403, 'Only tenant admins can view external share expiry policy');
  }

  const projected = JSON.parse(
    Buffer.from(readRes.response.copyBytes()).toString('utf8')
  ) as {
    tenantId: string;
    mode: ExternalShareExpiryMode;
    maxDays?: number;
    version: string;
    updatedBy: string;
    updatedAt: string;
    recentHistoryJson: string;
  };
  return {
    tenantId: projected.tenantId,
    mode: projected.mode,
    maxDays: typeof projected.maxDays === 'number' ? projected.maxDays : null,
    version: projected.version,
    updatedBy: projected.updatedBy || null,
    updatedAt: projected.updatedAt,
    recentHistory: JSON.parse(projected.recentHistoryJson) as ExternalShareExpiryPolicyDto['recentHistory'],
  };
}

export async function previewExternalShareExpiryPolicyChange(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    callerExpectedEpoch?: string;
    mode: ExternalShareExpiryMode;
    maxDays: number | null;
    limit?: number;
    cursor?: string;
    now?: Date;
    onAfterInventoryRead?: () => Promise<void> | void;
  }
) {
  if (params.user.apiToken) {
    throw new OltpDomainError('FORBIDDEN', 403, 'API tokens cannot preview external share expiry policy changes');
  }
  const parsedMaxDays = parseExternalShareMaxExpiryDays(params.maxDays);
  if (!parsedMaxDays.ok) {
    throw new OltpDomainError(parsedMaxDays.code, 400, parsedMaxDays.message);
  }
  const pageLimit = params.limit ?? DEFAULT_PREVIEW_PAGE_LIMIT;
  if (
    !Number.isSafeInteger(pageLimit) ||
    pageLimit < 1 ||
    pageLimit > MAX_PREVIEW_PAGE_LIMIT
  ) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      `limit must be an integer between 1 and ${MAX_PREVIEW_PAGE_LIMIT}`
    );
  }
  let parsedCursor: PreviewPaginationCursor | null = null;
  if (params.cursor !== undefined && params.cursor !== null && params.cursor !== '') {
    parsedCursor = decodePreviewCursor(params.cursor);
    if (!parsedCursor) {
      throw new OltpDomainError('INVALID_REQUEST', 400, 'Invalid preview cursor');
    }
  }

  const bundle = compileTenantAccessKitBundle(params.user.tenantId);
  const preFlight = await authorizeGovernancePreFlight(db, bundle, {
    user: params.user,
    resourceType: 'external_share_expiry_policy',
    resourceId: params.user.tenantId,
    action: 'external_share_expiry_policy_read',
    minimalAttributes: { locked: false },
    callerExpectedEpoch: params.callerExpectedEpoch,
  });
  const activeSubject = assertPreFlightAllowed(
    preFlight,
    'Only tenant admins can preview external share expiry policy changes'
  );
  const expectedEpoch = params.callerExpectedEpoch ?? activeSubject.expectedAccessEpoch;

  const previewResult = await withTenantTransaction(
    db,
    params.user.tenantId,
    async (tx) => {
      const now = params.now ?? (await readDbClockTimestampInTx(tx));
      const policyRow = await tx
        .selectFrom('tenant_policies')
        .select(['external_share_expiry_mode', 'external_share_max_expiry_days', 'version'])
        .where('tenant_id', '=', params.user.tenantId)
        .executeTakeFirst();
      if (!policyRow) {
        throw new OltpDomainError(
          'EXTERNAL_SHARE_POLICY_UNAVAILABLE',
          503,
          'Tenant external share expiry policy is unavailable'
        );
      }

      const prev: ExternalShareExpiryPolicy = {
        mode: policyRow.external_share_expiry_mode,
        maxDays: policyRow.external_share_max_expiry_days,
      };
      const next: ExternalShareExpiryPolicy = {
        mode: params.mode,
        maxDays: params.maxDays,
      };
      const transition = classifyPolicyTransition(prev, next);
      if (!transition.ok) {
        throw new OltpDomainError(transition.code, 400, transition.message);
      }

      const cutoff =
        transition.shortenedMaxDays && next.maxDays !== null
          ? computeMaxExpiryCutoff(now, next.maxDays)
          : null;

      // Counts and impactDigest are computed inside a single REPEATABLE READ snapshot.
      const allNoExpiryPermsCountRes = await sql<{ cnt: string }>`
        SELECT COUNT(*)::text AS cnt
          FROM permissions p
         WHERE ${externalPermissionWhereSql(params.user.tenantId, 'p')}
           AND p.expires_at IS NULL
      `.execute(tx);
      const affectedNoExpiryPermissionsCount = Number(allNoExpiryPermsCountRes.rows[0]?.cnt ?? 0);

      const allNoExpiryGrantsCountRes = await sql<{ cnt: string }>`
        SELECT COUNT(*)::text AS cnt
          FROM file_share_grants sg
         WHERE sg.tenant_id = ${params.user.tenantId}
           AND sg.scope = 'external_partner'
           AND sg.revoked_at IS NULL
           AND sg.expires_at IS NULL
      `.execute(tx);
      const affectedNoExpiryShareGrantsCount = Number(allNoExpiryGrantsCountRes.rows[0]?.cnt ?? 0);

      const impact = await computeExternalShareImpactSnapshotInTx(tx, params.user.tenantId, {
        policyVersion: String(policyRow.version),
        proposedPolicy: next,
        cutoff,
        includeInventoryDigest: true,
      });

      if (parsedCursor) {
        if (parsedCursor.mode !== next.mode || parsedCursor.maxDays !== next.maxDays) {
          throw new OltpDomainError(
            'INVALID_REQUEST',
            400,
            'Preview cursor does not match proposed policy parameters'
          );
        }
        if (
          parsedCursor.policyVersion !== String(policyRow.version) ||
          parsedCursor.impactDigest !== impact.impactDigest ||
          parsedCursor.inventoryDigest !== impact.inventoryDigest
        ) {
          throw new OltpDomainError(
            'IMPACT_CHANGED',
            409,
            'Affected external share inventory changed during pagination; please restart preview',
            {
              details: {
                currentVersion: String(policyRow.version),
                currentImpactDigest: impact.impactDigest,
              },
            }
          );
        }
      }

      const itemsWithMeta: Array<{
        item: ExternalShareImpactItem;
        createdAtIso: string;
      }> = [];

      if (!parsedCursor || parsedCursor.shareType === 'permission') {
        const permCursorSql =
          parsedCursor?.shareType === 'permission'
            ? sql`AND (p.created_at, p.id) > (${parsedCursor.createdAt}::timestamptz, ${parsedCursor.id})`
            : sql``;
        const permRows = (
          await sql<{
            id: string;
            target_type: 'folder' | 'file';
            target_id: string;
            target_name: string | null;
            grantee_label: string;
            role: string;
            created_at_iso: string;
          }>`
            SELECT p.id,
                   p.target_type,
                   p.target_id,
                   CASE WHEN p.target_type = 'folder' THEN f.name ELSE fl.name END AS target_name,
                   CASE WHEN p.grantee_type = 'user'
                     THEN COALESCE(u.display_name, u.email, p.grantee_id)
                     ELSE COALESCE(g.name, p.grantee_id)
                   END AS grantee_label,
                   p.role,
                   to_char(p.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at_iso
              FROM permissions p
              LEFT JOIN folders f
                ON p.target_type = 'folder'
               AND f.tenant_id = p.tenant_id
               AND f.id = p.target_id
              LEFT JOIN files fl
                ON p.target_type = 'file'
               AND fl.tenant_id = p.tenant_id
               AND fl.id = p.target_id
              LEFT JOIN users u
                ON p.grantee_type = 'user'
               AND u.tenant_id = p.tenant_id
               AND u.id = p.grantee_id
              LEFT JOIN groups g
                ON p.grantee_type = 'group'
               AND g.tenant_id = p.tenant_id
               AND g.id = p.grantee_id
             WHERE ${externalPermissionWhereSql(params.user.tenantId, 'p')}
               AND p.expires_at IS NULL
               ${permCursorSql}
             ORDER BY p.created_at ASC, p.id ASC
             LIMIT ${pageLimit + 1}
          `.execute(tx)
        ).rows;
        for (const r of permRows) {
          itemsWithMeta.push({
            item: {
              shareType: 'permission',
              id: r.id,
              targetType: r.target_type,
              targetId: r.target_id,
              targetName: r.target_name ?? r.target_id,
              granteeLabel: r.grantee_label,
              role: r.role,
              expiresAt: null,
            },
            createdAtIso: r.created_at_iso,
          });
        }
      }

      if (itemsWithMeta.length <= pageLimit) {
        const remainingForGrants = pageLimit - itemsWithMeta.length + 1;
        const grantCursorSql =
          parsedCursor?.shareType === 'share_grant'
            ? sql`AND (sg.created_at, sg.id) > (${parsedCursor.createdAt}::timestamptz, ${parsedCursor.id})`
            : sql``;
        const grantRows = (
          await sql<{
            id: string;
            file_id: string;
            file_name: string | null;
            created_at_iso: string;
          }>`
            SELECT sg.id,
                   sg.file_id,
                   fl.name AS file_name,
                   to_char(sg.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at_iso
              FROM file_share_grants sg
              LEFT JOIN files fl
                ON fl.tenant_id = sg.tenant_id
               AND fl.id = sg.file_id
             WHERE sg.tenant_id = ${params.user.tenantId}
               AND sg.scope = 'external_partner'
               AND sg.revoked_at IS NULL
               AND sg.expires_at IS NULL
               ${grantCursorSql}
             ORDER BY sg.created_at ASC, sg.id ASC
             LIMIT ${remainingForGrants}
          `.execute(tx)
        ).rows;
        for (const r of grantRows) {
          itemsWithMeta.push({
            item: {
              shareType: 'share_grant',
              id: r.id,
              targetType: 'file',
              targetId: r.file_id,
              targetName: r.file_name ?? r.file_id,
              granteeLabel: PUBLIC_LINK_GRANTEE_LABEL,
              role: 'external_partner',
              expiresAt: null,
            },
            createdAtIso: r.created_at_iso,
          });
        }
      }

      const hasMore = itemsWithMeta.length > pageLimit;
      const pageSlice = hasMore ? itemsWithMeta.slice(0, pageLimit) : itemsWithMeta;
      const last = pageSlice[pageSlice.length - 1];
      const nextCursor =
        hasMore && last
          ? encodePreviewCursor({
              shareType: last.item.shareType,
              createdAt: last.createdAtIso,
              id: last.item.id,
              impactDigest: impact.impactDigest,
              inventoryDigest: impact.inventoryDigest,
              policyVersion: String(policyRow.version),
              mode: next.mode,
              maxDays: next.maxDays,
            })
          : null;

      const totalNoExpiryCount =
        affectedNoExpiryPermissionsCount + affectedNoExpiryShareGrantsCount;
      const needsBackfill = next.mode === 'required' && totalNoExpiryCount > 0;
      const totalAffectedCount =
        (next.mode === 'required' ? totalNoExpiryCount : 0) +
        impact.affectedExceedingPermissionsCount +
        impact.affectedExceedingShareGrantsCount;

      return {
        currentPolicy: prev,
        proposedPolicy: next,
        currentVersion: String(policyRow.version),
        impactDigest: impact.impactDigest,
        requiresReason: transition.requiresReason,
        isTightening: transition.isTightening,
        isRelaxing: transition.isRelaxing,
        switchedToRequired: transition.switchedToRequired,
        shortenedMaxDays: transition.shortenedMaxDays,
        needsBackfill,
        cutoffExpiresAt: cutoff ? cutoff.toISOString() : null,
        affectedNoExpiryPermissionsCount,
        affectedNoExpiryShareGrantsCount,
        affectedExceedingPermissionsCount: impact.affectedExceedingPermissionsCount,
        affectedExceedingShareGrantsCount: impact.affectedExceedingShareGrantsCount,
        totalNoExpiryCount,
        totalAffectedCount,
        existingNoExpiryShares: pageSlice.map((entry) => entry.item),
        hasMore,
        nextCursor,
      };
    },
    { isolationLevel: 'repeatable read' }
  );

  await params.onAfterInventoryRead?.();

  // Final authorization and freshness check outside the REPEATABLE READ inventory snapshot.
  await withTenantTransaction(db, params.user.tenantId, async (tx) => {
    const state = await tx
      .selectFrom('users as u')
      .innerJoin('tenants as t', 't.id', 'u.tenant_id')
      .innerJoin('tenant_policies as tp', 'tp.tenant_id', 't.id')
      .select([
        'u.status',
        'u.user_type',
        'u.role',
        'u.permission_epoch',
        't.authz_epoch',
        'tp.version as policy_version',
      ])
      .where('u.tenant_id', '=', params.user.tenantId)
      .where('u.id', '=', params.user.id)
      .executeTakeFirst();

    if (
      !state ||
      state.status !== 'active' ||
      state.user_type === 'guest' ||
      (state.role !== 'sys_admin' && state.role !== 'sec_admin')
    ) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Only tenant admins can preview external share expiry policy changes'
      );
    }
    const latestEpoch = formatAccessEpoch(state.authz_epoch, state.permission_epoch);
    if (latestEpoch !== expectedEpoch) {
      throw new OltpDomainError(
        'STALE_ACCESS_EPOCH',
        409,
        'External share expiry policy or access context changed concurrently; please retry'
      );
    }
    if (String(state.policy_version) !== previewResult.currentVersion) {
      throw new OltpDomainError(
        'STALE_ACCESS_EPOCH',
        409,
        'External share expiry policy changed concurrently; please retry'
      );
    }
  });

  return previewResult;
}

export async function updateExternalShareExpiryPolicy(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    callerExpectedEpoch?: string;
    expectedVersion?: string;
    expectedImpactDigest?: string;
    mode: ExternalShareExpiryMode;
    maxDays: number | null;
    reason?: unknown;
    backfillExpiresAt?: Date | null;
    boss?: PgBoss;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    now?: Date;
    onAfterLocksAcquired?: () => Promise<void> | void;
  }
) {
  if (params.user.apiToken) {
    throw new OltpDomainError('FORBIDDEN', 403, 'API tokens cannot modify external share expiry policy');
  }
  const parsedMaxDays = parseExternalShareMaxExpiryDays(params.maxDays);
  if (!parsedMaxDays.ok) {
    throw new OltpDomainError(parsedMaxDays.code, 400, parsedMaxDays.message);
  }
  if (
    params.expectedImpactDigest !== undefined &&
    !IMPACT_DIGEST_HEX_RE.test(params.expectedImpactDigest)
  ) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'expectedImpactDigest must be a 64-character lowercase hex SHA-256 string'
    );
  }
  const bundle = compileTenantAccessKitBundle(params.user.tenantId);
  const preFlight = await authorizeGovernancePreFlight(db, bundle, {
    user: params.user,
    resourceType: 'external_share_expiry_policy',
    resourceId: params.user.tenantId,
    action: 'external_share_expiry_policy_update',
    minimalAttributes: { locked: false },
    callerExpectedEpoch: params.callerExpectedEpoch,
  });
  const activeSubject = assertPreFlightAllowed(
    preFlight,
    'Only sys_admin can update external share expiry policy'
  );

  if (
    params.reason !== undefined &&
    params.reason !== null &&
    typeof params.reason !== 'string'
  ) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'reason must be a string or null'
    );
  }
  const normalizedReason =
    typeof params.reason === 'string' ? params.reason : undefined;

  // R3-P2-04: route write validation & enforcement through AccessKit `enforceWrite`
  // while preserving our strict global lock ordering inside `commit`.
  const writeInput: Record<string, unknown> = {
    mode: params.mode,
    ...(params.maxDays !== null ? { maxDays: params.maxDays } : {}),
    ...(params.backfillExpiresAt ? { backfillExpiresAt: params.backfillExpiresAt.toISOString() } : {}),
    ...(normalizedReason !== undefined ? { reason: normalizedReason } : {}),
  };
  type UpdateExpiryResult = {
    changed: boolean;
    tenantId: string;
    mode: ExternalShareExpiryMode;
    maxDays: number | null;
    version: string;
    updatedBy: string | null;
    updatedAt: string;
    changeHistoryId: string | null;
    reasonRecorded: boolean;
    affectedShareCount: number;
    updatedPermissionRows: number;
    updatedShareGrantRows: number;
  };
  let capturedResult: UpdateExpiryResult | undefined;
  let capturedError: unknown;

  const writeRes = await enforceWrite({
    compiled: bundle.compiled,
    resourceType: 'external_share_expiry_policy',
    action: 'external_share_expiry_policy_update',
    resourceId: params.user.tenantId,
    principal: activeSubject.principal,
    expectedAccessEpoch: params.callerExpectedEpoch ?? activeSubject.expectedAccessEpoch,
    input: writeInput,
    load: async () =>
      withTenantTransaction(db, params.user.tenantId, async (tx) => {
        const row = await tx
          .selectFrom('tenant_policies')
          .select(['tenant_id', 'version'])
          .where('tenant_id', '=', params.user.tenantId)
          .executeTakeFirst();
        if (!row) return undefined;
        return {
          type: 'external_share_expiry_policy',
          id: row.tenant_id,
          tenantId: row.tenant_id,
          version: String(row.version),
          attributes: { locked: false },
        } satisfies ResourceSnapshot;
      }),
    refreshPrincipal: async () =>
      loadPrincipalSubject(db, params.user.tenantId, params.user.id),
    commit: async (command) => {
      try {
        capturedResult = await withTenantTransaction(db, params.user.tenantId, async (tx) => {
          // Respect global lock order: oltp_folder_hierarchy -> users (sorted ASC) -> tenants -> tenant_policies.
          await lockTenantFolderHierarchy(tx, params.user.tenantId);

          const mayAffectNoExpiry = params.mode === 'required';
          const mayAffectClamping = params.maxDays !== null;
          const lockedUsersRes = await sql<{
            id: string;
            status: string;
            permission_epoch: string;
          }>`
            WITH locked AS MATERIALIZED (
              SELECT u.id, u.status, u.permission_epoch
                FROM users u
               WHERE u.tenant_id = ${params.user.tenantId}
                 AND (
                   u.id = ${params.user.id}
                   OR (
                     (${mayAffectNoExpiry} OR ${mayAffectClamping})
                     AND (
                       EXISTS (
                         SELECT 1
                           FROM permissions p
                          WHERE ${externalPermissionWhereSql(params.user.tenantId, 'p')}
                            AND p.grantee_type = 'user'
                            AND p.grantee_id = u.id
                            AND (
                              (${mayAffectNoExpiry} AND p.expires_at IS NULL)
                              OR (${mayAffectClamping} AND p.expires_at IS NOT NULL)
                            )
                       )
                       OR EXISTS (
                         SELECT 1
                           FROM permissions p
                           JOIN group_members gm
                             ON gm.tenant_id = p.tenant_id
                            AND gm.group_id = p.grantee_id
                          WHERE ${externalPermissionWhereSql(params.user.tenantId, 'p')}
                            AND p.grantee_type = 'group'
                            AND gm.user_id = u.id
                            AND (
                              (${mayAffectNoExpiry} AND p.expires_at IS NULL)
                              OR (${mayAffectClamping} AND p.expires_at IS NOT NULL)
                            )
                       )
                     )
                   )
                 )
               ORDER BY u.id ASC
                 FOR NO KEY UPDATE
            )
            SELECT id, status, permission_epoch::text AS permission_epoch
              FROM locked
             WHERE id = ${params.user.id}
          `.execute(tx);
          const userRow = lockedUsersRes.rows[0];

          const tenantRow = await tx
            .selectFrom('tenants')
            .select(['id', 'authz_epoch'])
            .where('id', '=', params.user.tenantId)
            .forNoKeyUpdate()
            .executeTakeFirst();

          const policyRow = await tx
            .selectFrom('tenant_policies')
            .select([
              'tenant_id',
              'external_share_expiry_mode',
              'external_share_max_expiry_days',
              'version',
              'updated_by',
              'updated_at',
            ])
            .where('tenant_id', '=', params.user.tenantId)
            .forUpdate()
            .executeTakeFirst();

          if (!userRow || !tenantRow || userRow.status !== 'active') {
            throw new OltpDomainError('FORBIDDEN', 403, 'Caller is no longer active');
          }
          if (!policyRow) {
            throw new OltpDomainError(
              'EXTERNAL_SHARE_POLICY_UNAVAILABLE',
              503,
              'Tenant external share expiry policy is unavailable'
            );
          }

          await params.onAfterLocksAcquired?.();
          // P2-04 / R6-P2-03: capture effective DB timestamp AFTER acquiring all locks.
          const now = params.now ?? (await readDbClockTimestampInTx(tx));

          const latestEpoch = formatAccessEpoch(tenantRow.authz_epoch, userRow.permission_epoch);
          const expectedEpoch = params.callerExpectedEpoch ?? command.accessEpoch;
          if (latestEpoch !== expectedEpoch) {
            throw new OltpDomainError(
              'STALE_ACCESS_EPOCH',
              409,
              'Caller access epoch changed; reload policy before retrying'
            );
          }
    if (params.expectedVersion === undefined) {
      throw new OltpDomainError(
        'EXPECTED_VERSION_REQUIRED',
        400,
        'expectedVersion is required'
      );
    }
    if (String(policyRow.version) !== params.expectedVersion) {
      throw new OltpDomainError(
        'VERSION_CONFLICT',
        409,
        `Tenant policy version conflict: expected v${params.expectedVersion}, current is v${policyRow.version}`,
        { details: { currentVersion: String(policyRow.version) } }
      );
    }

    const prev: ExternalShareExpiryPolicy = {
      mode: policyRow.external_share_expiry_mode,
      maxDays: policyRow.external_share_max_expiry_days,
    };
    const next: ExternalShareExpiryPolicy = {
      mode: params.mode,
      maxDays: params.maxDays,
    };
    const transition = classifyPolicyTransition(prev, next);
    if (!transition.ok) {
      throw new OltpDomainError(transition.code, 400, transition.message);
    }

    const cutoff =
      transition.shortenedMaxDays && next.maxDays !== null
        ? computeMaxExpiryCutoff(now, next.maxDays)
        : null;

    const liveImpact = await computeExternalShareImpactSnapshotInTx(tx, params.user.tenantId, {
      policyVersion: String(policyRow.version),
      proposedPolicy: next,
      cutoff,
    });
    const needsBackfill = next.mode === 'required' && liveImpact.totalNoExpiryCount > 0;
    const willMutateShares = needsBackfill || liveImpact.totalExceedingCount > 0;
    const totalAffectedCount =
      (next.mode === 'required' ? liveImpact.totalNoExpiryCount : 0) +
      liveImpact.totalExceedingCount;

    // P3-01: explicit no-op when neither policy nor non-expiring shares change.
    if (!transition.changed && !needsBackfill) {
      if (
        params.expectedImpactDigest !== undefined &&
        params.expectedImpactDigest !== liveImpact.impactDigest
      ) {
        throw new OltpDomainError(
          'IMPACT_CHANGED',
          409,
          'Affected external share set changed since preview; please preview again',
          {
            details: {
              currentVersion: String(policyRow.version),
              currentImpactDigest: liveImpact.impactDigest,
              totalAffectedCount,
            },
          }
        );
      }
      return {
        changed: false,
        tenantId: policyRow.tenant_id,
        mode: policyRow.external_share_expiry_mode,
        maxDays: policyRow.external_share_max_expiry_days,
        version: String(policyRow.version),
        updatedBy: policyRow.updated_by,
        updatedAt: new Date(policyRow.updated_at).toISOString(),
        changeHistoryId: null,
        reasonRecorded: false,
        affectedShareCount: 0,
        updatedPermissionRows: 0,
        updatedShareGrantRows: 0,
      };
    }

    // P1-02: require and revalidate preview impactDigest whenever existing shares will be mutated.
    if (willMutateShares) {
      if (!params.expectedImpactDigest) {
        throw new OltpDomainError(
          'IMPACT_DIGEST_REQUIRED',
          400,
          'expectedImpactDigest from preview is required when existing external shares will be updated',
          {
            details: {
              currentVersion: String(policyRow.version),
              currentImpactDigest: liveImpact.impactDigest,
              totalAffectedCount,
            },
          }
        );
      }
      if (params.expectedImpactDigest !== liveImpact.impactDigest) {
        throw new OltpDomainError(
          'IMPACT_CHANGED',
          409,
          'Affected external share set changed since preview; please preview again',
          {
            details: {
              currentVersion: String(policyRow.version),
              currentImpactDigest: liveImpact.impactDigest,
              totalAffectedCount,
            },
          }
        );
      }
    } else if (
      params.expectedImpactDigest !== undefined &&
      params.expectedImpactDigest !== liveImpact.impactDigest
    ) {
      throw new OltpDomainError(
        'IMPACT_CHANGED',
        409,
        'Affected external share set changed since preview; please preview again',
        {
          details: {
            currentVersion: String(policyRow.version),
            currentImpactDigest: liveImpact.impactDigest,
            totalAffectedCount,
          },
        }
      );
    }

    const reasonCheck = validatePolicyChangeReason(params.reason, transition.requiresReason);
    if (!reasonCheck.ok) {
      throw new OltpDomainError(reasonCheck.code, 400, reasonCheck.message);
    }
    const validatedReason = reasonCheck.value;

    type UpdatedPermRow = {
      id: string;
      target_type: 'folder' | 'file';
      target_id: string;
      grantee_type: 'user' | 'group';
      grantee_id: string;
      role: string;
      expires_at: Date | null;
      previous_expires_at: Date | null;
    };
    type UpdatedShareGrantRow = {
      id: string;
      file_id: string;
      scope: string;
      expires_at: Date | null;
      previous_expires_at: Date | null;
    };
    const updatedPermRows: UpdatedPermRow[] = [];
    const updatedGrantRows: UpdatedShareGrantRow[] = [];
    let updatedShareGrantRows = 0;

    if (needsBackfill) {
      const backfill = params.backfillExpiresAt ?? null;
      if (!backfill) {
        throw new OltpDomainError(
          'BACKFILL_EXPIRY_REQUIRED',
          400,
          'backfillExpiresAt is required when enforcing required mode with existing non-expiring external shares',
          { details: { affectedNoExpiryCount: liveImpact.totalNoExpiryCount } }
        );
      }
      if (backfill.getTime() <= now.getTime()) {
        throw new OltpDomainError(
          'EXPIRY_IN_PAST',
          400,
          'backfillExpiresAt must be in the future'
        );
      }
      if (next.maxDays !== null) {
        const maxCutoff = computeMaxExpiryCutoff(now, next.maxDays);
        if (backfill.getTime() > maxCutoff.getTime()) {
          throw new OltpDomainError(
            'EXTERNAL_SHARE_EXPIRY_EXCEEDS_MAX',
            400,
            `backfillExpiresAt exceeds tenant maximum of ${next.maxDays} days`
          );
        }
      }

      // R2-P1-01 & R3-P1-01: ensure bulk backfill cannot attach finite expiry to the last permanent owner
      // of any active OR restorable (trashed) resource.
      const orphanedOwnerCheck = await sql<{ id: string }>`
        SELECT p.id
          FROM permissions p
          LEFT JOIN folders tf
            ON p.target_type = 'folder'
           AND tf.tenant_id = p.tenant_id
           AND tf.id = p.target_id
          LEFT JOIN files tfl
            ON p.target_type = 'file'
           AND tfl.tenant_id = p.tenant_id
           AND tfl.id = p.target_id
         WHERE ${externalPermissionWhereSql(params.user.tenantId, 'p')}
           AND p.role = 'owner'
           AND p.expires_at IS NULL
           AND (
             (p.target_type = 'folder' AND tf.id IS NOT NULL)
             OR (p.target_type = 'file' AND tfl.id IS NOT NULL)
           )
           AND NOT EXISTS (
             SELECT 1
               FROM permissions p2
               LEFT JOIN group_members gm2
                 ON p2.grantee_type = 'group'
                AND gm2.tenant_id = p2.tenant_id
                AND gm2.group_id = p2.grantee_id
               JOIN users u2
                 ON u2.tenant_id = p2.tenant_id
                AND u2.id = CASE WHEN p2.grantee_type = 'user' THEN p2.grantee_id ELSE gm2.user_id END
                AND u2.status = 'active'
              WHERE p2.tenant_id = p.tenant_id
                AND p2.role = 'owner'
                AND p2.expires_at IS NULL
                AND NOT (${externalPermissionWhereSql(params.user.tenantId, 'p2')})
                AND (
                  (
                    p.target_type = 'folder'
                    AND p2.target_type = 'folder'
                    AND (
                      p2.target_id = p.target_id
                      OR p2.target_id IN (
                        SELECT fc.ancestor_id
                          FROM folder_closures fc
                          JOIN folders anc
                            ON anc.tenant_id = fc.tenant_id
                           AND anc.id = fc.ancestor_id
                         WHERE fc.tenant_id = p.tenant_id
                           AND fc.descendant_id = p.target_id
                      )
                    )
                  )
                  OR (
                    p.target_type = 'file'
                    AND (
                      (p2.target_type = 'file' AND p2.target_id = p.target_id)
                      OR (
                        p2.target_type = 'folder'
                        AND tfl.folder_id IS NOT NULL
                        AND (
                          p2.target_id = tfl.folder_id
                          OR p2.target_id IN (
                            SELECT fc.ancestor_id
                              FROM folder_closures fc
                              JOIN folders anc
                                ON anc.tenant_id = fc.tenant_id
                               AND anc.id = fc.ancestor_id
                             WHERE fc.tenant_id = p.tenant_id
                               AND fc.descendant_id = tfl.folder_id
                          )
                        )
                      )
                    )
                  )
                )
           )
         LIMIT 1
      `.execute(tx);
      if (orphanedOwnerCheck.rows.length > 0) {
        throw new OltpDomainError(
          'LAST_OWNER_LOCKOUT',
          409,
          'Cannot attach expiry to an owner permission that would leave a resource without a permanent owner'
        );
      }

      const permBackfillRes = await sql<UpdatedPermRow>`
        UPDATE permissions p
           SET expires_at = ${backfill},
               version = p.version + 1,
               updated_at = ${now}
         WHERE ${externalPermissionWhereSql(params.user.tenantId, 'p')}
           AND p.expires_at IS NULL
        RETURNING p.id, p.target_type, p.target_id, p.grantee_type, p.grantee_id, p.role, p.expires_at, NULL::timestamptz AS previous_expires_at
      `.execute(tx);
      for (const row of permBackfillRes.rows) {
        updatedPermRows.push(row);
      }

      const grantBackfillRes = await sql<UpdatedShareGrantRow>`
        UPDATE file_share_grants sg
           SET expires_at = ${backfill}
         WHERE sg.tenant_id = ${params.user.tenantId}
           AND sg.scope = 'external_partner'
           AND sg.revoked_at IS NULL
           AND sg.expires_at IS NULL
        RETURNING sg.id, sg.file_id, sg.scope, sg.expires_at, NULL::timestamptz AS previous_expires_at
      `.execute(tx);
      for (const row of grantBackfillRes.rows) {
        updatedGrantRows.push(row);
      }
      updatedShareGrantRows = updatedGrantRows.length;
    }

    if (cutoff) {
      const permClampRes = await sql<UpdatedPermRow>`
        UPDATE permissions p
           SET expires_at = ${cutoff},
               version = p.version + 1,
               updated_at = ${now}
         FROM (
           SELECT id, expires_at AS prev_expires_at
             FROM permissions
            WHERE tenant_id = ${params.user.tenantId}
         ) old_p
         WHERE old_p.id = p.id
           AND ${externalPermissionWhereSql(params.user.tenantId, 'p')}
           AND p.expires_at IS NOT NULL
           AND p.expires_at > ${cutoff}
        RETURNING p.id, p.target_type, p.target_id, p.grantee_type, p.grantee_id, p.role, p.expires_at, old_p.prev_expires_at AS previous_expires_at
      `.execute(tx);
      for (const row of permClampRes.rows) {
        updatedPermRows.push(row);
      }

      const grantClampRes = await sql<UpdatedShareGrantRow>`
        UPDATE file_share_grants sg
           SET expires_at = ${cutoff}
         FROM (
           SELECT id, expires_at AS prev_expires_at
             FROM file_share_grants
            WHERE tenant_id = ${params.user.tenantId}
         ) old_sg
         WHERE old_sg.id = sg.id
           AND sg.tenant_id = ${params.user.tenantId}
           AND sg.scope = 'external_partner'
           AND sg.revoked_at IS NULL
           AND sg.expires_at IS NOT NULL
           AND sg.expires_at > ${cutoff}
        RETURNING sg.id, sg.file_id, sg.scope, sg.expires_at, old_sg.prev_expires_at AS previous_expires_at
      `.execute(tx);
      for (const row of grantClampRes.rows) {
        updatedGrantRows.push(row);
      }
      updatedShareGrantRows = updatedGrantRows.length;
    }

    const updatedPolicy = await tx
      .updateTable('tenant_policies')
      .set({
        external_share_expiry_mode: next.mode,
        external_share_max_expiry_days: next.maxDays,
        updated_by: params.user.id,
        updated_at: now,
        version: sql<string>`version + 1`,
      })
      .where('tenant_id', '=', params.user.tenantId)
      .returning([
        'tenant_id',
        'external_share_expiry_mode',
        'external_share_max_expiry_days',
        'version',
        'updated_by',
        'updated_at',
      ])
      .executeTakeFirstOrThrow();

    const updatedPermissionRows = updatedPermRows.length;
    if (updatedPermissionRows > 0) {
      // P2-03: bump affected users' permission_epoch (already locked in sorted ASC order).
      const affectedGroupIds = [
        ...new Set(
          updatedPermRows
            .filter((r) => r.grantee_type === 'group')
            .map((r) => r.grantee_id)
        ),
      ];
      const affectedUserIdsSet = new Set<string>(
        updatedPermRows
          .filter((r) => r.grantee_type === 'user')
          .map((r) => r.grantee_id)
      );
      if (affectedGroupIds.length > 0) {
        const memberRows = await sql<{ user_id: string }>`
          SELECT user_id
            FROM group_members
           WHERE tenant_id = ${params.user.tenantId}
             AND group_id = ANY(${affectedGroupIds}::text[])
        `.execute(tx);
        for (const m of memberRows.rows) {
          affectedUserIdsSet.add(m.user_id);
        }
      }
      const affectedUserIdsSorted = [...affectedUserIdsSet].sort((a, b) =>
        a.localeCompare(b)
      );
      if (affectedUserIdsSorted.length > 0) {
        await sql`
          UPDATE users
             SET permission_epoch = permission_epoch + 1,
                 updated_at = ${now}
           WHERE tenant_id = ${params.user.tenantId}
             AND id = ANY(${affectedUserIdsSorted}::text[])
        `.execute(tx);
      }
    }

    if (updatedPermissionRows > 0 || updatedShareGrantRows > 0) {
      // R7-P2-02: advance tenant authz_epoch once whenever permissions OR share grants change,
      // and emit sync_changes entries for every updated permission and share grant.
      await tx
        .updateTable('tenants')
        .set({
          authz_epoch: sql<string>`authz_epoch + 1`,
          updated_at: now,
        })
        .where('id', '=', params.user.tenantId)
        .execute();

      const fileTargetIdSet = new Set<string>();
      for (const r of updatedPermRows) {
        if (r.target_type === 'file') fileTargetIdSet.add(r.target_id);
      }
      for (const g of updatedGrantRows) {
        fileTargetIdSet.add(g.file_id);
      }
      const fileTargetIds = [...fileTargetIdSet];
      const fileFolderMap = new Map<string, string | null>();
      if (fileTargetIds.length > 0) {
        const fileRows = await sql<{ id: string; folder_id: string | null }>`
          SELECT id, folder_id
            FROM files
           WHERE tenant_id = ${params.user.tenantId}
             AND id = ANY(${fileTargetIds}::text[])
        `.execute(tx);
        for (const f of fileRows.rows) {
          fileFolderMap.set(f.id, f.folder_id);
        }
      }

      await lockTenantSyncFeed(tx, params.user.tenantId);
      for (let offset = 0; offset < updatedPermRows.length; offset += SYNC_CHANGE_INSERT_CHUNK_SIZE) {
        const chunk = updatedPermRows.slice(offset, offset + SYNC_CHANGE_INSERT_CHUNK_SIZE);
        await tx
          .insertInto('sync_changes')
          .values(
            chunk.map((pRow) => ({
              tenant_id: params.user.tenantId,
              entity_type: 'permission',
              entity_id: pRow.id,
              folder_id:
                pRow.target_type === 'folder'
                  ? pRow.target_id
                  : fileFolderMap.get(pRow.target_id) ?? null,
              action: 'permission.grant',
              payload_json: {
                permissionId: pRow.id,
                targetType: pRow.target_type,
                targetId: pRow.target_id,
                granteeType: pRow.grantee_type,
                granteeId: pRow.grantee_id,
                role: pRow.role,
                previousRole: pRow.role,
                expiresAt: pRow.expires_at ? new Date(pRow.expires_at).toISOString() : null,
                previousExpiresAt: pRow.previous_expires_at
                  ? new Date(pRow.previous_expires_at).toISOString()
                  : null,
                reason: 'policy_update',
              },
            }))
          )
          .execute();
      }
      for (let offset = 0; offset < updatedGrantRows.length; offset += SYNC_CHANGE_INSERT_CHUNK_SIZE) {
        const chunk = updatedGrantRows.slice(offset, offset + SYNC_CHANGE_INSERT_CHUNK_SIZE);
        await tx
          .insertInto('sync_changes')
          .values(
            chunk.map((gRow) => ({
              tenant_id: params.user.tenantId,
              entity_type: 'file',
              entity_id: gRow.file_id,
              folder_id: fileFolderMap.get(gRow.file_id) ?? null,
              action: 'share_grant.update',
              payload_json: {
                grantId: gRow.id,
                fileId: gRow.file_id,
                scope: gRow.scope,
                expiresAt: gRow.expires_at ? new Date(gRow.expires_at).toISOString() : null,
                previousExpiresAt: gRow.previous_expires_at
                  ? new Date(gRow.previous_expires_at).toISOString()
                  : null,
                reason: 'policy_update',
              },
            }))
          )
          .execute();
      }
    }

    const affectedShareCount = updatedPermissionRows + updatedShareGrantRows;
    const changedFields: string[] = [];
    if (prev.mode !== next.mode) changedFields.push('external_share_expiry_mode');
    if (prev.maxDays !== next.maxDays) changedFields.push('external_share_max_expiry_days');
    const policyField =
      changedFields.length > 0 ? changedFields.join(',') : 'external_share_expiry_backfill';

    const operationId = crypto.randomUUID();
    const changeHistoryId = crypto.randomUUID();
    await tx
      .insertInto('tenant_policy_change_history')
      .values({
        id: changeHistoryId,
        tenant_id: params.user.tenantId,
        operation_id: operationId,
        actor_id: params.user.id,
        actor_email: params.user.email,
        policy_field: policyField,
        previous_mode: prev.mode,
        new_mode: next.mode,
        previous_max_days: prev.maxDays,
        new_max_days: next.maxDays,
        reason: validatedReason,
        affected_share_count: affectedShareCount,
        created_at: now,
      })
      .execute();

    const scopeSnapshot: AuditScopeSnapshot = {
      tenantId: params.user.tenantId,
      targetType: 'tenant_policy',
      targetId: params.user.tenantId,
      capturedAt: now.toISOString(),
    };
    // Privacy invariant: NEVER place `validatedReason` text in audit_logs or outbox_events.
    const auditMetadata = {
      policyField,
      previousMode: prev.mode,
      newMode: next.mode,
      previousMaxDays: prev.maxDays,
      newMaxDays: next.maxDays,
      previousVersion: String(policyRow.version),
      newVersion: String(updatedPolicy.version),
      changeHistoryId,
      reasonRecorded: validatedReason !== null,
      affectedShareCount,
    };
    await recordAuditLog(tx, {
      tenantId: params.user.tenantId,
      operationId,
      actorId: params.user.id,
      actorEmail: params.user.email,
      action: 'governance.external_share_expiry_policy.update',
      targetType: 'tenant_policy',
      targetId: params.user.tenantId,
      status: 'allowed',
      scopeSnapshot,
      correlationId: params.correlationId ?? null,
      metadata: auditMetadata,
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: params.user.tenantId,
        operationId,
        eventType: 'governance.external_share_expiry_policy.update',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          targetType: 'tenant_policy',
          targetId: params.user.tenantId,
          actorId: params.user.id,
          ...auditMetadata,
        },
      },
      params.boss,
      { capacityPolicy: params.auditCapacityPolicy }
    );

      return {
        changed: true,
        tenantId: updatedPolicy.tenant_id,
        mode: updatedPolicy.external_share_expiry_mode,
        maxDays: updatedPolicy.external_share_max_expiry_days,
        version: String(updatedPolicy.version),
        updatedBy: updatedPolicy.updated_by,
        updatedAt: new Date(updatedPolicy.updated_at).toISOString(),
        changeHistoryId,
        reasonRecorded: validatedReason !== null,
        affectedShareCount,
        updatedPermissionRows,
        updatedShareGrantRows,
      };
        });
        return { status: 'committed' } as const;
      } catch (err) {
        capturedError = err;
        return { status: 'rejected' } as const;
      }
    },
  });

  if (capturedError !== undefined) {
    throw capturedError;
  }
  if (writeRes.status !== 'committed' || !capturedResult) {
    if (writeRes.status === 'refused' && writeRes.reasonCode === 'NOT_FOUND') {
      throw new OltpDomainError(
        'EXTERNAL_SHARE_POLICY_UNAVAILABLE',
        503,
        'Tenant external share expiry policy is unavailable'
      );
    }
    if (
      writeRes.status === 'refused' &&
      (writeRes.reasonCode === 'INVALID_TARGET' ||
        writeRes.reasonCode === 'INVALID_INPUT' ||
        writeRes.reasonCode === 'UNKNOWN_FIELD' ||
        writeRes.reasonCode === 'INVALID_VALUE')
    ) {
      throw new OltpDomainError('INVALID_REQUEST', 400, 'Invalid policy update input');
    }
    // Post-lock STALE_ACCESS_EPOCH is enforced inside `commit` and rethrown via `capturedError`.
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'Only sys_admin can update external share expiry policy'
    );
  }
  return capturedResult;
}

/**
 * Lists all active (non-revoked, non-expired) `external_partner` share grants
 * for the tenant, including BOTH finite-expiry and non-expiring grants, so
 * tenant admins (`sys_admin` / `sec_admin`) can inspect and revoke any grant
 * early (`Issue #46` / `C-03b`).
 */
export async function listActiveExternalPartnerShareGrants(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    limit?: number;
    cursor?: string;
    callerExpectedEpoch?: string;
    now?: Date;
    onAfterInventoryRead?: () => Promise<void> | void;
  }
): Promise<ActiveExternalShareGrantsListDto> {
  if (params.user.apiToken) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'API tokens cannot list external share grants'
    );
  }
  const pageLimit = params.limit ?? DEFAULT_PREVIEW_PAGE_LIMIT;
  if (
    !Number.isSafeInteger(pageLimit) ||
    pageLimit < 1 ||
    pageLimit > MAX_PREVIEW_PAGE_LIMIT
  ) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      `limit must be an integer between 1 and ${MAX_PREVIEW_PAGE_LIMIT}`
    );
  }
  let parsedCursor: ActiveShareGrantPaginationCursor | null = null;
  if (params.cursor !== undefined) {
    parsedCursor = decodeActiveShareGrantCursor(params.cursor);
    if (!parsedCursor) {
      throw new OltpDomainError('INVALID_REQUEST', 400, 'Invalid share grant cursor');
    }
  }

  const bundle = compileTenantAccessKitBundle(params.user.tenantId);
  const preFlight = await authorizeGovernancePreFlight(db, bundle, {
    user: params.user,
    resourceType: 'external_share_expiry_policy',
    resourceId: params.user.tenantId,
    action: 'external_share_expiry_policy_read',
    minimalAttributes: { locked: false },
    callerExpectedEpoch: params.callerExpectedEpoch,
  });
  const activeSubject = assertPreFlightAllowed(
    preFlight,
    'Only tenant admins can list external share grants'
  );
  const expectedEpoch = params.callerExpectedEpoch ?? activeSubject.expectedAccessEpoch;

  if (parsedCursor) {
    if (
      parsedCursor.tenantId !== params.user.tenantId ||
      parsedCursor.actorId !== params.user.id
    ) {
      throw new OltpDomainError(
        'INVALID_REQUEST',
        400,
        'Share grant cursor does not belong to the current caller or tenant'
      );
    }
    if (parsedCursor.accessEpoch !== expectedEpoch) {
      throw new OltpDomainError(
        'STALE_ACCESS_EPOCH',
        409,
        'Share grant cursor access epoch is stale; reload from the first page'
      );
    }
  }

  const listResult = await withTenantTransaction(
    db,
    params.user.tenantId,
    async (tx) => {
      const dbNow = params.now ?? (await readDbClockTimestampInTx(tx));
      if (parsedCursor && parsedCursor.expiresAtMs <= dbNow.getTime()) {
        throw new OltpDomainError(
          'INVALID_REQUEST',
          400,
          'Share grant cursor has expired; reload from the first page'
        );
      }
      const countRes = await sql<{ cnt: string }>`
        SELECT COUNT(*)::text AS cnt
          FROM file_share_grants sg
         WHERE sg.tenant_id = ${params.user.tenantId}
           AND sg.scope = 'external_partner'
           AND sg.revoked_at IS NULL
           AND (sg.expires_at IS NULL OR sg.expires_at > ${dbNow})
      `.execute(tx);
      const totalCount = Number(countRes.rows[0]?.cnt ?? 0);

      const cursorSql = parsedCursor
        ? sql`AND (sg.created_at, sg.id) < (${parsedCursor.createdAt}::timestamptz, ${parsedCursor.id})`
        : sql``;
      const rows = (
        await sql<{
          id: string;
          file_id: string;
          file_name: string | null;
          granted_by: string;
          granted_by_name: string | null;
          expires_at: Date | null;
          created_at_iso: string;
        }>`
          SELECT sg.id,
                 sg.file_id,
                 fl.name AS file_name,
                 sg.granted_by,
                 u.display_name AS granted_by_name,
                 sg.expires_at,
                 to_char(sg.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at_iso
            FROM file_share_grants sg
            LEFT JOIN files fl
              ON fl.tenant_id = sg.tenant_id
             AND fl.id = sg.file_id
            LEFT JOIN users u
              ON u.tenant_id = sg.tenant_id
             AND u.id = sg.granted_by
           WHERE sg.tenant_id = ${params.user.tenantId}
             AND sg.scope = 'external_partner'
             AND sg.revoked_at IS NULL
             AND (sg.expires_at IS NULL OR sg.expires_at > ${dbNow})
             ${cursorSql}
           ORDER BY sg.created_at DESC, sg.id DESC
           LIMIT ${pageLimit + 1}
        `.execute(tx)
      ).rows;

      const hasMore = rows.length > pageLimit;
      const pageSlice = hasMore ? rows.slice(0, pageLimit) : rows;
      const last = pageSlice[pageSlice.length - 1];
      const nextCursor =
        hasMore && last
          ? encodeActiveShareGrantCursor({
              op: 'admin_external_share_grants',
              tenantId: params.user.tenantId,
              actorId: params.user.id,
              accessEpoch: expectedEpoch,
              order: 'created_at_desc_id_desc',
              createdAt: last.created_at_iso,
              id: last.id,
              expiresAtMs: dbNow.getTime() + ACTIVE_SHARE_GRANT_CURSOR_TTL_MS,
            })
          : null;

      return {
        totalCount,
        items: pageSlice.map((row) => ({
          id: row.id,
          fileId: row.file_id,
          fileName: row.file_name ?? row.file_id,
          scope: 'external_partner' as const,
          granteeLabel: PUBLIC_LINK_GRANTEE_LABEL,
          grantedBy: row.granted_by,
          grantedByName: sanitizeGrantorDisplayName(row.granted_by_name, row.granted_by),
          expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
          createdAt: row.created_at_iso,
        })),
        hasMore,
        nextCursor,
      };
    },
    { isolationLevel: 'repeatable read' }
  );

  await params.onAfterInventoryRead?.();

  // Post-snapshot authorization and access-epoch revalidation.
  await withTenantTransaction(db, params.user.tenantId, async (tx) => {
    const state = await tx
      .selectFrom('users as u')
      .innerJoin('tenants as t', 't.id', 'u.tenant_id')
      .select([
        'u.status',
        'u.user_type',
        'u.role',
        'u.permission_epoch',
        't.authz_epoch',
      ])
      .where('u.tenant_id', '=', params.user.tenantId)
      .where('u.id', '=', params.user.id)
      .executeTakeFirst();

    if (
      !state ||
      state.status !== 'active' ||
      state.user_type === 'guest' ||
      (state.role !== 'sys_admin' && state.role !== 'sec_admin')
    ) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Only tenant admins can list external share grants'
      );
    }
    const latestEpoch = formatAccessEpoch(state.authz_epoch, state.permission_epoch);
    if (latestEpoch !== expectedEpoch) {
      throw new OltpDomainError(
        'STALE_ACCESS_EPOCH',
        409,
        'Access context changed concurrently; please retry'
      );
    }
  });

  return listResult;
}
