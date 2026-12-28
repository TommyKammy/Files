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
  resolveTargetAccess,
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
