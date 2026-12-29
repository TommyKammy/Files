import crypto from 'node:crypto';
import { sql, type Kysely, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import {
  can,
  capabilitiesForRole,
  isAdvancedResourceRole,
  isTenantAdmin,
  type Capability,
  type ClassificationLabel,
  type ResourceRole,
} from '../domain/capabilities.js';
import {
  validateExternalShareExpiresAt,
  type ExternalShareExpiryPolicy,
} from '../domain/external-share-expiry.js';
import {
  enqueueOutboxEvent,
  recordAuditLog,
  type AuditScopeSnapshot,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import {
  countEffectiveOwners,
  deletePermissionRowOptimisticallyInTx,
  insertPermissionRowInTx,
  readDbClockTimestampInTx,
  resolveTargetAccess,
  resolveTrashedPermissionManageRoleInTx,
  updatePermissionRoleOptimisticallyInTx,
  type OltpAuthUser,
  type TargetMetadata,
} from './authorization-repository.js';
import {
  attachHidden404Denial,
  validateTargetId,
} from '../security/denial-audit.js';
import {
  canonicalIdempotencyPayloadHash,
} from '../security/idempotency.js';
import {
  lockIdempotencyKey,
  lockTenantFolderHierarchy,
  lockTenantSyncFeed,
  OltpDomainError,
} from './folder-repository.js';

const FILE_FORBIDDEN_ROLES = new Set<ResourceRole>([
  'uploader',
  'viewer_uploader',
  'previewer_uploader',
]);

export interface PermissionRepositoryDeps {
  boss?: PgBoss;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
}

export interface PermissionAuditActorContext {
  user: OltpAuthUser;
  ipAddress: string;
  correlationId: string;
}

export async function loadAdvancedRolesEnabledInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<boolean> {
  const policy = await tx
    .selectFrom('tenant_policies')
    .select('advanced_roles_enabled')
    .where('tenant_id', '=', tenantId)
    .executeTakeFirst();
  return Boolean(policy?.advanced_roles_enabled);
}

export async function loadExternalShareExpiryPolicyOptionalInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<ExternalShareExpiryPolicy | null> {
  const row = await tx
    .selectFrom('tenant_policies')
    .select(['external_share_expiry_mode', 'external_share_max_expiry_days'])
    .where('tenant_id', '=', tenantId)
    .executeTakeFirst();
  if (!row) {
    return null;
  }
  return {
    mode: row.external_share_expiry_mode,
    maxDays: row.external_share_max_expiry_days,
  };
}

/**
 * Fail-closed policy loader for external share creation, expiry edits, and
 * group-membership checks. Throws 503 if the tenant policy row is missing.
 */
export async function loadExternalShareExpiryPolicyStrictInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<ExternalShareExpiryPolicy> {
  const policy = await loadExternalShareExpiryPolicyOptionalInTx(tx, tenantId);
  if (!policy) {
    throw new OltpDomainError(
      'EXTERNAL_SHARE_POLICY_UNAVAILABLE',
      503,
      'Tenant external share expiry policy is unavailable'
    );
  }
  return policy;
}

export async function isGroupContainingExternalGuestsInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  groupId: string
): Promise<boolean> {
  const res = await sql<{ found: boolean }>`
    SELECT EXISTS (
      SELECT 1
        FROM group_members gm
        JOIN users u
          ON u.tenant_id = gm.tenant_id
         AND u.id = gm.user_id
       WHERE gm.tenant_id = ${tenantId}
         AND gm.group_id = ${groupId}
         AND u.user_type = 'guest'
    ) AS found
  `.execute(tx);
  return Boolean(res.rows[0]?.found);
}

/**
 * Fail-closed guard for adding an external guest user to an existing group.
 * While tenant policy requires expiry on external shares, rejects adding a guest
 * if the group holds any non-expiring (`expires_at IS NULL`) permission grants.
 */
export async function assertGroupCanAddGuestInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  groupId: string
): Promise<void> {
  const policy = await loadExternalShareExpiryPolicyStrictInTx(tx, tenantId);
  if (policy.mode !== 'required') {
    return;
  }
  const res = await sql<{ found: boolean }>`
    SELECT EXISTS (
      SELECT 1
        FROM permissions p
       WHERE p.tenant_id = ${tenantId}
         AND p.grantee_type = 'group'
         AND p.grantee_id = ${groupId}
         AND p.expires_at IS NULL
    ) AS found
  `.execute(tx);
  if (res.rows[0]?.found) {
    throw new OltpDomainError(
      'GROUP_HAS_NON_EXPIRING_PERMISSIONS',
      409,
      'Cannot add external guest to a group that holds non-expiring share permissions while external share expiry is required'
    );
  }
}

export async function validateShareGrantExpiryPolicyInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  params: {
    scope: 'internal_link' | 'external_partner' | 'company_read';
    expiresAt: Date | null;
    now: Date;
  }
): Promise<{ ok: true } | { ok: false; code: string; message: string }> {
  if (params.scope !== 'external_partner') {
    return { ok: true };
  }
  let policy: ExternalShareExpiryPolicy;
  try {
    policy = await loadExternalShareExpiryPolicyStrictInTx(tx, tenantId);
  } catch (err) {
    if (err instanceof OltpDomainError) {
      return { ok: false, code: err.code, message: err.message };
    }
    throw err;
  }
  const res = validateExternalShareExpiresAt({
    policy,
    isExternalShare: true,
    expiresAt: params.expiresAt,
    now: params.now,
  });
  if (!res.ok) {
    return { ok: false, code: res.code, message: res.message };
  }
  return { ok: true };
}

/**
 * Locks and reloads the actor user and any affected grantee user(s) in strict
 * global lock order (`users` sorted ASC `FOR NO KEY UPDATE`, after
 * `oltp_folder_hierarchy` and before `tenants`). Throws 403 if the actor no
 * longer exists or is no longer active.
 */
async function lockAndLoadLiveActorAndGranteesInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  actorUser: OltpAuthUser,
  grantee: { granteeType: 'user' | 'group'; granteeId: string }
): Promise<{
  liveActor: OltpAuthUser;
  granteeUser: { id: string; status: string; user_type: 'member' | 'guest' } | null;
  lockedGranteeUserIds: string[];
}> {
  const granteeUserIds = new Set<string>();
  const targetUserIds = new Set<string>([actorUser.id]);
  if (grantee.granteeType === 'user') {
    granteeUserIds.add(grantee.granteeId);
    targetUserIds.add(grantee.granteeId);
  } else {
    const members = await tx
      .selectFrom('group_members')
      .select('user_id')
      .where('tenant_id', '=', tenantId)
      .where('group_id', '=', grantee.granteeId)
      .orderBy('user_id', 'asc')
      .execute();
    for (const m of members) {
      granteeUserIds.add(m.user_id);
      targetUserIds.add(m.user_id);
    }
  }
  const sortedIds = [...targetUserIds].sort((a, b) => a.localeCompare(b));
  const lockedGranteeUserIds = [...granteeUserIds].sort((a, b) => a.localeCompare(b));
  const rows = await sql<{
    id: string;
    tenant_id: string;
    email: string;
    role: OltpAuthUser['role'];
    user_type: 'member' | 'guest';
    status: OltpAuthUser['status'];
  }>`
    SELECT id, tenant_id, email, role, user_type, status
      FROM users
     WHERE tenant_id = ${tenantId}
       AND id = ANY(${sortedIds}::text[])
     ORDER BY id ASC
     FOR NO KEY UPDATE
  `.execute(tx);
  const byId = new Map(rows.rows.map((r) => [r.id, r]));
  const actorRow = byId.get(actorUser.id);
  if (!actorRow || actorRow.status !== 'active') {
    throw new OltpDomainError('FORBIDDEN', 403, 'Active user required');
  }
  const liveActor: OltpAuthUser = {
    ...actorUser,
    id: actorRow.id,
    tenantId: actorRow.tenant_id,
    email: actorRow.email,
    role: actorRow.role,
    userType: actorRow.user_type,
    status: actorRow.status,
  };
  const granteeRow =
    grantee.granteeType === 'user' ? byId.get(grantee.granteeId) ?? null : null;
  return {
    liveActor,
    granteeUser: granteeRow
      ? { id: granteeRow.id, status: granteeRow.status, user_type: granteeRow.user_type }
      : null,
    lockedGranteeUserIds,
  };
}

const PERMISSION_EPOCH_UPDATE_CHUNK_SIZE = 10_000;

export async function bumpAffectedPermissionEpochsInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  granteeType: 'user' | 'group',
  granteeId: string,
  now: Date,
  preLockedUserIds?: readonly string[]
): Promise<void> {
  // Deterministic lock ordering: `users` sorted by `id ASC` before `tenants`.
  // When `preLockedUserIds` is supplied (frozen under `oltp_folder_hierarchy` lock),
  // reuse that exact set without re-reading `group_members` (`R5-P2-01`).
  // Stack-safe loop (never spread unbounded arrays into `push(...)`) + chunked
  // set-based UPDATE to avoid RangeError and N round-trips (`R7-P2-03`).
  const userIdSet = new Set<string>();
  if (preLockedUserIds !== undefined) {
    for (const uid of preLockedUserIds) {
      userIdSet.add(uid);
    }
  } else if (granteeType === 'user') {
    userIdSet.add(granteeId);
  } else {
    const memberRows = await tx
      .selectFrom('group_members')
      .select('user_id')
      .where('tenant_id', '=', tenantId)
      .where('group_id', '=', granteeId)
      .orderBy('user_id', 'asc')
      .execute();
    for (const m of memberRows) {
      userIdSet.add(m.user_id);
    }
  }
  const sortedUserIds = [...userIdSet].sort((a, b) => a.localeCompare(b));
  for (let offset = 0; offset < sortedUserIds.length; offset += PERMISSION_EPOCH_UPDATE_CHUNK_SIZE) {
    const chunk = sortedUserIds.slice(offset, offset + PERMISSION_EPOCH_UPDATE_CHUNK_SIZE);
    await sql`
      UPDATE users
         SET permission_epoch = permission_epoch + 1,
             updated_at = ${now}
       WHERE tenant_id = ${tenantId}
         AND id = ANY(${chunk}::text[])
    `.execute(tx);
  }
  await tx
    .updateTable('tenants')
    .set({
      authz_epoch: sql<string>`authz_epoch + 1`,
      updated_at: now,
    })
    .where('id', '=', tenantId)
    .execute();
}

function computeGrantableRolesForCaller(input: {
  targetType: 'folder' | 'file';
  callerCapabilities: Capability[];
  callerRole: ResourceRole | null;
  isAdmin: boolean;
  canInvite: boolean;
  advancedRolesEnabled: boolean;
}): ResourceRole[] {
  if (!input.canInvite) return [];
  const candidates: ResourceRole[] =
    input.targetType === 'file'
      ? ['owner', 'co_owner', 'editor', 'viewer', 'previewer']
      : [
          'owner',
          'co_owner',
          'editor',
          'viewer_uploader',
          'previewer_uploader',
          'viewer',
          'previewer',
          'uploader',
        ];
  const callerCapSet = new Set(input.callerCapabilities);
  return candidates.filter((role) => {
    if (isAdvancedResourceRole(role) && !input.advancedRolesEnabled) {
      return false;
    }
    if (role === 'owner' && input.callerRole !== 'owner' && !input.isAdmin) {
      return false;
    }
    return capabilitiesForRole(role).every((cap) => callerCapSet.has(cap));
  });
}

async function recordPermissionAuditAndOutboxInTx(
  tx: Transaction<OltpDatabase>,
  deps: PermissionRepositoryDeps,
  input: {
    operationId?: string;
    actor: PermissionAuditActorContext;
    action: string;
    targetType: 'folder' | 'file';
    targetId: string;
    classification?: ClassificationLabel;
    metadata: Record<string, unknown>;
  }
): Promise<void> {
  const operationId = input.operationId ?? `web-${crypto.randomUUID()}`;
  const scope: AuditScopeSnapshot = {
    tenantId: input.actor.user.tenantId,
    targetType: input.targetType,
    targetId: input.targetId,
    actorId: input.actor.user.id,
    ...(input.classification ? { classification: input.classification } : {}),
    capturedAt: new Date().toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: input.actor.user.tenantId,
    operationId,
    actorId: input.actor.user.id,
    actorEmail: input.actor.user.email,
    actorIp: input.actor.ipAddress,
    action: input.action,
    targetType: input.targetType,
    targetId: input.targetId,
    status: 'allowed',
    correlationId: input.actor.correlationId,
    scopeSnapshot: scope,
    metadata: input.metadata,
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: input.actor.user.tenantId,
      operationId,
      sink: 'retraced',
      eventType: input.action,
      scopeSnapshot: scope,
      payload: {
        operationId,
        action: input.action,
        status: 'allowed',
        targetType: input.targetType,
        targetId: input.targetId,
        actorId: input.actor.user.id,
        ...input.metadata,
      },
    },
    deps.boss,
    { capacityPolicy: deps.auditCapacityPolicy }
  );
}

const IDEMPOTENCY_ACTION_PERMISSION_GRANT_OR_UPDATE = 'permission.grant_or_update';
const IDEMPOTENCY_ACTION_PERMISSION_UPDATE = 'permission.update';
const IDEMPOTENCY_ACTION_PERMISSION_REVOKE = 'permission.revoke';
const IDEMPOTENCY_ACTION_SHARE_GRANT_REVOKE = 'share_grant.revoke';

interface GrantOrUpdateIdempotencyRecord {
  created: boolean;
  permissionId: string;
  version: number;
  expiresAt: string | null;
  wasOwnerChange: boolean;
}

interface UpdatePermissionIdempotencyRecord {
  id: string;
  targetType: 'folder' | 'file';
  targetId: string;
  granteeType: 'user' | 'group';
  granteeId: string;
  role: ResourceRole;
  version: number;
  expiresAt: string | null;
  wasOwnerChange: boolean;
}

interface RevokePermissionIdempotencyRecord {
  id: string;
  targetType: 'folder' | 'file';
  targetId: string;
  folderId: string | null;
  revokedRole: ResourceRole;
}

interface RevokeShareGrantIdempotencyRecord {
  id: string;
  fileId: string;
  scope: 'external_partner';
  revokedAt: string;
}

async function lockAndLoadLiveActorOnlyInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  actorUser: OltpAuthUser
): Promise<OltpAuthUser> {
  const actorRow = await sql<{
    id: string;
    tenant_id: string;
    email: string;
    role: OltpAuthUser['role'];
    user_type: 'member' | 'guest';
    status: OltpAuthUser['status'];
  }>`
    SELECT id, tenant_id, email, role, user_type, status
      FROM users
     WHERE tenant_id = ${tenantId}
       AND id = ${actorUser.id}
     FOR NO KEY UPDATE
  `.execute(tx);
  const liveRow = actorRow.rows[0];
  if (!liveRow || liveRow.status !== 'active') {
    throw new OltpDomainError('FORBIDDEN', 403, 'Active user required');
  }
  return {
    ...actorUser,
    id: liveRow.id,
    tenantId: liveRow.tenant_id,
    email: liveRow.email,
    role: liveRow.role,
    userType: liveRow.user_type,
    status: liveRow.status,
  };
}

async function lockTenantRowInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<void> {
  await sql`
    SELECT 1
      FROM tenants
     WHERE id = ${tenantId}
     FOR NO KEY UPDATE
  `.execute(tx);
}

async function readIdempotencyRecordInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  idempotencyKey: string
): Promise<{
  actor_id: string;
  action: string;
  payload_hash: string;
  result_json: Record<string, unknown>;
} | undefined> {
  return tx
    .selectFrom('operation_idempotency')
    .select(['actor_id', 'action', 'payload_hash', 'result_json'])
    .where('tenant_id', '=', tenantId)
    .where('idempotency_key', '=', idempotencyKey)
    .executeTakeFirst();
}

function assertIdempotencyRecordMatches(
  existingIdem: {
    actor_id: string;
    action: string;
    payload_hash: string;
  },
  expected: {
    actorId: string;
    action: string;
    payloadHash: string;
  }
): void {
  if (existingIdem.actor_id !== expected.actorId) {
    throw new OltpDomainError(
      'IDEMPOTENCY_CONFLICT',
      409,
      'Idempotency key belongs to another actor'
    );
  }
  if (
    existingIdem.action !== expected.action ||
    existingIdem.payload_hash !== expected.payloadHash
  ) {
    throw new OltpDomainError(
      'IDEMPOTENCY_CONFLICT',
      409,
      `Idempotency key reused with different ${expected.action} payload`
    );
  }
}

export type GrantOrUpdatePermissionResult =
  | {
      created: boolean;
      permissionId: string;
      version: number;
      expiresAt: string | null;
      replayed: false;
    }
  | {
      created: boolean;
      permissionId: string;
      version: number;
      role: ResourceRole;
      expiresAt: string | null;
      replayed: true;
      currentState: 'active';
    }
  | {
      created: false;
      permissionId: string;
      version: null;
      role: null;
      expiresAt: null;
      replayed: true;
      currentState: 'deleted';
    };

export type UpdatePermissionByIdResult =
  | {
      id: string;
      targetType: 'folder' | 'file';
      targetId: string;
      granteeType: 'user' | 'group';
      granteeId: string;
      role: ResourceRole;
      version: number;
      expiresAt: string | null;
      replayed: false;
    }
  | {
      id: string;
      targetType: 'folder' | 'file';
      targetId: string;
      granteeType: 'user' | 'group';
      granteeId: string;
      role: ResourceRole;
      version: number;
      expiresAt: string | null;
      replayed: true;
      currentState: 'active';
    }
  | {
      id: string;
      targetType: 'folder' | 'file';
      targetId: string;
      granteeType: 'user' | 'group';
      granteeId: string;
      role: null;
      version: null;
      expiresAt: null;
      replayed: true;
      currentState: 'deleted';
    };

async function recordOperationIdempotencyInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    idempotencyKey: string;
    actorId: string;
    operationId: string;
    action: string;
    payloadHash: string;
    resultJson: Record<string, unknown>;
  }
): Promise<void> {
  await tx
    .insertInto('operation_idempotency')
    .values({
      tenant_id: input.tenantId,
      idempotency_key: input.idempotencyKey,
      actor_id: input.actorId,
      operation_id: input.operationId,
      action: input.action,
      payload_hash: input.payloadHash,
      result_json: input.resultJson,
    })
    .execute();
}

function granteeKindLabel(
  granteeType: 'user' | 'group',
  isExternalShare: boolean
): 'guest' | 'group_with_guests' | 'member' | 'group' {
  if (granteeType === 'user') {
    return isExternalShare ? 'guest' : 'member';
  }
  return isExternalShare ? 'group_with_guests' : 'group';
}

export async function listTargetPermissions(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  targetType: 'folder' | 'file',
  targetId: string
) {
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    const dbNow = await readDbClockTimestampInTx(tx);
    const access = await resolveTargetAccess(tx, user, targetType, targetId, { asOf: dbNow });
    if (!access || !access.exists || access.deletedAt !== null) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
    }
    const canManage = can(access.capabilities, 'permission.manage');
    const canInvite = can(access.capabilities, 'permission.invite');
    const canView = can(access.capabilities, 'permission.view');
    if (access.accessMode !== 'full' || (!canView && !canInvite)) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: permission.view required');
    }

    const advancedRolesEnabled = await loadAdvancedRolesEnabledInTx(tx, user.tenantId);
    const externalShareExpiryPolicy = await loadExternalShareExpiryPolicyOptionalInTx(
      tx,
      user.tenantId
    );
    const nowMs = dbNow.getTime();

    type PermListRow = {
      id: string;
      target_type: 'folder' | 'file';
      target_id: string;
      grantee_type: 'user' | 'group';
      grantee_id: string;
      role: ResourceRole;
      version: string;
      expires_at: Date | null;
      granted_by: string;
      created_at: Date;
      user_display_name: string | null;
      user_email: string | null;
      user_type: 'member' | 'guest' | null;
      group_name: string | null;
      group_has_guests: boolean;
      source_name: string | null;
      is_inherited: boolean;
    };

    const rows =
      targetType === 'folder'
        ? await sql<PermListRow>`
            SELECT p.id,
                   p.target_type,
                   p.target_id,
                   p.grantee_type,
                   p.grantee_id,
                   p.role,
                   p.version,
                   p.expires_at,
                   p.granted_by,
                   p.created_at,
                   u.display_name AS user_display_name,
                   u.email AS user_email,
                   u.user_type AS user_type,
                   g.name AS group_name,
                   (
                     p.grantee_type = 'group'
                     AND EXISTS (
                       SELECT 1
                         FROM group_members gm
                         JOIN users gu
                           ON gu.tenant_id = gm.tenant_id
                          AND gu.id = gm.user_id
                        WHERE gm.tenant_id = p.tenant_id
                          AND gm.group_id = p.grantee_id
                          AND gu.user_type = 'guest'
                     )
                   ) AS group_has_guests,
                   anc.name AS source_name,
                   (p.target_id <> ${targetId}) AS is_inherited
              FROM folder_closures fc
              JOIN folders anc
                ON anc.tenant_id = fc.tenant_id
               AND anc.id = fc.ancestor_id
               AND anc.deleted_at IS NULL
              JOIN permissions p
                ON p.tenant_id = fc.tenant_id
               AND p.target_type = 'folder'
               AND p.target_id = fc.ancestor_id
              LEFT JOIN users u
                ON p.grantee_type = 'user'
               AND u.tenant_id = p.tenant_id
               AND u.id = p.grantee_id
              LEFT JOIN groups g
                ON p.grantee_type = 'group'
               AND g.tenant_id = p.tenant_id
               AND g.id = p.grantee_id
             WHERE fc.tenant_id = ${user.tenantId}
               AND fc.descendant_id = ${targetId}
             ORDER BY is_inherited ASC, p.created_at ASC
          `.execute(tx)
        : await sql<PermListRow>`
            SELECT p.id,
                   p.target_type,
                   p.target_id,
                   p.grantee_type,
                   p.grantee_id,
                   p.role,
                   p.version,
                   p.expires_at,
                   p.granted_by,
                   p.created_at,
                   u.display_name AS user_display_name,
                   u.email AS user_email,
                   u.user_type AS user_type,
                   g.name AS group_name,
                   (
                     p.grantee_type = 'group'
                     AND EXISTS (
                       SELECT 1
                         FROM group_members gm
                         JOIN users gu
                           ON gu.tenant_id = gm.tenant_id
                          AND gu.id = gm.user_id
                        WHERE gm.tenant_id = p.tenant_id
                          AND gm.group_id = p.grantee_id
                          AND gu.user_type = 'guest'
                     )
                   ) AS group_has_guests,
                   CASE WHEN p.target_type = 'file' THEN NULL ELSE anc.name END AS source_name,
                   (p.target_type <> 'file') AS is_inherited
              FROM permissions p
              LEFT JOIN folders anc
                ON p.target_type = 'folder'
               AND anc.tenant_id = p.tenant_id
               AND anc.id = p.target_id
               AND anc.deleted_at IS NULL
              LEFT JOIN users u
                ON p.grantee_type = 'user'
               AND u.tenant_id = p.tenant_id
               AND u.id = p.grantee_id
              LEFT JOIN groups g
                ON p.grantee_type = 'group'
               AND g.tenant_id = p.tenant_id
               AND g.id = p.grantee_id
             WHERE p.tenant_id = ${user.tenantId}
               AND (
                 (p.target_type = 'file' AND p.target_id = ${targetId})
                 OR (
                   p.target_type = 'folder'
                   AND ${access.folderId}::text IS NOT NULL
                   AND anc.id IS NOT NULL
                   AND p.target_id IN (
                     SELECT fc.ancestor_id
                       FROM folder_closures fc
                      WHERE fc.tenant_id = ${user.tenantId}
                        AND fc.descendant_id = ${access.folderId ?? ''}
                   )
                 )
               )
             ORDER BY is_inherited ASC, p.created_at ASC
          `.execute(tx);

    const grantableRoles = computeGrantableRolesForCaller({
      targetType,
      callerCapabilities: access.capabilities,
      callerRole: access.effectiveRole,
      isAdmin: isTenantAdmin(user),
      canInvite,
      advancedRolesEnabled,
    });

    return {
      targetType,
      targetId,
      accessMode: access.accessMode,
      effectiveRole: access.effectiveRole,
      capabilities: access.capabilities,
      grantedRoles: access.effectiveRole ? [access.effectiveRole] : [],
      advancedRolesEnabled,
      externalShareExpiryPolicy,
      canManage,
      canInvite,
      grantableRoles,
      effectiveBreakdown: [],
      permissions: rows.rows.map((row) => {
        const expiresAt = row.expires_at ? new Date(row.expires_at) : null;
        return {
          id: row.id,
          targetType: row.target_type,
          targetId: row.target_id,
          granteeType: row.grantee_type,
          granteeId: row.grantee_id,
          granteeName:
            row.grantee_type === 'user'
              ? row.user_display_name ?? row.grantee_id
              : row.group_name ?? row.grantee_id,
          granteeEmail:
            user.userType === 'guest'
              ? null
              : row.grantee_type === 'user'
                ? (row.user_email ?? null)
                : null,
          granteeUserType: row.grantee_type === 'user' ? row.user_type : null,
          containsExternalGuests: row.grantee_type === 'group' ? Boolean(row.group_has_guests) : false,
          role: row.role,
          version: Number(row.version),
          expiresAt: expiresAt ? expiresAt.toISOString() : null,
          expired: expiresAt !== null && expiresAt.getTime() <= nowMs,
          inherited: Boolean(row.is_inherited),
          sourceName: row.source_name ?? null,
          grantedBy: row.granted_by,
          createdAt: new Date(row.created_at).toISOString(),
        };
      }),
    };
  });
}

export async function grantOrUpdatePermission(
  db: Kysely<OltpDatabase>,
  deps: PermissionRepositoryDeps,
  actor: PermissionAuditActorContext,
  input: {
    targetType: 'folder' | 'file';
    targetId: string;
    granteeType: 'user' | 'group';
    granteeId: string;
    role: ResourceRole;
    expectedVersion?: number;
    expectedPermissionId?: string;
    expiresAtProvided: boolean;
    expiresAt: Date | null;
    idempotencyKey?: string;
    now?: Date;
  }
): Promise<GrantOrUpdatePermissionResult> {
  const { user } = actor;
  const { targetType, targetId, granteeType, granteeId, role: requestedRole } = input;

  if (targetType === 'file' && FILE_FORBIDDEN_ROLES.has(requestedRole)) {
    throw new OltpDomainError(
      'INVALID_ROLE',
      400,
      'Uploader roles cannot be granted on files'
    );
  }

  const payloadHash = canonicalIdempotencyPayloadHash({
    targetType,
    targetId,
    granteeType,
    granteeId,
    role: requestedRole,
    expectedVersion: input.expectedVersion === undefined ? 'omitted' : input.expectedVersion,
    expectedPermissionId: input.expectedPermissionId ?? null,
    expiresAtProvided: input.expiresAtProvided,
    expiresAt: input.expiresAt ? input.expiresAt.toISOString() : null,
  });

  return withTenantTransaction(db, user.tenantId, async (tx) => {
    if (input.idempotencyKey) {
      await lockIdempotencyKey(tx, user.tenantId, input.idempotencyKey);
    }
    await lockTenantFolderHierarchy(tx, user.tenantId);
    const { liveActor, granteeUser, lockedGranteeUserIds } =
      await lockAndLoadLiveActorAndGranteesInTx(tx, user.tenantId, user, {
        granteeType,
        granteeId,
      });
    const liveActorCtx: PermissionAuditActorContext = { ...actor, user: liveActor };

    // Global lock order: oltp_idempotency -> oltp_folder_hierarchy -> users -> tenants -> permissions.
    await lockTenantRowInTx(tx, liveActor.tenantId);

    // Lock the existing permission row BEFORE capturing the authoritative DB timestamp
    // and evaluating caller access so lock waits spanning an expiry boundary cannot mix
    // pre-lock access decisions with post-lock expiry checks (`R7-P1-02`).
    const existing = await tx
      .selectFrom('permissions')
      .select(['id', 'role', 'version', 'expires_at'])
      .where('tenant_id', '=', liveActor.tenantId)
      .where('target_type', '=', targetType)
      .where('target_id', '=', targetId)
      .where('grantee_type', '=', granteeType)
      .where('grantee_id', '=', granteeId)
      .forUpdate()
      .executeTakeFirst();

    const now = input.now ?? (await readDbClockTimestampInTx(tx));

    const access = await resolveTargetAccess(tx, liveActor, targetType, targetId, {
      asOf: now,
    });
    if (!access || !access.exists || access.deletedAt !== null) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
    }
    if (access.accessMode !== 'full' || !can(access.capabilities, 'permission.manage')) {
      throw new OltpDomainError(
        'MANAGE_PERMISSION_REQUIRED',
        403,
        'Only co_owner or owner can manage permissions'
      );
    }

    const callerCanGrantOwner =
      access.effectiveRole === 'owner' ||
      (isTenantAdmin(liveActor) &&
        capabilitiesForRole('owner').every((cap) => can(access.capabilities, cap)));

    const isOwnerChange = requestedRole === 'owner' || existing?.role === 'owner';
    if (isOwnerChange && !callerCanGrantOwner) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Only owner can grant or modify owner permissions'
      );
    }

    if (input.idempotencyKey) {
      const existingIdem = await readIdempotencyRecordInTx(
        tx,
        liveActor.tenantId,
        input.idempotencyKey
      );
      if (existingIdem) {
        assertIdempotencyRecordMatches(existingIdem, {
          actorId: liveActor.id,
          action: IDEMPOTENCY_ACTION_PERMISSION_GRANT_OR_UPDATE,
          payloadHash,
        });
        const replay = existingIdem.result_json as unknown as GrantOrUpdateIdempotencyRecord;
        if (replay.wasOwnerChange && !callerCanGrantOwner) {
          throw new OltpDomainError(
            'FORBIDDEN',
            403,
            'Only owner can grant or modify owner permissions'
          );
        }
        const livePerm =
          existing?.id === replay.permissionId
            ? existing
            : await tx
                .selectFrom('permissions')
                .select(['id', 'role', 'version', 'expires_at'])
                .where('tenant_id', '=', liveActor.tenantId)
                .where('id', '=', replay.permissionId)
                .forUpdate()
                .executeTakeFirst();
        if (!livePerm) {
          return {
            created: false,
            permissionId: replay.permissionId,
            version: null,
            role: null,
            expiresAt: null,
            replayed: true,
            currentState: 'deleted',
          };
        }
        return {
          created: replay.created,
          permissionId: livePerm.id,
          version: Number(livePerm.version),
          role: livePerm.role,
          expiresAt: livePerm.expires_at ? new Date(livePerm.expires_at).toISOString() : null,
          replayed: true,
          currentState: 'active',
        };
      }
    }

    if (!input.idempotencyKey) {
      throw new OltpDomainError(
        'IDEMPOTENCY_KEY_REQUIRED',
        400,
        'Idempotency-Key is required'
      );
    }

    if (isAdvancedResourceRole(requestedRole)) {
      const advancedRolesEnabled = await loadAdvancedRolesEnabledInTx(tx, liveActor.tenantId);
      if (!advancedRolesEnabled) {
        throw new OltpDomainError(
          'ADVANCED_ROLES_DISABLED',
          403,
          'Advanced roles are disabled for this tenant'
        );
      }
    }

    let isExternalShare = false;
    if (granteeType === 'user') {
      if (!granteeUser) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Target user not found in tenant');
      }
      if (granteeUser.status !== 'active') {
        throw new OltpDomainError(
          'SUSPENDED_USER_BLOCKED',
          400,
          'Cannot grant permissions to a suspended user'
        );
      }
      if (granteeUser.user_type === 'guest') {
        isExternalShare = true;
        if (
          requestedRole === 'owner' ||
          requestedRole === 'co_owner' ||
          isAdvancedResourceRole(requestedRole)
        ) {
          throw new OltpDomainError(
            'GUEST_ROLE_RESTRICTED',
            403,
            'Requested role is not allowed for guest accounts'
          );
        }
      }
    } else {
      const granteeGroup = await tx
        .selectFrom('groups')
        .select('id')
        .where('tenant_id', '=', liveActor.tenantId)
        .where('id', '=', granteeId)
        .executeTakeFirst();
      if (!granteeGroup) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Target group not found in tenant');
      }
      isExternalShare = await isGroupContainingExternalGuestsInTx(
        tx,
        liveActor.tenantId,
        granteeId
      );
    }

    if (existing) {
      if (input.expectedVersion === 0) {
        throw new OltpDomainError(
          'VERSION_CONFLICT',
          409,
          'Permission already exists (expectedVersion >= 1 and expectedPermissionId required to update)',
          {
            details: {
              currentVersion: Number(existing.version),
              currentRole: existing.role,
              currentPermissionId: existing.id,
              currentExpiresAt: existing.expires_at
                ? new Date(existing.expires_at).toISOString()
                : null,
            },
          }
        );
      }
      if (
        input.expectedVersion === undefined ||
        input.expectedPermissionId === undefined
      ) {
        throw new OltpDomainError(
          'EXPECTED_VERSION_REQUIRED',
          400,
          'expectedVersion and expectedPermissionId are required when updating an existing permission'
        );
      }
      if (
        input.expectedPermissionId !== existing.id ||
        input.expectedVersion !== Number(existing.version)
      ) {
        throw new OltpDomainError(
          'VERSION_CONFLICT',
          409,
          'Permission version conflict',
          {
            details: {
              currentVersion: Number(existing.version),
              currentRole: existing.role,
              currentPermissionId: existing.id,
              currentExpiresAt: existing.expires_at
                ? new Date(existing.expires_at).toISOString()
                : null,
            },
          }
        );
      }
    } else if (
      (input.expectedVersion !== undefined && input.expectedVersion !== 0) ||
      input.expectedPermissionId !== undefined
    ) {
      throw new OltpDomainError(
        'VERSION_CONFLICT',
        409,
        'Permission does not exist yet (omit expectedPermissionId/expectedVersion or pass expectedVersion: 0 to create)',
        { details: { currentVersion: 0, currentPermissionId: null } }
      );
    }

    const existingExpiresAt = existing?.expires_at ? new Date(existing.expires_at) : null;
    const nextExpiresAt = input.expiresAtProvided
      ? input.expiresAt
      : existing
        ? existingExpiresAt
        : null;

    if (existing?.role === 'owner' && (requestedRole !== 'owner' || nextExpiresAt !== null)) {
      const remainingOwners = await countEffectiveOwners(
        tx,
        liveActor.tenantId,
        targetType,
        targetId,
        access.folderId,
        existing.id
      );
      if (remainingOwners < 1) {
        throw new OltpDomainError(
          'LAST_OWNER_LOCKOUT',
          409,
          'Cannot remove or expire the last permanent owner of this resource'
        );
      }
    }

    if (isExternalShare || input.expiresAtProvided) {
      const policy = await loadExternalShareExpiryPolicyStrictInTx(tx, liveActor.tenantId);
      const validation = validateExternalShareExpiresAt({
        policy,
        isExternalShare,
        expiresAt: nextExpiresAt,
        now,
        preserveExistingExpiry: Boolean(existing && !input.expiresAtProvided),
      });
      if (!validation.ok) {
        throw new OltpDomainError(validation.code, 400, validation.message);
      }
    }

    const permissionId = existing?.id ?? crypto.randomUUID();
    let nextVersion = 1;
    if (existing) {
      const wasExpired =
        existingExpiresAt !== null && existingExpiresAt.getTime() <= now.getTime();
      const isNowActive =
        nextExpiresAt === null || nextExpiresAt.getTime() > now.getTime();
      const updatedPerm = await updatePermissionRoleOptimisticallyInTx(tx, {
        tenantId: liveActor.tenantId,
        id: existing.id,
        expectedVersion: existing.version,
        role: requestedRole,
        ...(input.expiresAtProvided ? { expiresAt: nextExpiresAt } : {}),
        ...(wasExpired && isNowActive ? { reactivatedAt: now } : {}),
        grantedBy: liveActor.id,
        updatedAt: now,
      });
      if (!updatedPerm) {
        throw new OltpDomainError('VERSION_CONFLICT', 409, 'Permission version conflict');
      }
      nextVersion = Number(updatedPerm.version);
    } else {
      await insertPermissionRowInTx(tx, {
        id: permissionId,
        tenant_id: liveActor.tenantId,
        target_type: targetType,
        target_id: targetId,
        grantee_type: granteeType,
        grantee_id: granteeId,
        role: requestedRole,
        version: '1',
        expires_at: nextExpiresAt,
        granted_by: liveActor.id,
        created_at: now,
        updated_at: now,
      });
    }

    await bumpAffectedPermissionEpochsInTx(
      tx,
      liveActor.tenantId,
      granteeType,
      granteeId,
      now,
      lockedGranteeUserIds
    );

    const syncFolderId = targetType === 'folder' ? targetId : access.folderId;
    await lockTenantSyncFeed(tx, liveActor.tenantId);
    await tx
      .insertInto('sync_changes')
      .values({
        tenant_id: liveActor.tenantId,
        entity_type: 'permission',
        entity_id: permissionId,
        folder_id: syncFolderId,
        action:
          existing && existing.role !== requestedRole
            ? 'permission.revoke'
            : 'permission.grant',
        payload_json: {
          permissionId,
          targetType,
          targetId,
          granteeType,
          granteeId,
          role: requestedRole,
          previousRole: existing?.role ?? null,
          expiresAt: nextExpiresAt ? nextExpiresAt.toISOString() : null,
          previousExpiresAt: existingExpiresAt ? existingExpiresAt.toISOString() : null,
        },
      })
      .execute();

    const operationId = `web-${crypto.randomUUID()}`;
    await recordPermissionAuditAndOutboxInTx(tx, deps, {
      operationId,
      actor: liveActorCtx,
      action: existing ? 'permission.updated' : 'permission.granted',
      targetType,
      targetId,
      classification: access.classification,
      metadata: {
        permissionId,
        granteeType,
        granteeId,
        granteeKind: granteeKindLabel(granteeType, isExternalShare),
        role: requestedRole,
        previousRole: existing?.role ?? null,
        expiresAt: nextExpiresAt ? nextExpiresAt.toISOString() : null,
        previousExpiresAt: existingExpiresAt ? existingExpiresAt.toISOString() : null,
      },
    });

    const resultRecord: GrantOrUpdateIdempotencyRecord = {
      created: !existing,
      permissionId,
      version: nextVersion,
      expiresAt: nextExpiresAt ? nextExpiresAt.toISOString() : null,
      wasOwnerChange: isOwnerChange,
    };
    await recordOperationIdempotencyInTx(tx, {
      tenantId: liveActor.tenantId,
      idempotencyKey: input.idempotencyKey,
      actorId: liveActor.id,
      operationId,
      action: IDEMPOTENCY_ACTION_PERMISSION_GRANT_OR_UPDATE,
      payloadHash,
      resultJson: { ...resultRecord },
    });

    return {
      created: resultRecord.created,
      permissionId: resultRecord.permissionId,
      version: resultRecord.version,
      expiresAt: resultRecord.expiresAt,
      replayed: false,
    };
  });
}

export async function updatePermissionById(
  db: Kysely<OltpDatabase>,
  deps: PermissionRepositoryDeps,
  actor: PermissionAuditActorContext,
  input: {
    permissionId: string;
    role?: ResourceRole;
    expiresAtProvided: boolean;
    expiresAt: Date | null;
    expectedVersion?: number;
    idempotencyKey?: string;
    now?: Date;
  }
): Promise<UpdatePermissionByIdResult> {
  const { user } = actor;
  if (input.role === undefined && !input.expiresAtProvided) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'At least one of role or expiresAt must be provided'
    );
  }

  const payloadHash = canonicalIdempotencyPayloadHash({
    permissionId: input.permissionId,
    role: input.role ?? null,
    expiresAtProvided: input.expiresAtProvided,
    expiresAt: input.expiresAt ? input.expiresAt.toISOString() : null,
    expectedVersion: input.expectedVersion === undefined ? 'omitted' : input.expectedVersion,
  });

  return withTenantTransaction(db, user.tenantId, async (tx) => {
    if (input.idempotencyKey) {
      await lockIdempotencyKey(tx, user.tenantId, input.idempotencyKey);
    }
    await lockTenantFolderHierarchy(tx, user.tenantId);

    const permPeek = await tx
      .selectFrom('permissions')
      .select(['grantee_type', 'grantee_id'])
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', input.permissionId)
      .executeTakeFirst();
    if (!permPeek) {
      const liveActor = await lockAndLoadLiveActorOnlyInTx(tx, user.tenantId, user);
      if (!input.idempotencyKey) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Permission not found');
      }
      const existingIdem = await readIdempotencyRecordInTx(
        tx,
        liveActor.tenantId,
        input.idempotencyKey
      );
      if (
        !existingIdem ||
        existingIdem.actor_id !== liveActor.id ||
        existingIdem.action !== IDEMPOTENCY_ACTION_PERMISSION_UPDATE
      ) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Permission not found');
      }
      const replay = existingIdem.result_json as unknown as UpdatePermissionIdempotencyRecord;
      if (replay.id !== input.permissionId) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Permission not found');
      }
      const postLockNow = input.now ?? (await readDbClockTimestampInTx(tx));
      const access = await resolveTargetAccess(
        tx,
        liveActor,
        replay.targetType,
        replay.targetId,
        { asOf: postLockNow }
      );
      if (!access || !access.exists || access.deletedAt !== null) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
      }
      if (access.accessMode !== 'full' || !can(access.capabilities, 'permission.manage')) {
        throw new OltpDomainError(
          'MANAGE_PERMISSION_REQUIRED',
          403,
          'Only co_owner or owner can update permissions'
        );
      }
      if (replay.wasOwnerChange) {
        const callerCanGrantOwner =
          access.effectiveRole === 'owner' ||
          (isTenantAdmin(liveActor) &&
            capabilitiesForRole('owner').every((cap) => can(access.capabilities, cap)));
        if (!callerCanGrantOwner) {
          throw new OltpDomainError(
            'FORBIDDEN',
            403,
            'Only owner can grant or modify owner permissions'
          );
        }
      }
      if (existingIdem.payload_hash !== payloadHash) {
        throw new OltpDomainError(
          'IDEMPOTENCY_CONFLICT',
          409,
          `Idempotency key reused with different ${IDEMPOTENCY_ACTION_PERMISSION_UPDATE} payload`
        );
      }
      return {
        id: replay.id,
        targetType: replay.targetType,
        targetId: replay.targetId,
        granteeType: replay.granteeType,
        granteeId: replay.granteeId,
        role: null,
        version: null,
        expiresAt: null,
        replayed: true,
        currentState: 'deleted',
      };
    }

    const { liveActor, granteeUser, lockedGranteeUserIds } =
      await lockAndLoadLiveActorAndGranteesInTx(tx, user.tenantId, user, {
        granteeType: permPeek.grantee_type,
        granteeId: permPeek.grantee_id,
      });
    const liveActorCtx: PermissionAuditActorContext = { ...actor, user: liveActor };
    // Global lock order: oltp_idempotency -> oltp_folder_hierarchy -> users -> tenants -> permissions.
    await lockTenantRowInTx(tx, liveActor.tenantId);

    const perm = await tx
      .selectFrom('permissions')
      .select([
        'id',
        'target_type',
        'target_id',
        'grantee_type',
        'grantee_id',
        'role',
        'version',
        'expires_at',
      ])
      .where('tenant_id', '=', liveActor.tenantId)
      .where('id', '=', input.permissionId)
      .forUpdate()
      .executeTakeFirst();
    if (!perm) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Permission not found');
    }

    const postLockNow = input.now ?? (await readDbClockTimestampInTx(tx));
    const access = await resolveTargetAccess(tx, liveActor, perm.target_type, perm.target_id, {
      asOf: postLockNow,
    });
    if (!access || !access.exists || access.deletedAt !== null) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
    }
    if (access.accessMode !== 'full' || !can(access.capabilities, 'permission.manage')) {
      throw new OltpDomainError(
        'MANAGE_PERMISSION_REQUIRED',
        403,
        'Only co_owner or owner can update permissions'
      );
    }

    const callerCanGrantOwner =
      access.effectiveRole === 'owner' ||
      (isTenantAdmin(liveActor) &&
        capabilitiesForRole('owner').every((cap) => can(access.capabilities, cap)));

    const nextRole = input.role ?? perm.role;
    const isOwnerChange = nextRole === 'owner' || perm.role === 'owner';
    if ((input.role !== undefined || input.expiresAtProvided) && isOwnerChange) {
      if (!callerCanGrantOwner) {
        throw new OltpDomainError(
          'FORBIDDEN',
          403,
          'Only owner can grant or modify owner permissions'
        );
      }
    }

    if (input.idempotencyKey) {
      const existingIdem = await readIdempotencyRecordInTx(
        tx,
        liveActor.tenantId,
        input.idempotencyKey
      );
      if (existingIdem) {
        assertIdempotencyRecordMatches(existingIdem, {
          actorId: liveActor.id,
          action: IDEMPOTENCY_ACTION_PERMISSION_UPDATE,
          payloadHash,
        });
        const replay = existingIdem.result_json as unknown as UpdatePermissionIdempotencyRecord;
        if (replay.wasOwnerChange && !callerCanGrantOwner) {
          throw new OltpDomainError(
            'FORBIDDEN',
            403,
            'Only owner can grant or modify owner permissions'
          );
        }
        return {
          id: perm.id,
          targetType: perm.target_type,
          targetId: perm.target_id,
          granteeType: perm.grantee_type,
          granteeId: perm.grantee_id,
          role: perm.role,
          version: Number(perm.version),
          expiresAt: perm.expires_at ? new Date(perm.expires_at).toISOString() : null,
          replayed: true,
          currentState: 'active',
        };
      }
    }

    if (!input.idempotencyKey) {
      throw new OltpDomainError(
        'IDEMPOTENCY_KEY_REQUIRED',
        400,
        'Idempotency-Key is required'
      );
    }

    if (input.expectedVersion === undefined) {
      throw new OltpDomainError(
        'EXPECTED_VERSION_REQUIRED',
        400,
        'expectedVersion is required'
      );
    }
    if (Number(perm.version) !== input.expectedVersion) {
      throw new OltpDomainError('VERSION_CONFLICT', 409, 'Permission version conflict', {
        details: {
          currentVersion: Number(perm.version),
          currentRole: perm.role,
          currentExpiresAt: perm.expires_at
            ? new Date(perm.expires_at).toISOString()
            : null,
        },
      });
    }

    if (perm.target_type === 'file' && FILE_FORBIDDEN_ROLES.has(nextRole)) {
      throw new OltpDomainError(
        'INVALID_ROLE',
        400,
        'Uploader roles cannot be granted on files'
      );
    }
    if (input.role !== undefined && isAdvancedResourceRole(nextRole)) {
      const advancedRolesEnabled = await loadAdvancedRolesEnabledInTx(tx, liveActor.tenantId);
      if (!advancedRolesEnabled) {
        throw new OltpDomainError(
          'ADVANCED_ROLES_DISABLED',
          403,
          'Advanced roles are disabled for this tenant'
        );
      }
    }

    let isExternalShare = false;
    if (perm.grantee_type === 'user') {
      if (granteeUser?.user_type === 'guest') {
        isExternalShare = true;
        if (
          input.role !== undefined &&
          (nextRole === 'owner' ||
            nextRole === 'co_owner' ||
            isAdvancedResourceRole(nextRole))
        ) {
          throw new OltpDomainError(
            'GUEST_ROLE_RESTRICTED',
            403,
            'Requested role is not allowed for guest accounts'
          );
        }
      }
    } else {
      isExternalShare = await isGroupContainingExternalGuestsInTx(
        tx,
        liveActor.tenantId,
        perm.grantee_id
      );
    }

    const now = postLockNow;
    const previousExpiresAt = perm.expires_at ? new Date(perm.expires_at) : null;
    const nextExpiresAt = input.expiresAtProvided ? input.expiresAt : previousExpiresAt;

    if (perm.role === 'owner' && (nextRole !== 'owner' || nextExpiresAt !== null)) {
      const remainingOwners = await countEffectiveOwners(
        tx,
        liveActor.tenantId,
        perm.target_type,
        perm.target_id,
        access.folderId,
        perm.id
      );
      if (remainingOwners < 1) {
        throw new OltpDomainError(
          'LAST_OWNER_LOCKOUT',
          409,
          'Cannot remove or expire the last permanent owner of this resource'
        );
      }
    }

    if (isExternalShare || input.expiresAtProvided) {
      const policy = await loadExternalShareExpiryPolicyStrictInTx(tx, liveActor.tenantId);
      const validation = validateExternalShareExpiresAt({
        policy,
        isExternalShare,
        expiresAt: nextExpiresAt,
        now,
        preserveExistingExpiry: !input.expiresAtProvided,
      });
      if (!validation.ok) {
        throw new OltpDomainError(validation.code, 400, validation.message);
      }
    }

    const wasExpired =
      previousExpiresAt !== null && previousExpiresAt.getTime() <= now.getTime();
    const isNowActive =
      nextExpiresAt === null || nextExpiresAt.getTime() > now.getTime();
    const updatedPerm = await updatePermissionRoleOptimisticallyInTx(tx, {
      tenantId: liveActor.tenantId,
      id: perm.id,
      expectedVersion: perm.version,
      role: nextRole,
      ...(input.expiresAtProvided ? { expiresAt: nextExpiresAt } : {}),
      ...(wasExpired && isNowActive ? { reactivatedAt: now } : {}),
      grantedBy: liveActor.id,
      updatedAt: now,
    });
    if (!updatedPerm) {
      throw new OltpDomainError('VERSION_CONFLICT', 409, 'Permission version conflict');
    }

    await bumpAffectedPermissionEpochsInTx(
      tx,
      liveActor.tenantId,
      perm.grantee_type,
      perm.grantee_id,
      now,
      lockedGranteeUserIds
    );

    const syncFolderId = perm.target_type === 'folder' ? perm.target_id : access.folderId;
    await lockTenantSyncFeed(tx, liveActor.tenantId);
    await tx
      .insertInto('sync_changes')
      .values({
        tenant_id: liveActor.tenantId,
        entity_type: 'permission',
        entity_id: perm.id,
        folder_id: syncFolderId,
        action:
          perm.role !== nextRole ? 'permission.revoke' : 'permission.grant',
        payload_json: {
          permissionId: perm.id,
          targetType: perm.target_type,
          targetId: perm.target_id,
          granteeType: perm.grantee_type,
          granteeId: perm.grantee_id,
          role: nextRole,
          previousRole: perm.role,
          expiresAt: nextExpiresAt ? nextExpiresAt.toISOString() : null,
          previousExpiresAt: previousExpiresAt ? previousExpiresAt.toISOString() : null,
        },
      })
      .execute();

    const operationId = `web-${crypto.randomUUID()}`;
    await recordPermissionAuditAndOutboxInTx(tx, deps, {
      operationId,
      actor: liveActorCtx,
      action: 'permission.updated',
      targetType: perm.target_type,
      targetId: perm.target_id,
      classification: access.classification,
      metadata: {
        permissionId: perm.id,
        granteeType: perm.grantee_type,
        granteeId: perm.grantee_id,
        granteeKind: granteeKindLabel(perm.grantee_type, isExternalShare),
        role: nextRole,
        previousRole: perm.role,
        expiresAt: nextExpiresAt ? nextExpiresAt.toISOString() : null,
        previousExpiresAt: previousExpiresAt ? previousExpiresAt.toISOString() : null,
      },
    });

    const resultRecord: UpdatePermissionIdempotencyRecord = {
      id: perm.id,
      targetType: perm.target_type,
      targetId: perm.target_id,
      granteeType: perm.grantee_type,
      granteeId: perm.grantee_id,
      role: nextRole,
      version: Number(updatedPerm.version),
      expiresAt: nextExpiresAt ? nextExpiresAt.toISOString() : null,
      wasOwnerChange: isOwnerChange,
    };
    await recordOperationIdempotencyInTx(tx, {
      tenantId: liveActor.tenantId,
      idempotencyKey: input.idempotencyKey,
      actorId: liveActor.id,
      operationId,
      action: IDEMPOTENCY_ACTION_PERMISSION_UPDATE,
      payloadHash,
      resultJson: { ...resultRecord },
    });

    return {
      id: resultRecord.id,
      targetType: resultRecord.targetType,
      targetId: resultRecord.targetId,
      granteeType: resultRecord.granteeType,
      granteeId: resultRecord.granteeId,
      role: resultRecord.role,
      version: resultRecord.version,
      expiresAt: resultRecord.expiresAt,
      replayed: false,
    };
  });
}

export async function revokePermissionById(
  db: Kysely<OltpDatabase>,
  deps: PermissionRepositoryDeps,
  actor: PermissionAuditActorContext,
  input: {
    permissionId: string;
    expectedVersion?: number;
    idempotencyKey?: string;
    now?: Date;
  }
): Promise<{ id: string; replayed: boolean }> {
  const { user } = actor;
  const payloadHash = canonicalIdempotencyPayloadHash({
    permissionId: input.permissionId,
    expectedVersion: input.expectedVersion === undefined ? 'omitted' : input.expectedVersion,
  });

  return withTenantTransaction(db, user.tenantId, async (tx) => {
    if (input.idempotencyKey) {
      await lockIdempotencyKey(tx, user.tenantId, input.idempotencyKey);
    }
    await lockTenantFolderHierarchy(tx, user.tenantId);

    const permPeek = await tx
      .selectFrom('permissions')
      .select(['grantee_type', 'grantee_id'])
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', input.permissionId)
      .executeTakeFirst();
    if (!permPeek) {
      const liveActor = await lockAndLoadLiveActorOnlyInTx(tx, user.tenantId, user);
      if (!input.idempotencyKey) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Permission not found');
      }
      const existingIdem = await readIdempotencyRecordInTx(
        tx,
        liveActor.tenantId,
        input.idempotencyKey
      );
      if (
        !existingIdem ||
        existingIdem.actor_id !== liveActor.id ||
        existingIdem.action !== IDEMPOTENCY_ACTION_PERMISSION_REVOKE
      ) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Permission not found');
      }
      const replay = existingIdem.result_json as unknown as RevokePermissionIdempotencyRecord;
      if (replay.id !== input.permissionId) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Permission not found');
      }
      const postLockNow = input.now ?? (await readDbClockTimestampInTx(tx));
      const access = await resolveTargetAccess(
        tx,
        liveActor,
        replay.targetType,
        replay.targetId,
        { asOf: postLockNow }
      );
      if (
        !access ||
        !access.exists ||
        (replay.targetType === 'file' && access.uploadState !== 'active')
      ) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
      }
      const targetTrashed = access.deletedAt !== null;
      let callerCanRevokeOwner: boolean;
      if (!targetTrashed) {
        if (access.accessMode !== 'full' || !can(access.capabilities, 'permission.manage')) {
          throw new OltpDomainError(
            'MANAGE_PERMISSION_REQUIRED',
            403,
            'Only co_owner or owner can revoke permissions'
          );
        }
        callerCanRevokeOwner = access.effectiveRole === 'owner' || isTenantAdmin(liveActor);
      } else {
        const trashedManageRole = isTenantAdmin(liveActor)
          ? 'owner'
          : await resolveTrashedPermissionManageRoleInTx(
              tx,
              liveActor.tenantId,
              liveActor.id,
              {
                targetType: replay.targetType,
                targetId: replay.targetId,
                folderId: access.folderId,
              },
              postLockNow
            );
        if (!trashedManageRole) {
          const validIds = [replay.id, replay.targetId]
            .map((raw) => validateTargetId(raw))
            .filter((v): v is string => v !== null);
          const err = new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
          attachHidden404Denial(err, {
            targetType: 'permission',
            targetId: validateTargetId(replay.id),
            targetIds: [...new Set(validIds)],
            reason: 'not_authorized_hidden',
          });
          throw err;
        }
        callerCanRevokeOwner = trashedManageRole === 'owner';
      }
      if (replay.revokedRole === 'owner' && !callerCanRevokeOwner) {
        throw new OltpDomainError(
          'FORBIDDEN',
          403,
          'Only owner can revoke an owner permission'
        );
      }
      if (existingIdem.payload_hash !== payloadHash) {
        throw new OltpDomainError(
          'IDEMPOTENCY_CONFLICT',
          409,
          `Idempotency key reused with different ${IDEMPOTENCY_ACTION_PERMISSION_REVOKE} payload`
        );
      }
      return { id: replay.id, replayed: true };
    }

    const { liveActor, lockedGranteeUserIds } = await lockAndLoadLiveActorAndGranteesInTx(
      tx,
      user.tenantId,
      user,
      { granteeType: permPeek.grantee_type, granteeId: permPeek.grantee_id }
    );
    const liveActorCtx: PermissionAuditActorContext = { ...actor, user: liveActor };
    // Global lock order: oltp_idempotency -> oltp_folder_hierarchy -> users -> tenants -> permissions.
    await lockTenantRowInTx(tx, liveActor.tenantId);

    const perm = await tx
      .selectFrom('permissions')
      .select([
        'id',
        'target_type',
        'target_id',
        'grantee_type',
        'grantee_id',
        'role',
        'version',
        'expires_at',
      ])
      .where('tenant_id', '=', liveActor.tenantId)
      .where('id', '=', input.permissionId)
      .forUpdate()
      .executeTakeFirst();
    if (!perm) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Permission not found');
    }

    const postLockNow = input.now ?? (await readDbClockTimestampInTx(tx));
    const access = await resolveTargetAccess(tx, liveActor, perm.target_type, perm.target_id, {
      asOf: postLockNow,
    });
    if (
      !access ||
      !access.exists ||
      (perm.target_type === 'file' && access.uploadState !== 'active')
    ) {
      throw new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
    }

    const targetTrashed = access.deletedAt !== null;
    let callerCanRevokeOwner: boolean;
    if (!targetTrashed) {
      if (access.accessMode !== 'full' || !can(access.capabilities, 'permission.manage')) {
        throw new OltpDomainError(
          'MANAGE_PERMISSION_REQUIRED',
          403,
          'Only co_owner or owner can revoke permissions'
        );
      }
      callerCanRevokeOwner = access.effectiveRole === 'owner' || isTenantAdmin(liveActor);
    } else {
      const trashedManageRole = isTenantAdmin(liveActor)
        ? 'owner'
        : await resolveTrashedPermissionManageRoleInTx(
            tx,
            liveActor.tenantId,
            liveActor.id,
            {
              targetType: perm.target_type,
              targetId: perm.target_id,
              folderId: access.folderId,
            },
            postLockNow
          );
      if (!trashedManageRole) {
        throw new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
      }
      callerCanRevokeOwner = trashedManageRole === 'owner';
    }

    if (perm.role === 'owner' && !callerCanRevokeOwner) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Only owner can revoke an owner permission'
      );
    }

    if (input.idempotencyKey) {
      const existingIdem = await readIdempotencyRecordInTx(
        tx,
        liveActor.tenantId,
        input.idempotencyKey
      );
      if (existingIdem) {
        assertIdempotencyRecordMatches(existingIdem, {
          actorId: liveActor.id,
          action: IDEMPOTENCY_ACTION_PERMISSION_REVOKE,
          payloadHash,
        });
        throw new OltpDomainError(
          'IDEMPOTENCY_CONFLICT',
          409,
          'Idempotency key conflicts with an active permission row'
        );
      }
    }

    if (!input.idempotencyKey) {
      throw new OltpDomainError(
        'IDEMPOTENCY_KEY_REQUIRED',
        400,
        'Idempotency-Key is required'
      );
    }

    if (input.expectedVersion === undefined) {
      throw new OltpDomainError(
        'EXPECTED_VERSION_REQUIRED',
        400,
        'expectedVersion is required'
      );
    }
    if (Number(perm.version) !== input.expectedVersion) {
      throw new OltpDomainError('VERSION_CONFLICT', 409, 'Permission version conflict', {
        details: {
          currentVersion: Number(perm.version),
          currentRole: perm.role,
        },
      });
    }

    if (perm.role === 'owner') {
      const remainingOwners = await countEffectiveOwners(
        tx,
        liveActor.tenantId,
        perm.target_type,
        perm.target_id,
        access.folderId,
        input.permissionId,
        { includeDeletedAncestors: targetTrashed }
      );
      if (remainingOwners < 1) {
        throw new OltpDomainError(
          'LAST_OWNER_LOCKOUT',
          409,
          'Cannot remove the last owner of this resource'
        );
      }
    }

    const now = postLockNow;
    const deletedPerm = await deletePermissionRowOptimisticallyInTx(tx, {
      tenantId: liveActor.tenantId,
      id: input.permissionId,
      expectedVersion: perm.version,
    });
    if (!deletedPerm) {
      throw new OltpDomainError('VERSION_CONFLICT', 409, 'Permission version conflict');
    }

    await bumpAffectedPermissionEpochsInTx(
      tx,
      liveActor.tenantId,
      perm.grantee_type,
      perm.grantee_id,
      now,
      lockedGranteeUserIds
    );

    const syncFolderId = perm.target_type === 'folder' ? perm.target_id : access.folderId;
    await lockTenantSyncFeed(tx, liveActor.tenantId);
    await tx
      .insertInto('sync_changes')
      .values({
        tenant_id: liveActor.tenantId,
        entity_type: 'permission',
        entity_id: input.permissionId,
        folder_id: syncFolderId,
        action: 'permission.revoke',
        payload_json: {
          permissionId: input.permissionId,
          targetType: perm.target_type,
          targetId: perm.target_id,
          granteeType: perm.grantee_type,
          granteeId: perm.grantee_id,
          revokedRole: perm.role,
        },
      })
      .execute();

    const operationId = `web-${crypto.randomUUID()}`;
    await recordPermissionAuditAndOutboxInTx(tx, deps, {
      operationId,
      actor: liveActorCtx,
      action: 'permission.revoked',
      targetType: perm.target_type,
      targetId: perm.target_id,
      classification: access.classification,
      metadata: {
        permissionId: input.permissionId,
        granteeType: perm.grantee_type,
        granteeId: perm.grantee_id,
        revokedRole: perm.role,
        previousExpiresAt: perm.expires_at ? new Date(perm.expires_at).toISOString() : null,
        targetTrashed,
      },
    });

    const resultRecord: RevokePermissionIdempotencyRecord = {
      id: input.permissionId,
      targetType: perm.target_type,
      targetId: perm.target_id,
      folderId: access.folderId,
      revokedRole: perm.role,
    };
    await recordOperationIdempotencyInTx(tx, {
      tenantId: liveActor.tenantId,
      idempotencyKey: input.idempotencyKey,
      actorId: liveActor.id,
      operationId,
      action: IDEMPOTENCY_ACTION_PERMISSION_REVOKE,
      payloadHash,
      resultJson: { ...resultRecord },
    });

    return { id: input.permissionId, replayed: false };
  });
}

/**
 * Individually revokes an active `file_share_grants` row (e.g. `external_partner`
 * grant created via Draflow `share_allow`) under strict global lock order:
 * `oltp_folder_hierarchy -> users (FOR NO KEY UPDATE) -> tenants -> file_share_grants`.
 * Prevents existence oracles for callers lacking full file visibility (`404`) and
 * requires `permission.manage` or tenant admin (`403`).
 */
export type ExternalPartnerShareGrantAccessDecision =
  | 'allow'
  | 'forbidden_manage'
  | 'hidden_404_denied'
  | 'not_found_deleted';

export function authorizeExternalPartnerShareGrantAccess(params: {
  user: OltpAuthUser;
  file: { deleted_at: Date | null; upload_state: string } | undefined;
  access: TargetMetadata | null;
}): ExternalPartnerShareGrantAccessDecision {
  if (isTenantAdmin(params.user)) {
    return 'allow';
  }
  if (
    !params.file ||
    params.file.deleted_at !== null ||
    params.file.upload_state !== 'active' ||
    !params.access ||
    !params.access.exists ||
    params.access.deletedAt !== null
  ) {
    return 'not_found_deleted';
  }
  if (params.access.accessMode !== 'full') {
    return 'hidden_404_denied';
  }
  if (!can(params.access.capabilities, 'permission.manage')) {
    return 'forbidden_manage';
  }
  return 'allow';
}

export async function revokeFileShareGrantById(
  db: Kysely<OltpDatabase>,
  deps: PermissionRepositoryDeps,
  actor: PermissionAuditActorContext,
  input: {
    grantId: string;
    idempotencyKey?: string;
    now?: Date;
  }
): Promise<{
  id: string;
  fileId: string;
  scope: 'external_partner';
  revokedAt: string;
  replayed: boolean;
}> {
  const { user } = actor;
  if (user.apiToken) {
    throw new OltpDomainError('FORBIDDEN', 403, 'API tokens cannot revoke share grants');
  }
  const payloadHash = canonicalIdempotencyPayloadHash({
    grantId: input.grantId,
  });

  return withTenantTransaction(db, user.tenantId, async (tx) => {
    if (input.idempotencyKey) {
      await lockIdempotencyKey(tx, user.tenantId, input.idempotencyKey);
    }
    await lockTenantFolderHierarchy(tx, user.tenantId);
    const actorRow = await sql<{
      id: string;
      tenant_id: string;
      email: string;
      role: OltpAuthUser['role'];
      user_type: 'member' | 'guest';
      status: OltpAuthUser['status'];
    }>`
      SELECT id, tenant_id, email, role, user_type, status
        FROM users
       WHERE tenant_id = ${user.tenantId}
         AND id = ${user.id}
       FOR NO KEY UPDATE
    `.execute(tx);
    const liveRow = actorRow.rows[0];
    if (!liveRow || liveRow.status !== 'active') {
      throw new OltpDomainError('FORBIDDEN', 403, 'Active user required');
    }
    const liveActor: OltpAuthUser = {
      ...user,
      id: liveRow.id,
      tenantId: liveRow.tenant_id,
      email: liveRow.email,
      role: liveRow.role,
      userType: liveRow.user_type,
      status: liveRow.status,
    };
    const liveActorCtx: PermissionAuditActorContext = { ...actor, user: liveActor };

    // Lock `tenants` before `file_share_grants` to enforce global lock order:
    // oltp_idempotency -> oltp_folder_hierarchy -> users -> tenants -> file_share_grants.
    await lockTenantRowInTx(tx, liveActor.tenantId);

    const grant = await tx
      .selectFrom('file_share_grants')
      .select(['id', 'file_id', 'scope', 'granted_by', 'expires_at', 'revoked_at'])
      .where('tenant_id', '=', liveActor.tenantId)
      .where('id', '=', input.grantId)
      .forUpdate()
      .executeTakeFirst();
    if (!grant || grant.scope !== 'external_partner') {
      throw new OltpDomainError(
        'SHARE_GRANT_NOT_FOUND',
        404,
        'External partner share grant not found'
      );
    }

    const postLockNow = input.now ?? (await readDbClockTimestampInTx(tx));

    const fileRow = await tx
      .selectFrom('files')
      .select(['id', 'folder_id', 'classification', 'deleted_at', 'upload_state'])
      .where('tenant_id', '=', liveActor.tenantId)
      .where('id', '=', grant.file_id)
      .executeTakeFirst();
    const access = await resolveTargetAccess(tx, liveActor, 'file', grant.file_id, {
      asOf: postLockNow,
    });
    const accessDecision = authorizeExternalPartnerShareGrantAccess({
      user: liveActor,
      file: fileRow,
      access,
    });
    if (accessDecision === 'not_found_deleted' || accessDecision === 'hidden_404_denied') {
      throw new OltpDomainError(
        'SHARE_GRANT_NOT_FOUND',
        404,
        'External partner share grant not found'
      );
    }
    if (accessDecision === 'forbidden_manage') {
      throw new OltpDomainError(
        'MANAGE_PERMISSION_REQUIRED',
        403,
        'Only co_owner, owner, or tenant admin can revoke share grants'
      );
    }

    if (input.idempotencyKey) {
      const existingIdem = await readIdempotencyRecordInTx(
        tx,
        liveActor.tenantId,
        input.idempotencyKey
      );
      if (existingIdem) {
        assertIdempotencyRecordMatches(existingIdem, {
          actorId: liveActor.id,
          action: IDEMPOTENCY_ACTION_SHARE_GRANT_REVOKE,
          payloadHash,
        });
        const replay = existingIdem.result_json as unknown as RevokeShareGrantIdempotencyRecord;
        return {
          id: replay.id,
          fileId: replay.fileId,
          scope: replay.scope,
          revokedAt: grant.revoked_at
            ? new Date(grant.revoked_at).toISOString()
            : replay.revokedAt,
          replayed: true,
        };
      }
    } else {
      throw new OltpDomainError(
        'IDEMPOTENCY_KEY_REQUIRED',
        400,
        'Idempotency-Key is required'
      );
    }

    if (grant.revoked_at !== null) {
      throw new OltpDomainError(
        'SHARE_GRANT_ALREADY_REVOKED',
        409,
        'Share grant is already revoked',
        { details: { revokedAt: new Date(grant.revoked_at).toISOString() } }
      );
    }

    const updated = await tx
      .updateTable('file_share_grants')
      .set({ revoked_at: postLockNow })
      .where('tenant_id', '=', liveActor.tenantId)
      .where('id', '=', grant.id)
      .where('scope', '=', 'external_partner')
      .where('revoked_at', 'is', null)
      .returning('id')
      .executeTakeFirst();
    if (!updated) {
      throw new OltpDomainError(
        'SHARE_GRANT_ALREADY_REVOKED',
        409,
        'Share grant is already revoked'
      );
    }

    await tx
      .updateTable('tenants')
      .set({
        authz_epoch: sql<string>`authz_epoch + 1`,
        updated_at: postLockNow,
      })
      .where('id', '=', liveActor.tenantId)
      .execute();

    await lockTenantSyncFeed(tx, liveActor.tenantId);
    await tx
      .insertInto('sync_changes')
      .values({
        tenant_id: liveActor.tenantId,
        entity_type: 'file',
        entity_id: grant.file_id,
        folder_id: fileRow?.folder_id ?? null,
        action: 'share_grant.revoke',
        payload_json: {
          grantId: grant.id,
          fileId: grant.file_id,
          scope: grant.scope,
          revokedAt: postLockNow.toISOString(),
        },
      })
      .execute();

    const operationId = `web-${crypto.randomUUID()}`;
    await recordPermissionAuditAndOutboxInTx(tx, deps, {
      operationId,
      actor: liveActorCtx,
      action: 'share_grant.revoked',
      targetType: 'file',
      targetId: grant.file_id,
      classification: fileRow?.classification,
      metadata: {
        grantId: grant.id,
        scope: grant.scope,
        previousExpiresAt: grant.expires_at ? new Date(grant.expires_at).toISOString() : null,
        revokedAt: postLockNow.toISOString(),
      },
    });

    const resultRecord: RevokeShareGrantIdempotencyRecord = {
      id: grant.id,
      fileId: grant.file_id,
      scope: 'external_partner',
      revokedAt: postLockNow.toISOString(),
    };
    await recordOperationIdempotencyInTx(tx, {
      tenantId: liveActor.tenantId,
      idempotencyKey: input.idempotencyKey,
      actorId: liveActor.id,
      operationId,
      action: IDEMPOTENCY_ACTION_SHARE_GRANT_REVOKE,
      payloadHash,
      resultJson: { ...resultRecord },
    });

    return {
      ...resultRecord,
      replayed: false,
    };
  });
}
