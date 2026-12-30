import crypto from 'node:crypto';
import { sql, type Kysely, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import { authorize, type ResourceSnapshot } from '@accesskit/core';
import { listPresenterOf } from '@accesskit/enforcement';
import { protectRead, validateWrite } from '@accesskit/protector-json';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import {
  API_TOKEN_SCOPE_REQUIRED_CAPABILITY,
  formatApiTokenPermissionSummary,
  isApiTokenBearerAttempt,
  mintRawApiToken,
  parseStoredApiTokenScopes,
  tokenHasScope,
  validateCreateApiTokenInput,
  type ApiTokenContext,
  type ApiTokenPermissionSummary,
  type ApiTokenScope,
} from '../domain/api-tokens.js';
import { can, isTenantAdmin } from '../domain/capabilities.js';
import { sha256Hex } from '../domain/oidc.js';
import {
  assertAuditCapacityAvailable,
  enqueueOutboxEvent,
  recordAuditLog,
  type AuditScopeSnapshot,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import {
  compileTenantAccessKitBundle,
  formatAccessEpoch,
  toPrincipalSnapshot,
} from '../security/accesskit-policy.js';
import {
  emitSecurityOperationalLog,
  type SecurityOperationalLogSink,
} from '../security/denial-audit.js';
import { canonicalIdempotencyPayloadHash } from '../security/idempotency.js';
import {
  isFolderInTokenScopeInTx,
  resolveTargetAccess,
  type OltpAuthUser,
} from './authorization-repository.js';
import { lockIdempotencyKey, lockTenantFolderHierarchy, OltpDomainError } from './folder-repository.js';
import {
  assertIdempotencyRecordMatches,
  insertIdempotencyRecordInTx,
  readIdempotencyRecordInTx,
} from './idempotency-repository.js';

export interface ApiTokenDeps {
  boss?: PgBoss;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
}

export interface ApiTokenDto {
  id: string;
  userId: string;
  name: string;
  purpose: string;
  tokenPrefix: string;
  scopes: ApiTokenScope[];
  folderIds: string[];
  includeSubfolders: boolean;
  expiresAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  rotatedFromId: string | null;
  createdAt: string;
  status: 'active' | 'revoked' | 'expired';
  summary: ApiTokenPermissionSummary;
}

export interface FileVersionListItemDto {
  versionId: string;
  versionNum: number;
  sizeBytes: number;
  contentSha256: string;
  createdBy: string;
  createdAt: string;
}

interface ApiTokenRowShape {
  id: string;
  tenant_id: string;
  user_id: string;
  name: string;
  purpose: string;
  token_prefix: string;
  scopes: string[];
  folder_ids: string[];
  include_subfolders: boolean;
  expires_at: Date;
  last_used_at: Date | null;
  revoked_at: Date | null;
  revoked_by: string | null;
  rotated_from_id: string | null;
  created_at: Date;
}

function tokenStatusOf(row: Pick<ApiTokenRowShape, 'revoked_at' | 'expires_at'>, nowMs: number): 'active' | 'revoked' | 'expired' {
  if (row.revoked_at !== null) return 'revoked';
  if (row.expires_at.getTime() <= nowMs) return 'expired';
  return 'active';
}

function toAccessKitTokenResource(row: ApiTokenRowShape): ResourceSnapshot {
  return {
    type: 'api_token',
    id: row.id,
    tenantId: row.tenant_id,
    version: '1',
    attributes: {
      ownerId: row.user_id,
      revoked: row.revoked_at !== null,
    },
  };
}

function toAccessKitTokenSource(row: ApiTokenRowShape, nowMs: number) {
  const scopes = parseStoredApiTokenScopes(row.scopes);
  const status = tokenStatusOf(row, nowMs);
  return {
    type: 'api_token',
    id: row.id,
    tenantId: row.tenant_id,
    version: '1',
    values: {
      id: row.id,
      userId: row.user_id,
      name: row.name,
      purpose: row.purpose,
      tokenPrefix: row.token_prefix,
      scopesJson: JSON.stringify(scopes),
      folderIdsJson: JSON.stringify(row.folder_ids),
      includeSubfolders: row.include_subfolders,
      expiresAt: row.expires_at.toISOString(),
      lastUsedAt: row.last_used_at ? row.last_used_at.toISOString() : '',
      revokedAt: row.revoked_at ? row.revoked_at.toISOString() : '',
      rotatedFromId: row.rotated_from_id ?? '',
      createdAt: row.created_at.toISOString(),
      status,
    },
  };
}

function parseProjectedTokenDto(rawJsonBytes: Uint8Array): ApiTokenDto {
  const parsed = JSON.parse(new TextDecoder().decode(rawJsonBytes)) as {
    id: string;
    userId: string;
    name: string;
    purpose: string;
    tokenPrefix: string;
    scopesJson: string;
    folderIdsJson: string;
    includeSubfolders: boolean;
    expiresAt: string;
    lastUsedAt: string;
    revokedAt: string;
    rotatedFromId: string;
    createdAt: string;
    status: 'active' | 'revoked' | 'expired';
  };
  const scopes = parseStoredApiTokenScopes(JSON.parse(parsed.scopesJson) as string[]);
  const folderIds = JSON.parse(parsed.folderIdsJson) as string[];
  return {
    id: parsed.id,
    userId: parsed.userId,
    name: parsed.name,
    purpose: parsed.purpose,
    tokenPrefix: parsed.tokenPrefix,
    scopes,
    folderIds,
    includeSubfolders: parsed.includeSubfolders,
    expiresAt: parsed.expiresAt,
    lastUsedAt: parsed.lastUsedAt || null,
    revokedAt: parsed.revokedAt || null,
    rotatedFromId: parsed.rotatedFromId || null,
    createdAt: parsed.createdAt,
    status: parsed.status,
    summary: formatApiTokenPermissionSummary({
      scopes,
      folderIds,
      includeSubfolders: parsed.includeSubfolders,
      expiresAt: parsed.expiresAt,
    }),
  };
}

async function loadLivePrincipalInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  options?: { lockUserForShare?: boolean }
): Promise<{ user: OltpAuthUser; epoch: string }> {
  let row:
    | {
        id: string;
        tenant_id: string;
        email: string;
        role: OltpAuthUser['role'];
        user_type: OltpAuthUser['userType'];
        status: OltpAuthUser['status'];
        permission_epoch: string;
        authz_epoch: string;
      }
    | undefined;
  if (options?.lockUserForShare) {
    // Strict lock order: users (FOR SHARE) -> tenants (read authz_epoch).
    const userRow = await tx
      .selectFrom('users')
      .select(['id', 'tenant_id', 'email', 'role', 'user_type', 'status', 'permission_epoch'])
      .where('tenant_id', '=', tenantId)
      .where('id', '=', userId)
      .forShare()
      .executeTakeFirst();
    if (userRow) {
      const tenantRow = await tx
        .selectFrom('tenants')
        .select('authz_epoch')
        .where('id', '=', tenantId)
        .executeTakeFirst();
      if (tenantRow) {
        row = { ...userRow, authz_epoch: tenantRow.authz_epoch };
      }
    }
  } else {
    row = await tx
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
  }
  if (!row || row.status !== 'active') {
    throw new OltpDomainError('UNAUTHORIZED', 401, 'Active user required');
  }
  if (row.user_type === 'guest') {
    throw new OltpDomainError('GUEST_FORBIDDEN', 403, 'Guest accounts cannot manage API tokens');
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

async function recordApiTokenAuditAndOutboxInTx(
  tx: Transaction<OltpDatabase>,
  deps: ApiTokenDeps,
  input: {
    tenantId: string;
    actorId: string | null;
    actorEmail: string | null;
    actorIp?: string | null;
    correlationId?: string;
    operationId?: string;
    action: string;
    targetId: string;
    status: 'allowed' | 'blocked' | 'failed';
    metadata: Record<string, unknown>;
  }
): Promise<void> {
  const operationId = input.operationId ?? `apitok-${crypto.randomUUID()}`;
  const scope: AuditScopeSnapshot = {
    tenantId: input.tenantId,
    targetType: 'api_token',
    targetId: input.targetId,
    actorId: input.actorId ?? 'system:api_token',
    classification: 'internal',
    capturedAt: new Date().toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: input.tenantId,
    operationId,
    actorId: input.actorId,
    actorEmail: input.actorEmail,
    actorIp: input.actorIp ?? null,
    action: input.action,
    targetType: 'api_token',
    targetId: input.targetId,
    status: input.status,
    correlationId: input.correlationId ?? null,
    scopeSnapshot: scope,
    metadata: input.metadata,
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: input.tenantId,
      operationId,
      sink: 'retraced',
      eventType: input.action,
      scopeSnapshot: scope,
      payload: {
        operationId,
        action: input.action,
        status: input.status,
        targetType: 'api_token',
        targetId: input.targetId,
        actorId: input.actorId,
        ...input.metadata,
      },
    },
    deps.boss,
    { capacityPolicy: deps.auditCapacityPolicy }
  );
}

export async function recordApiTokenAccessDenied(
  db: Kysely<OltpDatabase>,
  input: {
    user: OltpAuthUser;
    routeTemplate: string;
    requiredScope?: string | null;
    reasonCode: string;
    correlationId?: string;
    actorIp?: string | null;
    targetId?: string | null;
    targetIds?: readonly string[];
    targetType?: string;
    operationKind?: 'read' | 'write';
    onSecurityOperationalLog?: SecurityOperationalLogSink;
  }
): Promise<void> {
  const token = input.user.apiToken;
  await withTenantTransaction(db, input.user.tenantId, async (tx) => {
    const validatedTargetIds = input.targetIds ? [...new Set(input.targetIds)].slice(0, 2_000) : [];
    const targetId = input.targetId ?? token?.id ?? 'unknown';
    const targetType = input.targetId ? (input.targetType ?? 'api_token') : 'api_token';
    await recordAuditLog(tx, {
      tenantId: input.user.tenantId,
      operationId: `apitok-deny-${crypto.randomUUID()}`,
      actorId: input.user.id,
      actorEmail: input.user.email,
      actorIp: input.actorIp ?? null,
      action: 'api_token.access.denied',
      targetType,
      targetId,
      status: 'blocked',
      correlationId: input.correlationId ?? null,
      scopeSnapshot: {
        tenantId: input.user.tenantId,
        targetType,
        targetId,
        actorId: input.user.id,
        classification: 'internal',
        capturedAt: new Date().toISOString(),
      },
      metadata: {
        tokenId: token?.id ?? null,
        tokenPrefix: token?.tokenPrefix ?? null,
        routeTemplate: input.routeTemplate,
        requiredScope: input.requiredScope ?? null,
        reasonCode: input.reasonCode,
        ...(input.operationKind ? { operationKind: input.operationKind } : {}),
        ...(input.targetType && input.targetType !== targetType
          ? { resourceTargetType: input.targetType }
          : {}),
        ...(validatedTargetIds.length > 0 ? { targetIds: validatedTargetIds } : {}),
      },
    });
  }).catch(() => {
    emitSecurityOperationalLog(
      {
        event: 'security.denial_audit_failed',
        routeTemplate: input.routeTemplate,
        reasonCode: input.reasonCode,
        correlationId: input.correlationId,
      },
      input.onSecurityOperationalLog
    );
  });
}

/**
 * Strict fail-closed variant of {@link recordApiTokenAccessDenied} for mandatory
 * security/MCP denial boundaries (`DAT-03` / `OBS-01` / `AC-22`). Enforces audit
 * capacity, writes `audit_logs` and `outbox_events` (`sink: 'retraced'`) atomically,
 * and propagates persistence failures to the caller instead of swallowing them.
 */
export async function recordApiTokenAccessDeniedStrict(
  db: Kysely<OltpDatabase>,
  input: {
    user: OltpAuthUser;
    routeTemplate: string;
    requiredScope?: string | null;
    reasonCode: string;
    correlationId?: string;
    actorIp?: string | null;
    targetId?: string | null;
    targetIds?: readonly string[];
    targetType?: string;
    operationKind?: 'read' | 'write';
    boss?: PgBoss;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  }
): Promise<void> {
  const token = input.user.apiToken;
  await withTenantTransaction(db, input.user.tenantId, async (tx) => {
    await assertAuditCapacityAvailable(
      tx,
      input.user.tenantId,
      input.auditCapacityPolicy,
      'retraced'
    );
    const validatedTargetIds = input.targetIds ? [...new Set(input.targetIds)].slice(0, 2_000) : [];
    const targetId = input.targetId ?? token?.id ?? 'unknown';
    const targetType = input.targetId ? (input.targetType ?? 'api_token') : 'api_token';
    const operationId = `apitok-deny-${crypto.randomUUID()}`;
    const scopeSnapshot: AuditScopeSnapshot = {
      tenantId: input.user.tenantId,
      targetType,
      targetId,
      actorId: input.user.id,
      classification: 'internal',
      capturedAt: new Date().toISOString(),
    };
    await recordAuditLog(tx, {
      tenantId: input.user.tenantId,
      operationId,
      actorId: input.user.id,
      actorEmail: input.user.email,
      actorIp: input.actorIp ?? null,
      action: 'api_token.access.denied',
      targetType,
      targetId,
      status: 'blocked',
      correlationId: input.correlationId ?? null,
      scopeSnapshot,
      metadata: {
        tokenId: token?.id ?? null,
        tokenPrefix: token?.tokenPrefix ?? null,
        routeTemplate: input.routeTemplate,
        requiredScope: input.requiredScope ?? null,
        reasonCode: input.reasonCode,
        ...(input.operationKind ? { operationKind: input.operationKind } : {}),
        ...(input.targetType && input.targetType !== targetType
          ? { resourceTargetType: input.targetType }
          : {}),
        ...(validatedTargetIds.length > 0 ? { targetIds: validatedTargetIds } : {}),
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: input.user.tenantId,
        operationId,
        eventType: 'api_token.access.denied',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: input.user.id,
          tokenId: token?.id ?? null,
          tokenPrefix: token?.tokenPrefix ?? null,
          routeTemplate: input.routeTemplate,
          requiredScope: input.requiredScope ?? null,
          reasonCode: input.reasonCode,
          status: 'blocked',
        },
      },
      input.boss,
      { capacityPolicy: input.auditCapacityPolicy }
    );
  });
}

export type ApiTokenAuthResult =
  | { ok: true; user: OltpAuthUser }
  | { ok: false; status: 401 | 403; code: string; message: string };

/**
 * Authenticates a raw Bearer `fls_...` API token strictly via SHA-256 hash lookup
 * (`SECURITY DEFINER` pre-tenant helper) and returns an `OltpAuthUser` carrying the
 * immutable `ApiTokenContext`. Never trusts client-supplied `X-Tenant-Id`.
 */
export async function authenticateApiToken(
  db: Kysely<OltpDatabase>,
  rawToken: string
): Promise<ApiTokenAuthResult> {
  if (!rawToken || !rawToken.startsWith('fls_') || rawToken.length < 20) {
    return {
      ok: false,
      status: 401,
      code: 'INVALID_API_TOKEN',
      message: 'Invalid API token',
    };
  }
  const tokenHash = await sha256Hex(rawToken);
  const lookup = await sql<{ id: string; tenant_id: string; user_id: string }>`
    SELECT id, tenant_id, user_id
      FROM public.lookup_api_token_by_hash(${tokenHash})
  `.execute(db);
  const hit = lookup.rows[0];
  if (!hit) {
    return {
      ok: false,
      status: 401,
      code: 'TOKEN_EXPIRED_OR_REVOKED',
      message: 'API token is invalid, expired, or revoked',
    };
  }

  return withTenantTransaction(db, hit.tenant_id, async (tx): Promise<ApiTokenAuthResult> => {
    const row = await tx
      .selectFrom('api_tokens as t')
      .innerJoin('users as u', (join) =>
        join.onRef('u.tenant_id', '=', 't.tenant_id').onRef('u.id', '=', 't.user_id')
      )
      .select([
        't.id',
        't.tenant_id',
        't.token_prefix',
        't.scopes',
        't.folder_ids',
        't.include_subfolders',
        't.expires_at',
        't.revoked_at',
        't.last_used_at',
        'u.id as user_id',
        'u.email',
        'u.role',
        'u.user_type',
        'u.status',
      ])
      .where('t.tenant_id', '=', hit.tenant_id)
      .where('t.id', '=', hit.id)
      .where('t.token_hash', '=', tokenHash)
      .executeTakeFirst();

    if (!row || row.revoked_at !== null || row.expires_at.getTime() <= Date.now()) {
      return {
        ok: false,
        status: 401,
        code: 'TOKEN_EXPIRED_OR_REVOKED',
        message: 'API token is invalid, expired, or revoked',
      };
    }
    if (row.status !== 'active') {
      return {
        ok: false,
        status: 403,
        code: 'ACCOUNT_SUSPENDED',
        message: 'Token owner account is suspended',
      };
    }
    if (row.user_type === 'guest') {
      return {
        ok: false,
        status: 403,
        code: 'GUEST_FORBIDDEN',
        message: 'Guest accounts cannot use API tokens',
      };
    }

    const scopes = parseStoredApiTokenScopes(row.scopes);
    const folderIds = Array.isArray(row.folder_ids)
      ? row.folder_ids.filter((id): id is string => typeof id === 'string' && id.trim().length > 0)
      : [];
    if (scopes.length === 0 || folderIds.length === 0) {
      return {
        ok: false,
        status: 403,
        code: 'TOKEN_INVALID_SCOPE',
        message: 'API token has no valid scopes or target folders',
      };
    }

    // Throttle `last_used_at` writes to at most once every 60 seconds per token.
    if (row.last_used_at === null || Date.now() - row.last_used_at.getTime() >= 60_000) {
      await sql`
        UPDATE api_tokens
           SET last_used_at = now()
         WHERE tenant_id = ${row.tenant_id}
           AND id = ${row.id}
           AND revoked_at IS NULL
           AND expires_at > now()
           AND (last_used_at IS NULL OR last_used_at < now() - interval '60 seconds')
      `.execute(tx);
    }

    const apiToken: ApiTokenContext = Object.freeze({
      id: row.id,
      tokenPrefix: row.token_prefix,
      scopes: Object.freeze(scopes),
      folderIds: Object.freeze(folderIds),
      includeSubfolders: Boolean(row.include_subfolders),
      expiresAt: row.expires_at.toISOString(),
    });

    return {
      ok: true,
      user: {
        id: row.user_id,
        tenantId: row.tenant_id,
        email: row.email,
        role: row.role,
        userType: row.user_type,
        status: row.status,
        apiToken,
      },
    };
  });
}

export { isApiTokenBearerAttempt };

export type LiveApiTokenVerificationResult =
  | { ok: true; token: ApiTokenContext }
  | { ok: false; status: 401 | 403 | 404; code: string; message: string };

/**
 * Re-verifies an API token live inside an existing transaction (used during upload
 * commit, chunk put, content delivery, and Data Plane Gateway reauthorization).
 */
export async function verifyApiTokenLiveInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    tokenId: string;
    userId: string;
    requiredScope: ApiTokenScope;
    folderId: string | null;
    /**
     * When `'share'`, holds a `FOR SHARE` row lock on `api_tokens` through the end of
     * the transaction so concurrent `revokeApiToken`/`rotateApiToken` (`FOR UPDATE`)
     * cannot complete before an already-authorized commit/delivery finishes.
     */
    lockMode?: 'none' | 'share';
  }
): Promise<LiveApiTokenVerificationResult> {
  if (input.lockMode === 'share') {
    await sql`
      SELECT 1
        FROM api_tokens
       WHERE tenant_id = ${input.tenantId}
         AND id = ${input.tokenId}
         AND user_id = ${input.userId}
         FOR SHARE
    `.execute(tx);
  }

  const row = await tx
    .selectFrom('api_tokens as t')
    .innerJoin('users as u', (join) =>
      join.onRef('u.tenant_id', '=', 't.tenant_id').onRef('u.id', '=', 't.user_id')
    )
    .select([
      't.id',
      't.token_prefix',
      't.scopes',
      't.folder_ids',
      't.include_subfolders',
      't.expires_at',
      't.revoked_at',
      'u.status as user_status',
      'u.user_type',
    ])
    .where('t.tenant_id', '=', input.tenantId)
    .where('t.id', '=', input.tokenId)
    .where('t.user_id', '=', input.userId)
    .executeTakeFirst();

  if (!row || row.revoked_at !== null || row.expires_at.getTime() <= Date.now()) {
    return {
      ok: false,
      status: 401,
      code: 'TOKEN_EXPIRED_OR_REVOKED',
      message: 'API token has been revoked or expired',
    };
  }
  if (row.user_status !== 'active') {
    return {
      ok: false,
      status: 403,
      code: 'ACCOUNT_SUSPENDED',
      message: 'Token owner account is suspended',
    };
  }
  if (row.user_type === 'guest') {
    return {
      ok: false,
      status: 403,
      code: 'GUEST_FORBIDDEN',
      message: 'Guest accounts cannot use API tokens',
    };
  }

  const scopes = parseStoredApiTokenScopes(row.scopes);
  const folderIds = Array.isArray(row.folder_ids)
    ? row.folder_ids.filter((id): id is string => typeof id === 'string' && id.trim().length > 0)
    : [];
  if (scopes.length === 0 || folderIds.length === 0) {
    return {
      ok: false,
      status: 403,
      code: 'TOKEN_INVALID_SCOPE',
      message: 'API token scope is invalid or empty',
    };
  }
  if (!input.folderId) {
    return {
      ok: false,
      status: 403,
      code: 'TOKEN_FOLDER_OUT_OF_SCOPE',
      message: 'Target item is outside API token folder scope',
    };
  }

  const tokenCtx: ApiTokenContext = {
    id: row.id,
    tokenPrefix: row.token_prefix,
    scopes,
    folderIds,
    includeSubfolders: Boolean(row.include_subfolders),
    expiresAt: row.expires_at.toISOString(),
  };

  // Evaluate folder scope BEFORE required scope so out-of-scope folders never leak
  // which operation scope would have been needed (existence oracle prevention).
  const allowed = await isFolderInTokenScopeInTx(
    tx,
    input.tenantId,
    input.folderId,
    tokenCtx
  );
  if (!allowed) {
    return {
      ok: false,
      status: 403,
      code: 'TOKEN_FOLDER_OUT_OF_SCOPE',
      message: 'Target folder is outside API token scope or deleted',
    };
  }

  if (!tokenHasScope(scopes, input.requiredScope)) {
    return {
      ok: false,
      status: 403,
      code: 'TOKEN_SCOPE_INSUFFICIENT',
      message: `API token lacks required scope: ${input.requiredScope}`,
    };
  }

  return { ok: true, token: tokenCtx };
}

async function assertCanIssueForFoldersInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  folderIds: readonly string[],
  scopes: readonly ApiTokenScope[]
): Promise<void> {
  // Always evaluate issuer's real ACL without any token overlay.
  const sessionUser: OltpAuthUser = {
    id: user.id,
    tenantId: user.tenantId,
    email: user.email,
    role: user.role,
    userType: user.userType,
    status: user.status,
  };
  for (const folderId of folderIds) {
    const access = await resolveTargetAccess(tx, sessionUser, 'folder', folderId);
    if (!access || !access.exists || access.deletedAt !== null || access.accessMode === null) {
      throw new OltpDomainError(
        'FOLDER_NOT_FOUND',
        404,
        `Target folder not found: ${folderId}`
      );
    }
    if (access.accessMode !== 'full') {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Forbidden: issuer lacks full access to target folder'
      );
    }
    for (const scope of scopes) {
      const requiredCap = API_TOKEN_SCOPE_REQUIRED_CAPABILITY[scope];
      if (!can(access.capabilities, requiredCap)) {
        throw new OltpDomainError(
          'FORBIDDEN',
          403,
          `Forbidden: issuer lacks ${requiredCap} required to issue scope ${scope}`
        );
      }
    }
  }
}

function assertSessionManagementAllowed(user: OltpAuthUser): void {
  if (user.apiToken) {
    throw new OltpDomainError(
      'TOKEN_OPERATION_NOT_ALLOWED',
      403,
      'API tokens cannot manage API tokens; use an interactive session'
    );
  }
  if (user.userType === 'guest') {
    throw new OltpDomainError(
      'GUEST_FORBIDDEN',
      403,
      'Guest accounts cannot manage API tokens'
    );
  }
}

function projectAuthorizedApiTokenRow(
  bundle: ReturnType<typeof compileTenantAccessKitBundle>,
  principal: ReturnType<typeof toPrincipalSnapshot>,
  epoch: string,
  row: ApiTokenRowShape
): ApiTokenDto {
  const readDecision = authorize(bundle.compiled, {
    principal,
    resource: toAccessKitTokenResource(row),
    action: 'api_token_read',
    expectedAccessEpoch: epoch,
  });
  if (readDecision.outcome !== 'allow') {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      `AccessKit denied token projection: ${readDecision.reasonCode}`
    );
  }
  const protectedRes = protectRead(
    bundle.apiTokenReadProtection,
    readDecision,
    toAccessKitTokenSource(row, Date.now())
  );
  if (protectedRes.status !== 'protected') {
    throw new OltpDomainError('PROJECTION_FAILED', 500, protectedRes.reasonCode);
  }
  return parseProjectedTokenDto(protectedRes.response.copyBytes());
}

export async function createApiTokenIdempotent(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  rawBody: unknown,
  meta: {
    ipAddress?: string | null;
    correlationId?: string;
    idempotencyKey?: string;
    requireIdempotencyKey?: boolean;
  },
  deps: ApiTokenDeps = {}
): Promise<
  | { token: string; apiToken: ApiTokenDto; replayed: false; currentState: 'active' }
  | {
      token: null;
      apiToken: ApiTokenDto | null;
      replayed: true;
      currentState: 'active' | 'revoked' | 'expired' | 'deleted';
    }
> {
  assertSessionManagementAllowed(user);
  const sanitizedBody =
    rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody)
      ? (() => {
          const copy = { ...(rawBody as Record<string, unknown>) };
          delete copy.idempotencyKey;
          return copy;
        })()
      : rawBody;
  const validated = validateCreateApiTokenInput(sanitizedBody);
  if (!validated.ok) {
    throw new OltpDomainError(validated.code, 400, validated.message);
  }
  const input = validated.value;
  const idempotencyKey = meta.idempotencyKey?.trim() || undefined;

  return withTenantTransaction(db, user.tenantId, async (tx) => {
    // Global lock order: oltp_idempotency -> oltp_folder_hierarchy -> users (FOR SHARE) -> tenants.
    if (idempotencyKey) {
      await lockIdempotencyKey(tx, user.tenantId, idempotencyKey);
    }
    await lockTenantFolderHierarchy(tx, user.tenantId);
    const { user: liveUser, epoch } = await loadLivePrincipalInTx(tx, user.tenantId, user.id, {
      lockUserForShare: true,
    });
    const bundle = compileTenantAccessKitBundle(liveUser.tenantId);
    const principal = toPrincipalSnapshot(liveUser, epoch);
    const draftResource: ResourceSnapshot = {
      type: 'api_token',
      id: 'new',
      tenantId: liveUser.tenantId,
      version: '1',
      attributes: { ownerId: liveUser.id, revoked: false },
    };
    const decision = authorize(bundle.compiled, {
      principal,
      resource: draftResource,
      action: 'api_token_create',
      expectedAccessEpoch: epoch,
    });
    if (decision.outcome !== 'allow') {
      throw new OltpDomainError('FORBIDDEN', 403, `AccessKit denied token creation: ${decision.reasonCode}`);
    }
    const writeCheck = validateWrite(
      bundle.compiled,
      decision,
      { type: 'api_token', id: 'new', tenantId: liveUser.tenantId, version: '1', action: 'api_token_create' },
      {
        name: input.name,
        purpose: input.purpose,
        scopesJson: JSON.stringify(input.scopes),
        folderIdsJson: JSON.stringify(input.folderIds),
        includeSubfolders: input.includeSubfolders,
        expiresInDays: input.expiresInDays,
      }
    );
    if (writeCheck.status !== 'ok') {
      throw new OltpDomainError('INVALID_API_TOKEN_PAYLOAD', 422, writeCheck.reasonCode);
    }

    await assertCanIssueForFoldersInTx(tx, liveUser, input.folderIds, input.scopes);

    if (meta.requireIdempotencyKey && !idempotencyKey) {
      throw new OltpDomainError(
        'IDEMPOTENCY_KEY_REQUIRED',
        400,
        'Idempotency-Key header or idempotencyKey body field is required'
      );
    }

    const payloadHash = canonicalIdempotencyPayloadHash({
      name: input.name,
      purpose: input.purpose,
      scopes: [...input.scopes].sort(),
      folderIds: [...input.folderIds].sort(),
      includeSubfolders: input.includeSubfolders,
      expiresInDays: input.expiresInDays,
    });

    if (idempotencyKey) {
      const existingIdem = await readIdempotencyRecordInTx(tx, liveUser.tenantId, idempotencyKey);
      if (existingIdem) {
        assertIdempotencyRecordMatches(existingIdem, {
          actorId: liveUser.id,
          action: 'api_token.create',
          payloadHash,
        });
        const replayTokenId =
          typeof existingIdem.result_json.tokenId === 'string'
            ? existingIdem.result_json.tokenId
            : '';
        const liveRow = replayTokenId
          ? await tx
              .selectFrom('api_tokens')
              .selectAll()
              .where('tenant_id', '=', liveUser.tenantId)
              .where('id', '=', replayTokenId)
              .executeTakeFirst()
          : undefined;
        if (!liveRow) {
          return {
            token: null,
            apiToken: null,
            replayed: true,
            currentState: 'deleted',
          };
        }
        const apiToken = projectAuthorizedApiTokenRow(bundle, principal, epoch, liveRow);
        return {
          token: null,
          apiToken,
          replayed: true,
          currentState: apiToken.status,
        };
      }
    }

    const { rawToken, tokenPrefix, tokenHash } = await mintRawApiToken();
    const id = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + input.expiresInDays * 24 * 60 * 60 * 1000);

    const inserted = await tx
      .insertInto('api_tokens')
      .values({
        id,
        tenant_id: liveUser.tenantId,
        user_id: liveUser.id,
        name: input.name,
        purpose: input.purpose,
        token_prefix: tokenPrefix,
        token_hash: tokenHash,
        scopes: input.scopes,
        folder_ids: input.folderIds,
        include_subfolders: input.includeSubfolders,
        expires_at: expiresAt,
      })
      .returningAll()
      .executeTakeFirstOrThrow();

    const operationId = `apitok-${crypto.randomUUID()}`;
    await recordApiTokenAuditAndOutboxInTx(tx, deps, {
      tenantId: liveUser.tenantId,
      actorId: liveUser.id,
      actorEmail: liveUser.email,
      actorIp: meta.ipAddress,
      correlationId: meta.correlationId,
      operationId,
      action: 'api_token.created',
      targetId: id,
      status: 'allowed',
      metadata: {
        tokenId: id,
        tokenPrefix,
        scopes: input.scopes,
        folderCount: input.folderIds.length,
        includeSubfolders: input.includeSubfolders,
        expiresAt: expiresAt.toISOString(),
      },
    });

    if (idempotencyKey) {
      // Never store plaintext secrets or hashes in operation_idempotency.
      await insertIdempotencyRecordInTx(tx, {
        tenantId: liveUser.tenantId,
        idempotencyKey,
        actorId: liveUser.id,
        operationId,
        action: 'api_token.create',
        payloadHash,
        resultJson: { tokenId: id },
      });
    }

    return {
      token: rawToken,
      apiToken: projectAuthorizedApiTokenRow(bundle, principal, epoch, inserted),
      replayed: false,
      currentState: 'active',
    };
  });
}

export async function createApiToken(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  rawBody: unknown,
  meta: { ipAddress?: string | null; correlationId?: string; idempotencyKey?: string },
  deps: ApiTokenDeps = {}
): Promise<{ token: string; apiToken: ApiTokenDto }> {
  const res = await createApiTokenIdempotent(db, user, rawBody, meta, deps);
  if (res.token === null || res.apiToken === null) {
    throw new OltpDomainError(
      'IDEMPOTENCY_CONFLICT',
      409,
      'API token creation was already committed for this idempotency key'
    );
  }
  return { token: res.token, apiToken: res.apiToken };
}

export async function listApiTokens(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser
): Promise<{ tokens: ApiTokenDto[] }> {
  assertSessionManagementAllowed(user);
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLivePrincipalInTx(tx, user.tenantId, user.id);
    const bundle = compileTenantAccessKitBundle(liveUser.tenantId);
    const principal = toPrincipalSnapshot(liveUser, epoch);

    let query = tx
      .selectFrom('api_tokens')
      .selectAll()
      .where('tenant_id', '=', liveUser.tenantId);
    if (!isTenantAdmin(liveUser)) {
      query = query.where('user_id', '=', liveUser.id);
    }
    const rows = await query
      .orderBy('created_at', 'desc')
      .orderBy('id', 'desc')
      .execute();

    const presenter = listPresenterOf({
      protection: bundle.apiTokenReadProtection,
    });
    const nowMs = Date.now();
    const tokens: ApiTokenDto[] = [];
    for (const row of rows) {
      const decision = authorize(bundle.compiled, {
        principal,
        resource: toAccessKitTokenResource(row),
        action: 'api_token_read',
        expectedAccessEpoch: epoch,
      });
      if (decision.outcome !== 'allow') {
        throw new OltpDomainError('FORBIDDEN', 403, `AccessKit denied token list: ${decision.reasonCode}`);
      }
      const presented = await presenter.present({
        decision,
        source: toAccessKitTokenSource(row, nowMs),
      });
      if (presented.status !== 'deliver') {
        throw new OltpDomainError('PROJECTION_FAILED', 500, presented.reasonCode);
      }
      tokens.push(parseProjectedTokenDto(presented.item.copyBytes()));
    }
    return { tokens };
  });
}

export async function getApiToken(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  tokenId: string
): Promise<ApiTokenDto | null> {
  assertSessionManagementAllowed(user);
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLivePrincipalInTx(tx, user.tenantId, user.id);
    const row = await tx
      .selectFrom('api_tokens')
      .selectAll()
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', tokenId)
      .executeTakeFirst();
    if (!row || (row.user_id !== liveUser.id && !isTenantAdmin(liveUser))) {
      return null;
    }
    const bundle = compileTenantAccessKitBundle(liveUser.tenantId);
    const principal = toPrincipalSnapshot(liveUser, epoch);
    const decision = authorize(bundle.compiled, {
      principal,
      resource: toAccessKitTokenResource(row),
      action: 'api_token_read',
      expectedAccessEpoch: epoch,
    });
    if (decision.outcome !== 'allow') {
      throw new OltpDomainError('FORBIDDEN', 403, `AccessKit denied token read: ${decision.reasonCode}`);
    }
    const protectedRes = protectRead(
      bundle.apiTokenReadProtection,
      decision,
      toAccessKitTokenSource(row, Date.now())
    );
    if (protectedRes.status !== 'protected') {
      throw new OltpDomainError('PROJECTION_FAILED', 500, protectedRes.reasonCode);
    }
    return parseProjectedTokenDto(protectedRes.response.copyBytes());
  });
}

export async function rotateApiToken(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  tokenId: string,
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: ApiTokenDeps = {}
): Promise<{ token: string; apiToken: ApiTokenDto; revokedTokenId: string }> {
  assertSessionManagementAllowed(user);
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLivePrincipalInTx(tx, user.tenantId, user.id);
    // Enforce global `users` -> `api_tokens` lock ordering (prevents Cycle A deadlock with MCP verifier).
    const peek = await tx
      .selectFrom('api_tokens')
      .select(['user_id'])
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', tokenId)
      .executeTakeFirst();
    if (!peek || peek.user_id !== liveUser.id) {
      throw new OltpDomainError('API_TOKEN_NOT_FOUND', 404, 'API token not found');
    }
    await sql`
      SELECT 1
        FROM users
       WHERE tenant_id = ${liveUser.tenantId}
         AND id = ${peek.user_id}
         FOR NO KEY UPDATE
    `.execute(tx);
    const existing = await tx
      .selectFrom('api_tokens')
      .selectAll()
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', tokenId)
      .forUpdate()
      .executeTakeFirst();
    // Rotation returns a live plaintext credential for `existing.user_id`, so it is
    // strictly limited to the token owner (admins may list/get/revoke, never rotate).
    if (!existing || existing.user_id !== liveUser.id || existing.user_id !== peek.user_id) {
      throw new OltpDomainError('API_TOKEN_NOT_FOUND', 404, 'API token not found');
    }
    if (existing.revoked_at !== null) {
      throw new OltpDomainError('API_TOKEN_REVOKED', 409, 'Revoked API token cannot be rotated');
    }
    if (existing.expires_at.getTime() <= Date.now()) {
      throw new OltpDomainError('API_TOKEN_EXPIRED', 409, 'Expired API token cannot be rotated');
    }

    const bundle = compileTenantAccessKitBundle(liveUser.tenantId);
    const principal = toPrincipalSnapshot(liveUser, epoch);
    const rotateDecision = authorize(bundle.compiled, {
      principal,
      resource: toAccessKitTokenResource(existing),
      action: 'api_token_rotate',
      expectedAccessEpoch: epoch,
    });
    if (rotateDecision.outcome !== 'allow') {
      throw new OltpDomainError('FORBIDDEN', 403, `AccessKit denied token rotate: ${rotateDecision.reasonCode}`);
    }

    const now = new Date();
    const rotateWriteCheck = validateWrite(
      bundle.compiled,
      rotateDecision,
      { type: 'api_token', id: existing.id, tenantId: liveUser.tenantId, version: '1', action: 'api_token_rotate' },
      { revokedAt: now.toISOString() }
    );
    if (rotateWriteCheck.status !== 'ok') {
      throw new OltpDomainError('INVALID_API_TOKEN_PAYLOAD', 422, rotateWriteCheck.reasonCode);
    }

    const scopes = parseStoredApiTokenScopes(existing.scopes);
    if (scopes.length === 0 || existing.folder_ids.length === 0) {
      throw new OltpDomainError('TOKEN_INVALID_SCOPE', 409, 'Existing token has invalid scope');
    }
    await assertCanIssueForFoldersInTx(tx, liveUser, existing.folder_ids, scopes);

    await tx
      .updateTable('api_tokens')
      .set({ revoked_at: now, revoked_by: liveUser.id })
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', existing.id)
      .execute();

    // Bump owner's permission_epoch so outstanding tickets / cursors invalidate immediately.
    await tx
      .updateTable('users')
      .set({
        permission_epoch: sql<string>`permission_epoch + 1`,
        updated_at: now,
      })
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', existing.user_id)
      .execute();

    const { rawToken, tokenPrefix, tokenHash } = await mintRawApiToken();
    const newId = crypto.randomUUID();
    const remainingMs = Math.max(24 * 60 * 60 * 1000, existing.expires_at.getTime() - now.getTime());
    const newExpiresAt = new Date(now.getTime() + Math.min(remainingMs, 365 * 24 * 60 * 60 * 1000));

    const inserted = await tx
      .insertInto('api_tokens')
      .values({
        id: newId,
        tenant_id: liveUser.tenantId,
        user_id: existing.user_id,
        name: existing.name,
        purpose: existing.purpose,
        token_prefix: tokenPrefix,
        token_hash: tokenHash,
        scopes,
        folder_ids: existing.folder_ids,
        include_subfolders: existing.include_subfolders,
        expires_at: newExpiresAt,
        rotated_from_id: existing.id,
      })
      .returningAll()
      .executeTakeFirstOrThrow();

    await recordApiTokenAuditAndOutboxInTx(tx, deps, {
      tenantId: liveUser.tenantId,
      actorId: liveUser.id,
      actorEmail: liveUser.email,
      actorIp: meta.ipAddress,
      correlationId: meta.correlationId,
      action: 'api_token.rotated',
      targetId: newId,
      status: 'allowed',
      metadata: {
        tokenId: newId,
        tokenPrefix,
        tokenOwnerId: existing.user_id,
        revokedTokenId: existing.id,
        revokedTokenPrefix: existing.token_prefix,
        scopes,
        folderCount: existing.folder_ids.length,
      },
    });

    const { user: refreshedUser, epoch: newEpoch } = await loadLivePrincipalInTx(
      tx,
      liveUser.tenantId,
      liveUser.id
    );
    const readDecision = authorize(bundle.compiled, {
      principal: toPrincipalSnapshot(refreshedUser, newEpoch),
      resource: toAccessKitTokenResource(inserted),
      action: 'api_token_read',
      expectedAccessEpoch: newEpoch,
    });
    if (readDecision.outcome !== 'allow') {
      throw new OltpDomainError('FORBIDDEN', 403, `AccessKit denied token projection: ${readDecision.reasonCode}`);
    }
    const protectedRes = protectRead(
      bundle.apiTokenReadProtection,
      readDecision,
      toAccessKitTokenSource(inserted, now.getTime())
    );
    if (protectedRes.status !== 'protected') {
      throw new OltpDomainError('PROJECTION_FAILED', 500, protectedRes.reasonCode);
    }

    return {
      token: rawToken,
      apiToken: parseProjectedTokenDto(protectedRes.response.copyBytes()),
      revokedTokenId: existing.id,
    };
  });
}

export async function revokeApiToken(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  tokenId: string,
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: ApiTokenDeps = {}
): Promise<{ ok: true; id: string; revokedAt: string }> {
  assertSessionManagementAllowed(user);
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    const { user: liveUser, epoch } = await loadLivePrincipalInTx(tx, user.tenantId, user.id);
    // Enforce global `users` -> `api_tokens` lock ordering (prevents Cycle A deadlock with MCP verifier).
    const peek = await tx
      .selectFrom('api_tokens')
      .select(['user_id'])
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', tokenId)
      .executeTakeFirst();
    if (!peek || (peek.user_id !== liveUser.id && !isTenantAdmin(liveUser))) {
      throw new OltpDomainError('API_TOKEN_NOT_FOUND', 404, 'API token not found');
    }
    await sql`
      SELECT 1
        FROM users
       WHERE tenant_id = ${liveUser.tenantId}
         AND id = ${peek.user_id}
         FOR NO KEY UPDATE
    `.execute(tx);
    const existing = await tx
      .selectFrom('api_tokens')
      .selectAll()
      .where('tenant_id', '=', liveUser.tenantId)
      .where('id', '=', tokenId)
      .forUpdate()
      .executeTakeFirst();
    if (!existing || existing.user_id !== peek.user_id || (existing.user_id !== liveUser.id && !isTenantAdmin(liveUser))) {
      throw new OltpDomainError('API_TOKEN_NOT_FOUND', 404, 'API token not found');
    }

    const bundle = compileTenantAccessKitBundle(liveUser.tenantId);
    const decision = authorize(bundle.compiled, {
      principal: toPrincipalSnapshot(liveUser, epoch),
      resource: toAccessKitTokenResource(existing),
      action: 'api_token_revoke',
      expectedAccessEpoch: epoch,
    });
    if (decision.outcome !== 'allow') {
      throw new OltpDomainError('FORBIDDEN', 403, `AccessKit denied token revoke: ${decision.reasonCode}`);
    }

    const revokedAt = existing.revoked_at ?? new Date();
    const revokeWriteCheck = validateWrite(
      bundle.compiled,
      decision,
      { type: 'api_token', id: existing.id, tenantId: liveUser.tenantId, version: '1', action: 'api_token_revoke' },
      { revokedAt: revokedAt.toISOString() }
    );
    if (revokeWriteCheck.status !== 'ok') {
      throw new OltpDomainError('INVALID_API_TOKEN_PAYLOAD', 422, revokeWriteCheck.reasonCode);
    }

    if (!existing.revoked_at) {
      await tx
        .updateTable('api_tokens')
        .set({ revoked_at: revokedAt, revoked_by: liveUser.id })
        .where('tenant_id', '=', liveUser.tenantId)
        .where('id', '=', existing.id)
        .execute();

      await tx
        .updateTable('users')
        .set({
          permission_epoch: sql<string>`permission_epoch + 1`,
          updated_at: revokedAt,
        })
        .where('tenant_id', '=', liveUser.tenantId)
        .where('id', '=', existing.user_id)
        .execute();

      await recordApiTokenAuditAndOutboxInTx(tx, deps, {
        tenantId: liveUser.tenantId,
        actorId: liveUser.id,
        actorEmail: liveUser.email,
        actorIp: meta.ipAddress,
        correlationId: meta.correlationId,
        action: 'api_token.revoked',
        targetId: existing.id,
        status: 'allowed',
        metadata: {
          tokenId: existing.id,
          tokenPrefix: existing.token_prefix,
          tokenOwnerId: existing.user_id,
        },
      });
    }

    return {
      ok: true,
      id: existing.id,
      revokedAt: revokedAt.toISOString(),
    };
  });
}

/**
 * List metadata-only immutable versions for a general file.
 * Never returns `object_key` or signed URLs.
 */
export async function listFileVersions(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  fileId: string
): Promise<{
  fileId: string;
  currentVersion: number;
  currentVersionId: string | null;
  versions: FileVersionListItemDto[];
}> {
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    const fileRow = await tx
      .selectFrom('files')
      .select(['id', 'folder_id', 'version', 'current_version_id', 'deleted_at', 'upload_state'])
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', fileId)
      .executeTakeFirst();
    if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }

    if (user.apiToken) {
      const liveToken = await verifyApiTokenLiveInTx(tx, {
        tenantId: user.tenantId,
        tokenId: user.apiToken.id,
        userId: user.id,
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

    const access = await resolveTargetAccess(tx, user, 'file', fileId);
    if (!access || !access.exists || access.deletedAt !== null || access.accessMode !== 'full') {
      throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
    }
    if (!can(access.capabilities, 'item.preview')) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.preview required');
    }

    const rows = await tx
      .selectFrom('file_objects')
      .select(['version_id', 'file_version', 'size_bytes', 'content_sha256', 'created_by', 'created_at'])
      .where('tenant_id', '=', user.tenantId)
      .where('file_id', '=', fileId)
      .orderBy('file_version', 'desc')
      .execute();

    const currentObj = rows.find((r) => String(r.file_version) === String(fileRow.version));
    return {
      fileId: fileRow.id,
      currentVersion: Number(fileRow.version),
      currentVersionId: currentObj?.version_id ?? fileRow.current_version_id ?? null,
      versions: rows.map((row) => ({
        versionId: row.version_id,
        versionNum: Number(row.file_version),
        sizeBytes: Number(row.size_bytes),
        contentSha256: row.content_sha256,
        createdBy: row.created_by,
        createdAt: row.created_at.toISOString(),
      })),
    };
  });
}
