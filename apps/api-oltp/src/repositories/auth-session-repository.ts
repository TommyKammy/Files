import crypto from 'node:crypto';
import { sql, type Kysely, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import type { UserRole } from '../domain/capabilities.js';
import {
  DEFAULT_SESSION_TTL_SECONDS,
  generateRandomToken,
  isSsoEmailDomainAllowed,
  sha256Hex,
  type NormalizedOidcClaims,
} from '../domain/oidc.js';
import {
  enqueueOutboxEvent,
  recordAuditLog,
  type AuditScopeSnapshot,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import type { OltpAuthUser } from './authorization-repository.js';

export interface AuthRepositoryDeps {
  boss?: PgBoss;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
}

export async function recordAuthAuditAndOutboxInTx(
  tx: Transaction<OltpDatabase>,
  deps: AuthRepositoryDeps,
  input: {
    tenantId: string;
    actorId: string | null;
    actorEmail: string | null;
    actorIp?: string | null;
    correlationId?: string;
    operationId?: string;
    action: string;
    targetType: 'user' | 'group' | 'session' | 'scim_token' | 'tenant';
    targetId: string;
    status: 'allowed' | 'blocked' | 'failed';
    metadata: Record<string, unknown>;
  }
): Promise<void> {
  const operationId = input.operationId ?? `auth-${crypto.randomUUID()}`;
  const scope: AuditScopeSnapshot = {
    tenantId: input.tenantId,
    targetType: input.targetType,
    targetId: input.targetId,
    actorId: input.actorId ?? 'system:auth',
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
      operationId,
      sink: 'retraced',
      eventType: input.action,
      scopeSnapshot: scope,
      payload: {
        operationId,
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

/**
 * Exact-match tenant existence check via SECURITY DEFINER helper (works under FORCE RLS
 * without trusting unverified tenant metadata).
 */
export async function tenantExists(
  db: Kysely<OltpDatabase>,
  tenantId: string
): Promise<boolean> {
  const trimmed = tenantId.trim();
  if (!trimmed || trimmed.length > 128) return false;
  const res = await sql<{ exists: boolean }>`
    SELECT public.lookup_tenant_exists(${trimmed}) AS exists
  `.execute(db);
  return Boolean(res.rows[0]?.exists);
}

export type SessionAuthResult =
  | {
      ok: true;
      user: OltpAuthUser;
      displayName: string;
      sessionId: string;
    }
  | {
      ok: false;
      status: 401 | 403;
      code: string;
      message: string;
    };

/**
 * Authenticate a raw session cookie token strictly via SHA-256 hash lookup.
 * Never accepts X-Tenant-Id for tenant resolution.
 */
export async function authenticateSessionToken(
  db: Kysely<OltpDatabase>,
  rawToken: string
): Promise<SessionAuthResult> {
  if (!rawToken || rawToken.length < 16) {
    return {
      ok: false,
      status: 401,
      code: 'SESSION_MISSING',
      message: 'Authentication required',
    };
  }
  const tokenHash = await sha256Hex(rawToken);
  const lookup = await sql<{ session_id: string; tenant_id: string; user_id: string }>`
    SELECT session_id, tenant_id, user_id
      FROM public.lookup_session_tenant_by_token_hash(${tokenHash})
  `.execute(db);
  const hit = lookup.rows[0];
  if (!hit) {
    return {
      ok: false,
      status: 401,
      code: 'SESSION_EXPIRED_OR_REVOKED',
      message: 'Session expired or revoked',
    };
  }

  return withTenantTransaction(db, hit.tenant_id, async (tx): Promise<SessionAuthResult> => {
    const row = await tx
      .selectFrom('sessions as s')
      .innerJoin('users as u', (join) =>
        join
          .onRef('u.tenant_id', '=', 's.tenant_id')
          .onRef('u.id', '=', 's.user_id')
      )
      .select([
        's.id as session_id',
        's.revoked_at',
        's.expires_at',
        'u.id',
        'u.tenant_id',
        'u.email',
        'u.display_name',
        'u.role',
        'u.user_type',
        'u.status',
      ])
      .where('s.tenant_id', '=', hit.tenant_id)
      .where('s.id', '=', hit.session_id)
      .where('s.token_hash', '=', tokenHash)
      .executeTakeFirst();

    if (!row || row.revoked_at !== null || row.expires_at.getTime() <= Date.now()) {
      return {
        ok: false,
        status: 401,
        code: 'SESSION_EXPIRED_OR_REVOKED',
        message: 'Session expired or revoked',
      };
    }
    if (row.status !== 'active') {
      return {
        ok: false,
        status: 403,
        code: row.user_type === 'guest' ? 'GUEST_ACCOUNT_SUSPENDED' : 'ACCOUNT_SUSPENDED',
        message: 'Account is suspended',
      };
    }
    return {
      ok: true,
      sessionId: row.session_id,
      displayName: row.display_name,
      user: {
        id: row.id,
        tenantId: row.tenant_id,
        email: row.email,
        role: row.role,
        userType: row.user_type,
        status: row.status,
      },
    };
  });
}

export async function revokeAllUserSessionsInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  now: Date
): Promise<number> {
  const revoked = await tx
    .updateTable('sessions')
    .set({ revoked_at: now })
    .where('tenant_id', '=', tenantId)
    .where('user_id', '=', userId)
    .where('revoked_at', 'is', null)
    .returning('id')
    .execute();

  await tx
    .updateTable('users')
    .set({
      permission_epoch: sql<string>`permission_epoch + 1`,
      updated_at: now,
    })
    .where('tenant_id', '=', tenantId)
    .where('id', '=', userId)
    .execute();

  await tx
    .updateTable('tenants')
    .set({
      authz_epoch: sql<string>`authz_epoch + 1`,
      updated_at: now,
    })
    .where('id', '=', tenantId)
    .execute();

  return revoked.length;
}

export type OidcLoginResult =
  | {
      kind: 'ok';
      rawSessionToken: string;
      sessionId: string;
      expiresAt: Date;
      user: OltpAuthUser;
    }
  | {
      kind: 'denied';
      status: 403 | 409;
      code: string;
      message: string;
    };

/**
 * Sync an authenticated OIDC identity into PostgreSQL and issue a server-side session atomically.
 * - Binds strictly by `(tenant_id, idp_issuer, external_idp_id)` with `user_type = 'member'`.
 * - First-time email linking requires `email_verified = true` and `external_idp_id IS NULL`.
 * - Never links or promotes `user_type = 'guest'`.
 * - Denial outcomes return cleanly so audit + outbox writes commit atomically.
 */
export async function syncOidcUserAndCreateSession(
  db: Kysely<OltpDatabase>,
  input: {
    tenantId: string;
    claims: NormalizedOidcClaims;
    ipAddress?: string | null;
    userAgent?: string | null;
    correlationId?: string;
    sessionTtlSeconds?: number;
  },
  deps: AuthRepositoryDeps = {}
): Promise<OidcLoginResult> {
  const { tenantId, claims } = input;
  const now = new Date();
  const ttlSeconds = Math.min(
    Math.max(Math.floor(input.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS), 300),
    7 * 24 * 60 * 60
  );
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
  const rawSessionToken = generateRandomToken(32);
  const tokenHash = await sha256Hex(rawSessionToken);

  return withTenantTransaction(db, tenantId, async (tx): Promise<OidcLoginResult> => {
    const policy = await tx
      .selectFrom('tenant_policies')
      .select(['sso_allowed_domains'])
      .where('tenant_id', '=', tenantId)
      .executeTakeFirst();

    const allowedDomains = policy?.sso_allowed_domains ?? [];
    if (!isSsoEmailDomainAllowed(claims.email, allowedDomains)) {
      await recordAuthAuditAndOutboxInTx(tx, deps, {
        tenantId,
        actorId: null,
        actorEmail: claims.email,
        actorIp: input.ipAddress,
        correlationId: input.correlationId,
        action: 'auth.sso_domain_blocked',
        targetType: 'tenant',
        targetId: tenantId,
        status: 'blocked',
        metadata: {
          provider: claims.provider,
          issuer: claims.issuer,
          emailDomain: claims.email.split('@').pop() ?? null,
        },
      });
      return {
        kind: 'denied',
        status: 403,
        code: 'SSO_DOMAIN_NOT_ALLOWED',
        message: 'This email domain is not allowed for SSO login',
      };
    }

    // Serialize account linking / JIT creation per (tenant, email) inside the transaction.
    const linkLockKey = `oidc_link:${tenantId}:${claims.email.toLowerCase()}`;
    await sql`SELECT pg_advisory_xact_lock(hashtextextended(${linkLockKey}, 0))`.execute(tx);

    // 1. Primary binding: exact (tenant_id, idp_issuer, external_idp_id) for members only.
    let existing = await tx
      .selectFrom('users')
      .select([
        'id',
        'tenant_id',
        'idp_issuer',
        'external_idp_id',
        'email',
        'display_name',
        'department',
        'role',
        'user_type',
        'status',
      ])
      .where('tenant_id', '=', tenantId)
      .where('idp_issuer', '=', claims.issuer)
      .where('external_idp_id', '=', claims.externalIdpId)
      .where('user_type', '=', 'member')
      // Non-key columns only: avoid FK KEY SHARE lock-upgrade conflicts.
      .forNoKeyUpdate()
      .executeTakeFirst();

    // 2. First-time link for pre-registered unlinked member ONLY when email is IdP-verified.
    if (!existing && claims.emailVerified) {
      existing = await tx
        .selectFrom('users')
        .select([
          'id',
          'tenant_id',
          'idp_issuer',
          'external_idp_id',
          'email',
          'display_name',
          'department',
          'role',
          'user_type',
          'status',
        ])
        .where('tenant_id', '=', tenantId)
        .where(sql`lower(email)`, '=', claims.email.toLowerCase())
        .where('external_idp_id', 'is', null)
        .where('user_type', '=', 'member')
        // Non-key columns only: avoid FK KEY SHARE lock-upgrade conflicts.
        .forNoKeyUpdate()
        .executeTakeFirst();
    }

    let userRecord: {
      id: string;
      tenant_id: string;
      email: string;
      role: UserRole;
      user_type: 'member' | 'guest';
      status: 'active' | 'suspended';
    };

    if (existing) {
      if (existing.status !== 'active') {
        await recordAuthAuditAndOutboxInTx(tx, deps, {
          tenantId,
          actorId: existing.id,
          actorEmail: existing.email,
          actorIp: input.ipAddress,
          correlationId: input.correlationId,
          action: 'auth.login_suspended_blocked',
          targetType: 'user',
          targetId: existing.id,
          status: 'blocked',
          metadata: {
            provider: claims.provider,
            issuer: claims.issuer,
          },
        });
        return {
          kind: 'denied',
          status: 403,
          code: 'ACCOUNT_SUSPENDED',
          message: 'Account is suspended',
        };
      }

      const nextRole: UserRole = claims.resolvedRole ?? existing.role;
      const nextDepartment = claims.department ?? existing.department;
      const roleChanged = existing.role !== nextRole;
      const hasDiff =
        existing.idp_issuer !== claims.issuer ||
        existing.external_idp_id !== claims.externalIdpId ||
        existing.email !== claims.email ||
        existing.display_name !== claims.displayName ||
        existing.department !== nextDepartment ||
        roleChanged;

      if (hasDiff) {
        await tx
          .updateTable('users')
          .set({
            idp_issuer: claims.issuer,
            external_idp_id: claims.externalIdpId,
            email: claims.email,
            display_name: claims.displayName,
            department: nextDepartment,
            role: nextRole,
            ...(roleChanged
              ? { permission_epoch: sql<string>`permission_epoch + 1` }
              : {}),
            updated_at: now,
          })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', existing.id)
          .execute();

        if (roleChanged) {
          await tx
            .updateTable('tenants')
            .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
            .where('id', '=', tenantId)
            .execute();

          await recordAuthAuditAndOutboxInTx(tx, deps, {
            tenantId,
            actorId: existing.id,
            actorEmail: claims.email,
            actorIp: input.ipAddress,
            correlationId: input.correlationId,
            action: 'user.role_sync',
            targetType: 'user',
            targetId: existing.id,
            status: 'allowed',
            metadata: {
              from: existing.role,
              to: nextRole,
              provider: claims.provider,
            },
          });
        }
      }

      userRecord = {
        id: existing.id,
        tenant_id: existing.tenant_id,
        email: claims.email,
        role: nextRole,
        user_type: existing.user_type,
        status: existing.status,
      };
    } else {
      // 3. Reject conflicts against existing different-IdP members or ANY guest account.
      const conflict = await tx
        .selectFrom('users')
        .select(['id', 'user_type'])
        .where('tenant_id', '=', tenantId)
        .where(sql`lower(email)`, '=', claims.email.toLowerCase())
        .executeTakeFirst();

      if (conflict) {
        await recordAuthAuditAndOutboxInTx(tx, deps, {
          tenantId,
          actorId: null,
          actorEmail: claims.email,
          actorIp: input.ipAddress,
          correlationId: input.correlationId,
          action: 'auth.account_link_conflict',
          targetType: 'user',
          targetId: conflict.id,
          status: 'blocked',
          metadata: {
            conflictUserType: conflict.user_type,
            provider: claims.provider,
            issuer: claims.issuer,
          },
        });
        return {
          kind: 'denied',
          status: 409,
          code: 'ACCOUNT_LINK_CONFLICT',
          message:
            conflict.user_type === 'guest'
              ? 'External guest account cannot be promoted via OIDC login'
              : 'Account with the same email already exists and cannot be auto-linked',
        };
      }

      if (!claims.emailVerified) {
        await recordAuthAuditAndOutboxInTx(tx, deps, {
          tenantId,
          actorId: null,
          actorEmail: claims.email,
          actorIp: input.ipAddress,
          correlationId: input.correlationId,
          action: 'auth.email_unverified_blocked',
          targetType: 'tenant',
          targetId: tenantId,
          status: 'blocked',
          metadata: {
            provider: claims.provider,
            issuer: claims.issuer,
          },
        });
        return {
          kind: 'denied',
          status: 403,
          code: 'EMAIL_NOT_VERIFIED',
          message: 'Email address must be verified by the identity provider before login',
        };
      }

      const newUserId = crypto.randomUUID();
      const initialRole: UserRole = claims.resolvedRole ?? 'member';
      await tx
        .insertInto('users')
        .values({
          id: newUserId,
          tenant_id: tenantId,
          idp_issuer: claims.issuer,
          external_idp_id: claims.externalIdpId,
          email: claims.email,
          display_name: claims.displayName,
          department: claims.department,
          role: initialRole,
          user_type: 'member',
          status: 'active',
        })
        .execute();

      await recordAuthAuditAndOutboxInTx(tx, deps, {
        tenantId,
        actorId: newUserId,
        actorEmail: claims.email,
        actorIp: input.ipAddress,
        correlationId: input.correlationId,
        action: 'user.jit_provision',
        targetType: 'user',
        targetId: newUserId,
        status: 'allowed',
        metadata: {
          provider: claims.provider,
          issuer: claims.issuer,
          role: initialRole,
        },
      });

      userRecord = {
        id: newUserId,
        tenant_id: tenantId,
        email: claims.email,
        role: initialRole,
        user_type: 'member',
        status: 'active',
      };
    }

    const sessionId = crypto.randomUUID();
    await tx
      .insertInto('sessions')
      .values({
        id: sessionId,
        tenant_id: tenantId,
        user_id: userRecord.id,
        token_hash: tokenHash,
        idp_issuer: claims.issuer,
        ip_address: input.ipAddress ?? null,
        user_agent: input.userAgent ? input.userAgent.slice(0, 256) : null,
        expires_at: expiresAt,
        revoked_at: null,
      })
      .execute();

    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId,
      actorId: userRecord.id,
      actorEmail: userRecord.email,
      actorIp: input.ipAddress,
      correlationId: input.correlationId,
      action: 'auth.oidc_login',
      targetType: 'session',
      targetId: sessionId,
      status: 'allowed',
      metadata: {
        provider: claims.provider,
        issuer: claims.issuer,
      },
    });

    return {
      kind: 'ok',
      rawSessionToken,
      sessionId,
      expiresAt,
      user: {
        id: userRecord.id,
        tenantId: userRecord.tenant_id,
        email: userRecord.email,
        role: userRecord.role,
        userType: userRecord.user_type,
        status: userRecord.status,
      },
    };
  });
}

export async function revokeSessionByToken(
  db: Kysely<OltpDatabase>,
  rawToken: string | undefined,
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps = {}
): Promise<boolean> {
  if (!rawToken || rawToken.length < 16) return false;
  const tokenHash = await sha256Hex(rawToken);
  const lookup = await sql<{ session_id: string; tenant_id: string; user_id: string }>`
    SELECT session_id, tenant_id, user_id
      FROM public.lookup_session_tenant_by_token_hash(${tokenHash})
  `.execute(db);
  const hit = lookup.rows[0];
  if (!hit) return false;

  return withTenantTransaction(db, hit.tenant_id, async (tx) => {
    const updated = await tx
      .updateTable('sessions')
      .set({ revoked_at: new Date() })
      .where('tenant_id', '=', hit.tenant_id)
      .where('id', '=', hit.session_id)
      .where('token_hash', '=', tokenHash)
      .where('revoked_at', 'is', null)
      .returning(['id', 'user_id'])
      .executeTakeFirst();
    if (!updated) return false;

    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: hit.tenant_id,
      actorId: updated.user_id,
      actorEmail: null,
      actorIp: meta.ipAddress,
      correlationId: meta.correlationId,
      action: 'auth.logout',
      targetType: 'session',
      targetId: updated.id,
      status: 'allowed',
      metadata: {},
    });
    return true;
  });
}

export async function recordOidcFailureAudit(
  db: Kysely<OltpDatabase>,
  input: {
    tenantId: string;
    action:
      | 'auth.token_exchange_failed'
      | 'auth.oidc_verification_failed'
      | 'auth.oidc_state_failed'
      | 'auth.oidc_idp_error'
      | 'auth.oidc_provider_blocked'
      | 'auth.oidc_discovery_failed'
      | 'auth.id_token_missing'
      | 'auth.dev_login_failed';
    targetId: string;
    ipAddress?: string | null;
    correlationId?: string;
    metadata: Record<string, unknown>;
  },
  deps: AuthRepositoryDeps = {}
): Promise<void> {
  await withTenantTransaction(db, input.tenantId, async (tx) => {
    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: input.tenantId,
      actorId: null,
      actorEmail: null,
      actorIp: input.ipAddress,
      correlationId: input.correlationId,
      action: input.action,
      targetType: 'tenant',
      targetId: input.targetId,
      status: 'blocked',
      metadata: input.metadata,
    });
  });
}

export interface DevAuthAccountDto {
  id: string;
  tenantId: string;
  email: string;
  displayName: string;
  role: UserRole;
}

const DEV_ROLE_ORDER: Record<UserRole, number> = {
  sys_admin: 0,
  sec_admin: 1,
  member: 2,
};

/**
 * Local-dev-only account listing. Callers MUST gate behind explicit
 * `allowDevAuth` + `allowInsecureLocalCookies` + loopback request verification.
 */
export async function listDevAuthAccounts(
  db: Kysely<OltpDatabase>,
  tenantId: string
): Promise<DevAuthAccountDto[]> {
  return withTenantTransaction(db, tenantId, async (tx) => {
    const rows = await tx
      .selectFrom('users')
      .select(['id', 'tenant_id', 'email', 'display_name', 'role'])
      .where('tenant_id', '=', tenantId)
      .where('user_type', '=', 'member')
      .where('status', '=', 'active')
      .execute();
    return rows
      .sort((a, b) => {
        const rankDiff = (DEV_ROLE_ORDER[a.role] ?? 9) - (DEV_ROLE_ORDER[b.role] ?? 9);
        if (rankDiff !== 0) return rankDiff;
        return a.email.localeCompare(b.email);
      })
      .map((r) => ({
        id: r.id,
        tenantId: r.tenant_id,
        email: r.email,
        displayName: r.display_name,
        role: r.role,
      }));
  });
}

/**
 * Local-dev-only session issuance creating a real SHA-256 hashed PostgreSQL `sessions`
 * row and atomic audit/outbox event. Never callable unless explicitly enabled on loopback.
 */
export async function createDevAuthSession(
  db: Kysely<OltpDatabase>,
  input: {
    tenantId: string;
    userId?: string;
    role?: UserRole;
    ipAddress?: string | null;
    userAgent?: string | null;
    correlationId?: string;
    sessionTtlSeconds?: number;
  },
  deps: AuthRepositoryDeps = {}
): Promise<{
  rawSessionToken: string;
  sessionId: string;
  expiresAt: Date;
  user: OltpAuthUser;
  displayName: string;
} | null> {
  const now = new Date();
  const ttlSeconds = Math.min(
    Math.max(Math.floor(input.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS), 300),
    7 * 24 * 60 * 60
  );
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
  const rawSessionToken = generateRandomToken(32);
  const tokenHash = await sha256Hex(rawSessionToken);

  return withTenantTransaction(db, input.tenantId, async (tx) => {
    let query = tx
      .selectFrom('users')
      .select(['id', 'tenant_id', 'email', 'display_name', 'role', 'user_type', 'status'])
      .where('tenant_id', '=', input.tenantId)
      .where('user_type', '=', 'member')
      .where('status', '=', 'active');
    if (input.userId) {
      query = query.where('id', '=', input.userId);
    } else if (input.role) {
      query = query.where('role', '=', input.role);
    } else {
      return null;
    }

    const row = await query.orderBy('id', 'asc').executeTakeFirst();
    if (!row) return null;

    const sessionId = crypto.randomUUID();
    await tx
      .insertInto('sessions')
      .values({
        id: sessionId,
        tenant_id: row.tenant_id,
        user_id: row.id,
        token_hash: tokenHash,
        ip_address: input.ipAddress ?? null,
        user_agent: input.userAgent ? input.userAgent.slice(0, 512) : null,
        expires_at: expiresAt,
      })
      .execute();

    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: row.tenant_id,
      actorId: row.id,
      actorEmail: row.email,
      actorIp: input.ipAddress,
      correlationId: input.correlationId,
      action: 'auth.dev_login',
      targetType: 'session',
      targetId: sessionId,
      status: 'allowed',
      metadata: {
        role: row.role,
      },
    });

    return {
      rawSessionToken,
      sessionId,
      expiresAt,
      displayName: row.display_name,
      user: {
        id: row.id,
        tenantId: row.tenant_id,
        email: row.email,
        role: row.role,
        userType: row.user_type,
        status: row.status,
      },
    };
  });
}
