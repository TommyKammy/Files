import crypto from 'node:crypto';
import { sql, type Kysely, type Transaction } from 'kysely';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import { generateRandomToken, sha256Hex } from '../domain/oidc.js';
import {
  parseScimFilterEq,
  type NormalizedScimGroupInput,
  type NormalizedScimUserInput,
  type ScimGroupDbRow,
  type ScimGroupMemberRef,
  type ScimGroupPatchUpdates,
  type ScimUserDbRow,
  type ScimUserPatchUpdates,
} from '../domain/scim.js';
import { canonicalIdempotencyPayloadHash } from '../security/idempotency.js';
import type { OltpAuthUser } from './authorization-repository.js';
import {
  recordAuthAuditAndOutboxInTx,
  revokeAllUserSessionsInTx,
  type AuthRepositoryDeps,
} from './auth-session-repository.js';
import {
  lockIdempotencyKey,
  lockTenantFolderHierarchy,
  OltpDomainError,
} from './folder-repository.js';
import {
  assertIdempotencyRecordMatches,
  insertIdempotencyRecordInTx,
  readIdempotencyRecordInTx,
} from './idempotency-repository.js';
import { lockTenantSyncFeed } from './sync-repository.js';

const LAST_USED_THROTTLE_MS = 60 * 60 * 1000;
const MAX_TOKEN_NAME_LENGTH = 120;
const MAX_IDP_ISSUER_LENGTH = 320;

export interface ScimAuthContext {
  scimTokenId: string;
  tenantId: string;
  idpIssuer: string;
  tokenName: string;
}

export interface AdminScimTokenDto {
  id: string;
  name: string;
  idpIssuer: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
  status: 'active' | 'revoked';
}

function getPgErrorCode(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const code = (err as { code?: unknown }).code;
  return typeof code === 'string' ? code : undefined;
}

function toAdminScimTokenDto(row: {
  id: string;
  name: string;
  idp_issuer: string;
  last_used_at: Date | null;
  revoked_at: Date | null;
  created_at: Date;
}): AdminScimTokenDto {
  return {
    id: row.id,
    name: row.name,
    idpIssuer: row.idp_issuer,
    lastUsedAt: row.last_used_at ? row.last_used_at.toISOString() : null,
    revokedAt: row.revoked_at ? row.revoked_at.toISOString() : null,
    createdAt: row.created_at.toISOString(),
    status: row.revoked_at ? 'revoked' : 'active',
  };
}

async function requireActiveSysAdminMemberInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser
): Promise<OltpAuthUser> {
  const row = await tx
    .selectFrom('users')
    .select(['id', 'tenant_id', 'email', 'role', 'user_type', 'status'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', user.id)
    .forShare()
    .executeTakeFirst();
  if (!row || row.status !== 'active' || row.user_type !== 'member' || row.role !== 'sys_admin') {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'Active sys_admin member role required to manage SCIM tokens'
    );
  }
  return {
    id: row.id,
    tenantId: row.tenant_id,
    email: row.email,
    role: row.role,
    userType: row.user_type,
    status: row.status,
  };
}

function normalizeTokenName(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new OltpDomainError('INVALID_SCIM_TOKEN_NAME', 400, 'name must be a non-empty string');
  }
  const name = raw.trim();
  if (!name || name.length > MAX_TOKEN_NAME_LENGTH) {
    throw new OltpDomainError(
      'INVALID_SCIM_TOKEN_NAME',
      400,
      `name must be 1..${MAX_TOKEN_NAME_LENGTH} characters`
    );
  }
  return name;
}

function normalizeIdpIssuer(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new OltpDomainError('INVALID_IDP_ISSUER', 400, 'idpIssuer must be a non-empty string');
  }
  const issuer = raw.trim().replace(/\/$/, '');
  if (!issuer || issuer.length > MAX_IDP_ISSUER_LENGTH) {
    throw new OltpDomainError(
      'INVALID_IDP_ISSUER',
      400,
      `idpIssuer must be 1..${MAX_IDP_ISSUER_LENGTH} characters`
    );
  }
  return issuer;
}

// ---------------------------------------------------------------------------
// Admin SCIM Bearer Token Management (`sys_admin` member only)
// ---------------------------------------------------------------------------

export async function listScimTokens(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser
): Promise<{
  tokens: AdminScimTokenDto[];
  total: number;
  activeCount: number;
  revokedCount: number;
  endpoint: '/scim/v2';
}> {
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    const active = await requireActiveSysAdminMemberInTx(tx, user);
    const rows = await tx
      .selectFrom('scim_tokens')
      .select(['id', 'name', 'idp_issuer', 'last_used_at', 'revoked_at', 'created_at'])
      .where('tenant_id', '=', active.tenantId)
      .orderBy('created_at', 'desc')
      .execute();
    const tokens = rows.map(toAdminScimTokenDto);
    const activeCount = tokens.filter((t) => t.status === 'active').length;
    return {
      tokens,
      total: tokens.length,
      activeCount,
      revokedCount: tokens.length - activeCount,
      endpoint: '/scim/v2',
    };
  });
}

export async function createScimTokenIdempotent(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    name: unknown;
    idpIssuer: unknown;
    idempotencyKey?: string;
    requireIdempotencyKey?: boolean;
    ipAddress?: string | null;
    correlationId?: string;
  },
  deps: AuthRepositoryDeps = {}
): Promise<
  | { token: string; scimToken: AdminScimTokenDto; replayed: false; currentState: 'active' }
  | {
      token: null;
      scimToken: AdminScimTokenDto | null;
      replayed: true;
      currentState: 'active' | 'revoked' | 'deleted';
    }
> {
  const idempotencyKey = input.idempotencyKey?.trim() || undefined;
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    // Global lock order: oltp_idempotency -> users (FOR SHARE in requireActiveSysAdminMemberInTx).
    if (idempotencyKey) {
      await lockIdempotencyKey(tx, user.tenantId, idempotencyKey);
    }
    const active = await requireActiveSysAdminMemberInTx(tx, user);
    const name = normalizeTokenName(input.name);
    const idpIssuer = normalizeIdpIssuer(input.idpIssuer);
    if (input.requireIdempotencyKey && !idempotencyKey) {
      throw new OltpDomainError(
        'IDEMPOTENCY_KEY_REQUIRED',
        400,
        'Idempotency-Key header or idempotencyKey body field is required'
      );
    }
    const payloadHash = canonicalIdempotencyPayloadHash({ name, idpIssuer });

    if (idempotencyKey) {
      const existingIdem = await readIdempotencyRecordInTx(tx, active.tenantId, idempotencyKey);
      if (existingIdem) {
        assertIdempotencyRecordMatches(existingIdem, {
          actorId: active.id,
          action: 'scim_token.create',
          payloadHash,
        });
        const replayTokenId =
          typeof existingIdem.result_json.tokenId === 'string'
            ? existingIdem.result_json.tokenId
            : '';
        const liveRow = replayTokenId
          ? await tx
              .selectFrom('scim_tokens')
              .select(['id', 'name', 'idp_issuer', 'last_used_at', 'revoked_at', 'created_at'])
              .where('tenant_id', '=', active.tenantId)
              .where('id', '=', replayTokenId)
              .executeTakeFirst()
          : undefined;
        return {
          token: null,
          scimToken: liveRow ? toAdminScimTokenDto(liveRow) : null,
          replayed: true,
          currentState: liveRow ? (liveRow.revoked_at ? 'revoked' : 'active') : 'deleted',
        };
      }
    }

    const plaintext = `scim_${generateRandomToken(32)}`;
    const tokenHash = await sha256Hex(plaintext);
    const id = crypto.randomUUID();
    const inserted = await tx
      .insertInto('scim_tokens')
      .values({
        id,
        tenant_id: active.tenantId,
        name,
        idp_issuer: idpIssuer,
        token_hash: tokenHash,
        last_used_at: null,
        revoked_at: null,
        created_by: active.id,
      })
      .returning(['id', 'name', 'idp_issuer', 'last_used_at', 'revoked_at', 'created_at'])
      .executeTakeFirstOrThrow();

    const operationId = `auth-${crypto.randomUUID()}`;
    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: active.tenantId,
      actorId: active.id,
      actorEmail: active.email,
      actorIp: input.ipAddress,
      correlationId: input.correlationId,
      operationId,
      action: 'scim.token_created',
      targetType: 'scim_token',
      targetId: id,
      status: 'allowed',
      metadata: {
        name,
        idpIssuer,
      },
    });

    if (idempotencyKey) {
      // Never store plaintext secrets or hashes in operation_idempotency.
      await insertIdempotencyRecordInTx(tx, {
        tenantId: active.tenantId,
        idempotencyKey,
        actorId: active.id,
        operationId,
        action: 'scim_token.create',
        payloadHash,
        resultJson: { tokenId: id },
      });
    }

    return {
      token: plaintext,
      scimToken: toAdminScimTokenDto(inserted),
      replayed: false,
      currentState: 'active',
    };
  });
}

export async function createScimToken(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    name: unknown;
    idpIssuer: unknown;
    idempotencyKey?: string;
    ipAddress?: string | null;
    correlationId?: string;
  },
  deps: AuthRepositoryDeps = {}
): Promise<{ token: string; scimToken: AdminScimTokenDto }> {
  const res = await createScimTokenIdempotent(db, user, input, deps);
  if (res.token === null || res.scimToken === null) {
    throw new OltpDomainError(
      'IDEMPOTENCY_CONFLICT',
      409,
      'SCIM token creation was already committed for this idempotency key'
    );
  }
  return { token: res.token, scimToken: res.scimToken };
}

export async function rotateScimToken(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  input: { tokenId: string; ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps = {}
): Promise<{ token: string; scimToken: AdminScimTokenDto; revokedTokenId: string }> {
  const plaintext = `scim_${generateRandomToken(32)}`;
  const tokenHash = await sha256Hex(plaintext);
  const now = new Date();

  return withTenantTransaction(db, user.tenantId, async (tx) => {
    const active = await requireActiveSysAdminMemberInTx(tx, user);
    const existing = await tx
      .selectFrom('scim_tokens')
      .select(['id', 'name', 'idp_issuer', 'revoked_at'])
      .where('tenant_id', '=', active.tenantId)
      .where('id', '=', input.tokenId)
      .forUpdate()
      .executeTakeFirst();

    if (!existing) {
      throw new OltpDomainError('SCIM_TOKEN_NOT_FOUND', 404, 'SCIM token not found');
    }
    if (existing.revoked_at) {
      throw new OltpDomainError(
        'SCIM_TOKEN_ALREADY_REVOKED',
        409,
        'Cannot rotate an already revoked SCIM token'
      );
    }

    await tx
      .updateTable('scim_tokens')
      .set({ revoked_at: now })
      .where('tenant_id', '=', active.tenantId)
      .where('id', '=', existing.id)
      .execute();

    const nextId = crypto.randomUUID();
    const inserted = await tx
      .insertInto('scim_tokens')
      .values({
        id: nextId,
        tenant_id: active.tenantId,
        name: existing.name,
        idp_issuer: existing.idp_issuer,
        token_hash: tokenHash,
        last_used_at: null,
        revoked_at: null,
        created_by: active.id,
      })
      .returning(['id', 'name', 'idp_issuer', 'last_used_at', 'revoked_at', 'created_at'])
      .executeTakeFirstOrThrow();

    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: active.tenantId,
      actorId: active.id,
      actorEmail: active.email,
      actorIp: input.ipAddress,
      correlationId: input.correlationId,
      action: 'scim.token_rotated',
      targetType: 'scim_token',
      targetId: nextId,
      status: 'allowed',
      metadata: {
        revokedTokenId: existing.id,
        name: existing.name,
        idpIssuer: existing.idp_issuer,
      },
    });

    return {
      token: plaintext,
      scimToken: toAdminScimTokenDto(inserted),
      revokedTokenId: existing.id,
    };
  });
}

export async function revokeScimToken(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  input: { tokenId: string; ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps = {}
): Promise<{ scimToken: AdminScimTokenDto; alreadyRevoked: boolean }> {
  const now = new Date();
  return withTenantTransaction(db, user.tenantId, async (tx) => {
    const active = await requireActiveSysAdminMemberInTx(tx, user);
    const existing = await tx
      .selectFrom('scim_tokens')
      .select(['id', 'name', 'idp_issuer', 'last_used_at', 'revoked_at', 'created_at'])
      .where('tenant_id', '=', active.tenantId)
      .where('id', '=', input.tokenId)
      .forUpdate()
      .executeTakeFirst();
    if (!existing) {
      throw new OltpDomainError('SCIM_TOKEN_NOT_FOUND', 404, 'SCIM token not found');
    }
    if (existing.revoked_at) {
      return {
        scimToken: toAdminScimTokenDto(existing),
        alreadyRevoked: true,
      };
    }
    const updated = await tx
      .updateTable('scim_tokens')
      .set({ revoked_at: now })
      .where('tenant_id', '=', active.tenantId)
      .where('id', '=', existing.id)
      .returning(['id', 'name', 'idp_issuer', 'last_used_at', 'revoked_at', 'created_at'])
      .executeTakeFirstOrThrow();

    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: active.tenantId,
      actorId: active.id,
      actorEmail: active.email,
      actorIp: input.ipAddress,
      correlationId: input.correlationId,
      action: 'scim.token_revoked',
      targetType: 'scim_token',
      targetId: existing.id,
      status: 'allowed',
      metadata: {
        name: existing.name,
        idpIssuer: existing.idp_issuer,
      },
    });

    return {
      scimToken: toAdminScimTokenDto(updated),
      alreadyRevoked: false,
    };
  });
}

// ---------------------------------------------------------------------------
// SCIM 2.0 Bearer Authentication (ignores X-Tenant-Id strictly)
// ---------------------------------------------------------------------------

export async function authenticateScimBearerToken(
  db: Kysely<OltpDatabase>,
  authHeader: string | undefined
): Promise<ScimAuthContext | null> {
  if (!authHeader) return null;
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  const rawToken = match[1].trim();
  if (!rawToken) return null;

  const tokenHash = await sha256Hex(rawToken);
  const lookup = await sql<{
    id: string;
    tenant_id: string;
    idp_issuer: string;
    name: string;
    last_used_at: Date | null;
  }>`
    SELECT id, tenant_id, idp_issuer, name, last_used_at
      FROM public.lookup_scim_token_by_hash(${tokenHash})
  `.execute(db);
  const hit = lookup.rows[0];
  if (!hit) return null;

  const nowMs = Date.now();
  const lastUsedMs = hit.last_used_at ? hit.last_used_at.getTime() : Number.NaN;
  if (!Number.isFinite(lastUsedMs) || nowMs - lastUsedMs >= LAST_USED_THROTTLE_MS) {
    await withTenantTransaction(db, hit.tenant_id, (tx) =>
      tx
        .updateTable('scim_tokens')
        .set({ last_used_at: new Date(nowMs) })
        .where('tenant_id', '=', hit.tenant_id)
        .where('id', '=', hit.id)
        .where('revoked_at', 'is', null)
        .execute()
    ).catch(() => {});
  }

  return {
    scimTokenId: hit.id,
    tenantId: hit.tenant_id,
    idpIssuer: hit.idp_issuer,
    tokenName: hit.name,
  };
}

// ---------------------------------------------------------------------------
// SCIM 2.0 Users (strictly user_type = 'member'; guests are never exposed)
// ---------------------------------------------------------------------------

const USER_SELECT = [
  'id',
  'tenant_id',
  'idp_issuer',
  'external_idp_id',
  'email',
  'display_name',
  'given_name',
  'family_name',
  'department',
  'status',
  'created_at',
  'updated_at',
] as const;

export async function scimListUsers(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  opts: { filter?: string; offset: number; limit: number }
): Promise<{ rows: ScimUserDbRow[]; totalResults: number }> {
  const hasRawFilter = typeof opts.filter === 'string' && opts.filter.trim().length > 0;
  const parsedFilter = hasRawFilter ? parseScimFilterEq(opts.filter) : null;
  if (hasRawFilter && !parsedFilter) {
    throw new OltpDomainError(
      'SCIM_INVALID_FILTER',
      400,
      'Unsupported or malformed SCIM filter; only equality filters (<attr> eq "<value>") are supported'
    );
  }
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    let base = tx
      .selectFrom('users')
      .where('tenant_id', '=', scim.tenantId)
      .where('user_type', '=', 'member');

    if (parsedFilter) {
      const attr = parsedFilter.attr.toLowerCase();
      if (attr === 'username' || attr === 'emails.value') {
        base = base.where(sql`lower(email)`, '=', parsedFilter.value.toLowerCase());
      } else if (attr === 'externalid') {
        base = base.where('external_idp_id', '=', parsedFilter.value);
      } else if (attr === 'id') {
        base = base.where('id', '=', parsedFilter.value);
      } else {
        return { rows: [], totalResults: 0 };
      }
    }

    const countRow = await base
      .select((eb) => eb.fn.countAll<string>().as('cnt'))
      .executeTakeFirstOrThrow();
    const rows =
      opts.limit > 0
        ? await base
            .select([...USER_SELECT])
            .orderBy('created_at', 'asc')
            .orderBy('id', 'asc')
            .offset(opts.offset)
            .limit(opts.limit)
            .execute()
        : [];
    return { rows, totalResults: Number(countRow.cnt) };
  });
}

export async function scimGetUser(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  userId: string
): Promise<ScimUserDbRow | null> {
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    const row = await tx
      .selectFrom('users')
      .select([...USER_SELECT])
      .where('tenant_id', '=', scim.tenantId)
      .where('id', '=', userId)
      .where('user_type', '=', 'member')
      .executeTakeFirst();
    return row ?? null;
  });
}

export async function scimCreateUser(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  input: NormalizedScimUserInput,
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps = {}
): Promise<ScimUserDbRow> {
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    const emailConflict = await tx
      .selectFrom('users')
      .select(['id'])
      .where('tenant_id', '=', scim.tenantId)
      .where(sql`lower(email)`, '=', input.email.toLowerCase())
      .executeTakeFirst();
    if (emailConflict) {
      throw new OltpDomainError(
        'SCIM_USER_CONFLICT',
        409,
        'User with the same email already exists in tenant'
      );
    }
    const id = crypto.randomUUID();
    let inserted: ScimUserDbRow;
    try {
      inserted = await tx
        .insertInto('users')
        .values({
          id,
          tenant_id: scim.tenantId,
          idp_issuer: scim.idpIssuer,
          external_idp_id: input.externalIdpId,
          email: input.email,
          display_name: input.displayName,
          given_name: input.givenName,
          family_name: input.familyName,
          department: input.department,
          role: 'member',
          user_type: 'member',
          status: input.active === false ? 'suspended' : 'active',
        })
        .returning([...USER_SELECT])
        .executeTakeFirstOrThrow();
    } catch (err) {
      if (getPgErrorCode(err) === '23505') {
        throw new OltpDomainError(
          'SCIM_USER_CONFLICT',
          409,
          'Email or externalId conflicts with another user'
        );
      }
      throw err;
    }

    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: scim.tenantId,
      actorId: null,
      actorEmail: `scim:${scim.tokenName}`,
      actorIp: meta.ipAddress,
      correlationId: meta.correlationId,
      action: 'scim.user_created',
      targetType: 'user',
      targetId: inserted.id,
      status: 'allowed',
      metadata: {
        scimTokenId: scim.scimTokenId,
        idpIssuer: scim.idpIssuer,
        status: inserted.status,
      },
    });
    return inserted;
  });
}

async function applyScimUserUpdateInTx(
  tx: Transaction<OltpDatabase>,
  scim: ScimAuthContext,
  existing: ScimUserDbRow,
  updates: ScimUserPatchUpdates,
  auditAction: 'scim.user_updated' | 'scim.user_suspended' | 'scim.user_deleted',
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps
): Promise<ScimUserDbRow> {
  const nextEmail = updates.email ?? existing.email;
  const nextDisplayName = updates.displayName ?? existing.display_name;
  const nextGivenName =
    updates.givenName !== undefined ? updates.givenName : existing.given_name;
  const nextFamilyName =
    updates.familyName !== undefined ? updates.familyName : existing.family_name;
  const nextDepartment =
    updates.department !== undefined ? updates.department : existing.department;
  const nextExternalId =
    updates.externalIdpId !== undefined ? updates.externalIdpId : existing.external_idp_id;
  const nextStatus: 'active' | 'suspended' =
    updates.active === undefined
      ? existing.status
      : updates.active
        ? 'active'
        : 'suspended';
  if (existing.idp_issuer !== null && existing.idp_issuer !== scim.idpIssuer) {
    throw new OltpDomainError(
      'SCIM_ISSUER_MISMATCH',
      403,
      'Cannot modify user bound to a different identity provider issuer'
    );
  }
  const now = new Date();
  const externalIdChanged =
    updates.externalIdpId !== undefined && updates.externalIdpId !== existing.external_idp_id;
  const isNewlySuspending = nextStatus === 'suspended' && existing.status !== 'suspended';

  let updated: ScimUserDbRow;
  try {
    updated = await tx
      .updateTable('users')
      .set({
        idp_issuer: existing.idp_issuer ?? scim.idpIssuer,
        external_idp_id: nextExternalId,
        email: nextEmail,
        display_name: nextDisplayName,
        given_name: nextGivenName,
        family_name: nextFamilyName,
        department: nextDepartment,
        status: nextStatus,
        updated_at: now,
      })
      .where('tenant_id', '=', scim.tenantId)
      .where('id', '=', existing.id)
      .where('user_type', '=', 'member')
      .returning([...USER_SELECT])
      .executeTakeFirstOrThrow();
  } catch (err) {
    if (getPgErrorCode(err) === '23505') {
      throw new OltpDomainError(
        'SCIM_USER_CONFLICT',
        409,
        'Email or externalId conflicts with another user'
      );
    }
    throw err;
  }

  let revokedSessions = 0;
  if (isNewlySuspending || externalIdChanged) {
    revokedSessions = await revokeAllUserSessionsInTx(tx, scim.tenantId, existing.id, now);
    if (isNewlySuspending) {
      await lockTenantSyncFeed(tx, scim.tenantId);
      await tx
        .insertInto('sync_changes')
        .values({
          tenant_id: scim.tenantId,
          entity_type: 'user',
          entity_id: existing.id,
          folder_id: null,
          action: 'user.suspended',
          payload_json: {
            previousStatus: existing.status,
            status: 'suspended',
            updatedAt: now.toISOString(),
          },
        })
        .execute();
    }
  }

  await recordAuthAuditAndOutboxInTx(tx, deps, {
    tenantId: scim.tenantId,
    actorId: null,
    actorEmail: `scim:${scim.tokenName}`,
    actorIp: meta.ipAddress,
    correlationId: meta.correlationId,
    action:
      auditAction === 'scim.user_deleted'
        ? 'scim.user_deleted'
        : isNewlySuspending
          ? 'scim.user_suspended'
          : 'scim.user_updated',
    targetType: 'user',
    targetId: existing.id,
    status: 'allowed',
    metadata: {
      scimTokenId: scim.scimTokenId,
      idpIssuer: scim.idpIssuer,
      previousStatus: existing.status,
      nextStatus,
      revokedSessions,
    },
  });
  return updated;
}

export async function scimUpdateUser(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  userId: string,
  updates: ScimUserPatchUpdates,
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps = {}
): Promise<ScimUserDbRow | null> {
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    const existing = await tx
      .selectFrom('users')
      .select([...USER_SELECT])
      .where('tenant_id', '=', scim.tenantId)
      .where('id', '=', userId)
      .where('user_type', '=', 'member')
      // Non-key columns only: FOR NO KEY UPDATE avoids deadlocks with FK KEY SHARE locks
      // acquired by concurrent group_members / sessions inserts.
      .forNoKeyUpdate()
      .executeTakeFirst();
    if (!existing) return null;
    return applyScimUserUpdateInTx(tx, scim, existing, updates, 'scim.user_updated', meta, deps);
  });
}

export async function scimDeleteUser(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  userId: string,
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps = {}
): Promise<boolean> {
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    const existing = await tx
      .selectFrom('users')
      .select([...USER_SELECT])
      .where('tenant_id', '=', scim.tenantId)
      .where('id', '=', userId)
      .where('user_type', '=', 'member')
      // Non-key columns only: FOR NO KEY UPDATE avoids deadlocks with FK KEY SHARE locks
      // acquired by concurrent group_members / sessions inserts.
      .forNoKeyUpdate()
      .executeTakeFirst();
    if (!existing) return false;
    await applyScimUserUpdateInTx(
      tx,
      scim,
      existing,
      { active: false },
      'scim.user_deleted',
      meta,
      deps
    );
    return true;
  });
}

// ---------------------------------------------------------------------------
// SCIM 2.0 Groups (member-only validation + authz_epoch / permission_epoch bump)
// ---------------------------------------------------------------------------

async function loadGroupMembersInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  groupId: string
): Promise<ScimGroupMemberRef[]> {
  const rows = await tx
    .selectFrom('group_members as gm')
    .innerJoin('users as u', (join) =>
      join
        .onRef('u.tenant_id', '=', 'gm.tenant_id')
        .onRef('u.id', '=', 'gm.user_id')
    )
    .select(['gm.user_id as value', 'u.display_name as display'])
    .where('gm.tenant_id', '=', tenantId)
    .where('gm.group_id', '=', groupId)
    .where('u.user_type', '=', 'member')
    .orderBy('gm.user_id', 'asc')
    .execute();
  return rows;
}

async function lockUsersForNoKeyUpdateInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userIds: string[]
): Promise<void> {
  const uniqueSorted = [...new Set(userIds)].sort();
  if (uniqueSorted.length === 0) return;
  await tx
    .selectFrom('users')
    .select('id')
    .where('tenant_id', '=', tenantId)
    .where('id', 'in', uniqueSorted)
    .orderBy('id', 'asc')
    // Non-key columns only: FOR NO KEY UPDATE is compatible with FK KEY SHARE locks
    // held by group_members / sessions inserts, preventing lock-upgrade deadlocks.
    .forNoKeyUpdate()
    .execute();
}

async function validateMemberIdsInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userIds: string[]
): Promise<string[]> {
  const unique = [...new Set(userIds)];
  if (unique.length === 0) return [];
  const validRows = await tx
    .selectFrom('users')
    .select('id')
    .where('tenant_id', '=', tenantId)
    .where('user_type', '=', 'member')
    .where('id', 'in', unique)
    .execute();
  const validSet = new Set(validRows.map((r) => r.id));
  return unique.filter((id) => !validSet.has(id));
}

async function bumpEpochsForGroupMembershipChangeInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  affectedUserIds: string[],
  now: Date
): Promise<void> {
  // Always lock/update `users` (sorted by id, FOR NO KEY UPDATE) BEFORE `tenants`
  // to stay compatible with FK KEY SHARE locks from group_members inserts and match
  // the user -> tenant lock ordering used by revokeAllUserSessionsInTx.
  const uniqueSorted = [...new Set(affectedUserIds)].sort();
  if (uniqueSorted.length > 0) {
    await lockUsersForNoKeyUpdateInTx(tx, tenantId, uniqueSorted);
    await tx
      .updateTable('users')
      .set({ permission_epoch: sql<string>`permission_epoch + 1`, updated_at: now })
      .where('tenant_id', '=', tenantId)
      .where('id', 'in', uniqueSorted)
      .execute();
  }

  await tx
    .updateTable('tenants')
    .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
    .where('id', '=', tenantId)
    .execute();
}

export async function scimListGroups(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  opts: { filter?: string; offset: number; limit: number }
): Promise<{ groups: Array<{ row: ScimGroupDbRow; members: ScimGroupMemberRef[] }>; totalResults: number }> {
  const hasRawFilter = typeof opts.filter === 'string' && opts.filter.trim().length > 0;
  const parsedFilter = hasRawFilter ? parseScimFilterEq(opts.filter) : null;
  if (hasRawFilter && !parsedFilter) {
    throw new OltpDomainError(
      'SCIM_INVALID_FILTER',
      400,
      'Unsupported or malformed SCIM filter; only equality filters (<attr> eq "<value>") are supported'
    );
  }
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    let base = tx.selectFrom('groups').where('tenant_id', '=', scim.tenantId);
    if (parsedFilter) {
      const attr = parsedFilter.attr.toLowerCase();
      if (attr === 'displayname') {
        base = base.where(sql`lower(name)`, '=', parsedFilter.value.toLowerCase());
      } else if (attr === 'externalid') {
        base = base.where('external_idp_id', '=', parsedFilter.value);
      } else if (attr === 'id') {
        base = base.where('id', '=', parsedFilter.value);
      } else {
        return { groups: [], totalResults: 0 };
      }
    }
    const countRow = await base
      .select((eb) => eb.fn.countAll<string>().as('cnt'))
      .executeTakeFirstOrThrow();
    const rows =
      opts.limit > 0
        ? await base
            .select(['id', 'tenant_id', 'external_idp_id', 'name', 'created_at'])
            .orderBy('created_at', 'asc')
            .orderBy('id', 'asc')
            .offset(opts.offset)
            .limit(opts.limit)
            .execute()
        : [];
    const groups: Array<{ row: ScimGroupDbRow; members: ScimGroupMemberRef[] }> = [];
    for (const row of rows) {
      const members = await loadGroupMembersInTx(tx, scim.tenantId, row.id);
      groups.push({ row, members });
    }
    return { groups, totalResults: Number(countRow.cnt) };
  });
}

export async function scimGetGroup(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  groupId: string
): Promise<{ row: ScimGroupDbRow; members: ScimGroupMemberRef[] } | null> {
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    const row = await tx
      .selectFrom('groups')
      .select(['id', 'tenant_id', 'external_idp_id', 'name', 'created_at'])
      .where('tenant_id', '=', scim.tenantId)
      .where('id', '=', groupId)
      .executeTakeFirst();
    if (!row) return null;
    const members = await loadGroupMembersInTx(tx, scim.tenantId, row.id);
    return { row, members };
  });
}

export async function scimCreateGroup(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  input: NormalizedScimGroupInput,
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps = {}
): Promise<{ row: ScimGroupDbRow; members: ScimGroupMemberRef[] }> {
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    // Lock candidate users in sorted id order (FOR NO KEY UPDATE) before inserting
    // into group_members so concurrent membership writes never deadlock on FK locks.
    await lockUsersForNoKeyUpdateInTx(tx, scim.tenantId, input.memberIds);
    const invalidIds = await validateMemberIdsInTx(tx, scim.tenantId, input.memberIds);
    if (invalidIds.length > 0) {
      throw new OltpDomainError(
        'SCIM_INVALID_MEMBERS',
        400,
        `Invalid, guest, or cross-tenant member IDs: ${invalidIds.join(', ')}`
      );
    }

    const id = crypto.randomUUID();
    let row: ScimGroupDbRow;
    try {
      row = await tx
        .insertInto('groups')
        .values({
          id,
          tenant_id: scim.tenantId,
          external_idp_id: input.externalIdpId,
          name: input.displayName,
        })
        .returning(['id', 'tenant_id', 'external_idp_id', 'name', 'created_at'])
        .executeTakeFirstOrThrow();
    } catch (err) {
      if (getPgErrorCode(err) === '23505') {
        throw new OltpDomainError(
          'SCIM_GROUP_CONFLICT',
          409,
          'Group name or externalId already exists in tenant'
        );
      }
      throw err;
    }

    if (input.memberIds.length > 0) {
      for (const userId of input.memberIds) {
        await tx
          .insertInto('group_members')
          .values({
            tenant_id: scim.tenantId,
            group_id: row.id,
            user_id: userId,
          })
          .onConflict((oc) => oc.columns(['tenant_id', 'group_id', 'user_id']).doNothing())
          .execute();
      }
      await bumpEpochsForGroupMembershipChangeInTx(tx, scim.tenantId, input.memberIds, new Date());
    }

    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: scim.tenantId,
      actorId: null,
      actorEmail: `scim:${scim.tokenName}`,
      actorIp: meta.ipAddress,
      correlationId: meta.correlationId,
      action: 'scim.group_created',
      targetType: 'group',
      targetId: row.id,
      status: 'allowed',
      metadata: {
        scimTokenId: scim.scimTokenId,
        idpIssuer: scim.idpIssuer,
        displayName: row.name,
        memberCount: input.memberIds.length,
      },
    });

    const members = await loadGroupMembersInTx(tx, scim.tenantId, row.id);
    return { row, members };
  });
}

export async function scimPatchGroup(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  groupId: string,
  patch: ScimGroupPatchUpdates,
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps = {}
): Promise<{ row: ScimGroupDbRow; members: ScimGroupMemberRef[] } | null> {
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    await lockTenantFolderHierarchy(tx, scim.tenantId);
    const existing = await tx
      .selectFrom('groups')
      .select(['id', 'tenant_id', 'external_idp_id', 'name', 'created_at'])
      .where('tenant_id', '=', scim.tenantId)
      .where('id', '=', groupId)
      .forUpdate()
      .executeTakeFirst();
    if (!existing) return null;

    const currentRows =
      patch.replaceMembers !== undefined
        ? await tx
            .selectFrom('group_members')
            .select('user_id')
            .where('tenant_id', '=', scim.tenantId)
            .where('group_id', '=', groupId)
            .execute()
        : [];
    const idsToValidate = [
      ...(patch.replaceMembers ?? []),
      ...patch.addMemberIds,
    ];
    // Lock all users that may be validated, removed, or have epochs bumped in one
    // sorted FOR NO KEY UPDATE pass before mutating group_members.
    await lockUsersForNoKeyUpdateInTx(tx, scim.tenantId, [
      ...idsToValidate,
      ...patch.removeMemberIds,
      ...currentRows.map((r) => r.user_id),
    ]);
    const invalidIds = await validateMemberIdsInTx(tx, scim.tenantId, idsToValidate);
    if (invalidIds.length > 0) {
      throw new OltpDomainError(
        'SCIM_INVALID_MEMBERS',
        400,
        `Invalid, guest, or cross-tenant member IDs: ${invalidIds.join(', ')}`
      );
    }

    const nextName = patch.displayName ?? existing.name;
    const nextExternalId =
      patch.externalIdpId !== undefined ? patch.externalIdpId : existing.external_idp_id;

    let updatedRow = existing;
    if (nextName !== existing.name || nextExternalId !== existing.external_idp_id) {
      try {
        updatedRow = await tx
          .updateTable('groups')
          .set({
            name: nextName,
            external_idp_id: nextExternalId,
          })
          .where('tenant_id', '=', scim.tenantId)
          .where('id', '=', groupId)
          .returning(['id', 'tenant_id', 'external_idp_id', 'name', 'created_at'])
          .executeTakeFirstOrThrow();
      } catch (err) {
        if (getPgErrorCode(err) === '23505') {
          throw new OltpDomainError(
            'SCIM_GROUP_CONFLICT',
            409,
            'Group name or externalId conflicts'
          );
        }
        throw err;
      }
    }

    const affectedUsers = new Set<string>();
    let membershipChanged = false;

    if (patch.replaceMembers !== undefined) {
      const currentSet = new Set(currentRows.map((r) => r.user_id));
      const nextSet = new Set(patch.replaceMembers);

      for (const id of currentSet) {
        if (!nextSet.has(id)) {
          affectedUsers.add(id);
          membershipChanged = true;
        }
      }
      for (const id of nextSet) {
        if (!currentSet.has(id)) {
          affectedUsers.add(id);
          membershipChanged = true;
        }
      }

      if (membershipChanged) {
        await tx
          .deleteFrom('group_members')
          .where('tenant_id', '=', scim.tenantId)
          .where('group_id', '=', groupId)
          .execute();
        for (const userId of nextSet) {
          await tx
            .insertInto('group_members')
            .values({
              tenant_id: scim.tenantId,
              group_id: groupId,
              user_id: userId,
            })
            .execute();
        }
      }
    } else {
      if (patch.removeMemberIds.length > 0) {
        const deleted = await tx
          .deleteFrom('group_members')
          .where('tenant_id', '=', scim.tenantId)
          .where('group_id', '=', groupId)
          .where('user_id', 'in', patch.removeMemberIds)
          .returning('user_id')
          .execute();
        for (const r of deleted) {
          affectedUsers.add(r.user_id);
          membershipChanged = true;
        }
      }
      if (patch.addMemberIds.length > 0) {
        for (const userId of patch.addMemberIds) {
          const inserted = await tx
            .insertInto('group_members')
            .values({
              tenant_id: scim.tenantId,
              group_id: groupId,
              user_id: userId,
            })
            .onConflict((oc) => oc.columns(['tenant_id', 'group_id', 'user_id']).doNothing())
            .returning('user_id')
            .executeTakeFirst();
          if (inserted) {
            affectedUsers.add(inserted.user_id);
            membershipChanged = true;
          }
        }
      }
    }

    if (membershipChanged) {
      await bumpEpochsForGroupMembershipChangeInTx(
        tx,
        scim.tenantId,
        [...affectedUsers],
        new Date()
      );
    }

    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: scim.tenantId,
      actorId: null,
      actorEmail: `scim:${scim.tokenName}`,
      actorIp: meta.ipAddress,
      correlationId: meta.correlationId,
      action: 'scim.group_updated',
      targetType: 'group',
      targetId: groupId,
      status: 'allowed',
      metadata: {
        scimTokenId: scim.scimTokenId,
        idpIssuer: scim.idpIssuer,
        displayName: updatedRow.name,
        membershipChanged,
        affectedCount: affectedUsers.size,
      },
    });

    const members = await loadGroupMembersInTx(tx, scim.tenantId, groupId);
    return { row: updatedRow, members };
  });
}

export async function scimDeleteGroup(
  db: Kysely<OltpDatabase>,
  scim: ScimAuthContext,
  groupId: string,
  meta: { ipAddress?: string | null; correlationId?: string },
  deps: AuthRepositoryDeps = {}
): Promise<boolean> {
  return withTenantTransaction(db, scim.tenantId, async (tx) => {
    await lockTenantFolderHierarchy(tx, scim.tenantId);
    const existing = await tx
      .selectFrom('groups')
      .select(['id', 'name'])
      .where('tenant_id', '=', scim.tenantId)
      .where('id', '=', groupId)
      .forUpdate()
      .executeTakeFirst();
    if (!existing) return false;

    const currentMembers = await tx
      .selectFrom('group_members')
      .select('user_id')
      .where('tenant_id', '=', scim.tenantId)
      .where('group_id', '=', groupId)
      .execute();

    // Lock affected users in sorted id order (FOR NO KEY UPDATE) before deleting
    // the group / cascading group_members.
    await lockUsersForNoKeyUpdateInTx(
      tx,
      scim.tenantId,
      currentMembers.map((m) => m.user_id)
    );

    // Remove group-granted permissions before dropping the group so ACLs never linger.
    await tx
      .deleteFrom('permissions')
      .where('tenant_id', '=', scim.tenantId)
      .where('grantee_type', '=', 'group')
      .where('grantee_id', '=', groupId)
      .execute();

    await tx
      .deleteFrom('groups')
      .where('tenant_id', '=', scim.tenantId)
      .where('id', '=', groupId)
      .execute();

    await bumpEpochsForGroupMembershipChangeInTx(
      tx,
      scim.tenantId,
      currentMembers.map((m) => m.user_id),
      new Date()
    );

    await recordAuthAuditAndOutboxInTx(tx, deps, {
      tenantId: scim.tenantId,
      actorId: null,
      actorEmail: `scim:${scim.tokenName}`,
      actorIp: meta.ipAddress,
      correlationId: meta.correlationId,
      action: 'scim.group_deleted',
      targetType: 'group',
      targetId: groupId,
      status: 'allowed',
      metadata: {
        scimTokenId: scim.scimTokenId,
        idpIssuer: scim.idpIssuer,
        displayName: existing.name,
        removedMembers: currentMembers.length,
      },
    });
    return true;
  });
}
