import crypto from 'node:crypto';
import { sql, type Transaction } from 'kysely';
import type { OltpDatabase } from '../db/types.js';
import {
  can,
  FILE_PREVIEW_DIRECT_FILE_ROLES,
  FILE_PREVIEW_FOLDER_ROLES,
  filterFileTargetRoles,
  isResourceRole,
  synthesizeEffectiveAccess,
  type Capability,
  type ClassificationLabel,
  type ResourceRole,
  type UserRole,
  type UserType,
} from '../domain/capabilities.js';
import {
  intersectCapabilitiesWithTokenScopes,
  type ApiTokenContext,
} from '../domain/api-tokens.js';

export interface OltpAuthUser {
  id: string;
  tenantId: string;
  email: string;
  role: UserRole;
  userType: UserType;
  status: 'active' | 'suspended';
  readonly apiToken?: ApiTokenContext;
}

export interface TargetMetadata {
  exists: boolean;
  targetType: 'folder' | 'file';
  targetId: string;
  folderId: string | null;
  classification: ClassificationLabel;
  deletedAt: Date | null;
  uploadState?: 'pending' | 'active' | 'failed';
  accessMode: 'full' | 'path' | null;
  effectiveRole: ResourceRole | null;
  capabilities: Capability[];
  grantedRoles: ResourceRole[];
}

export interface AuthorizedFolderItem {
  id: string;
  parentId: string | null;
  name: string;
  depth: number;
  version: string;
  isPinned: boolean;
  classification: ClassificationLabel;
  accessMode: 'full' | 'path';
  effectiveRole: ResourceRole | null;
  capabilities: Capability[];
}

export interface AuthorizedFileItem {
  id: string;
  folderId: string | null;
  name: string;
  extension: string | null;
  mimeType: string;
  sizeBytes: string;
  classification: ClassificationLabel;
  updatedAt: string;
  version?: string;
  currentVersionId: string | null;
  effectiveRole: ResourceRole;
  capabilities: Capability[];
}

export class StaleCursorError extends Error {
  readonly code = 'STALE_CURSOR';
  readonly status = 409;

  constructor(message = 'Pagination cursor is stale due to an authorization generation change') {
    super(message);
    this.name = 'StaleCursorError';
  }
}

import {
  MIN_CURSOR_SIGNING_SECRET_LENGTH,
  hasValidCursorSigningSecretLength,
} from '../security/startup-guards.js';

export type DirectorySortBy = 'name' | 'updated_at' | 'size_bytes' | 'classification';
export type DirectorySortDir = 'asc' | 'desc';

const VALID_DIRECTORY_SORT_BY = new Set<DirectorySortBy>([
  'name',
  'updated_at',
  'size_bytes',
  'classification',
]);
const VALID_DIRECTORY_SORT_DIR = new Set<DirectorySortDir>(['asc', 'desc']);
const CLASSIFICATION_SORT_RE = /^[0-3]$/;
const SIZE_SORT_RE = /^[0-9]+$/;
const UPDATED_AT_SORT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
const PRINCIPAL_HASH_RE = /^[0-9a-f]{32}$/;
const CURSOR_SIG_RE = /^[0-9a-f]{32}$/;
const EPHEMERAL_CURSOR_SECRET = crypto.randomBytes(32).toString('hex');

function getCursorSigningKey(): string {
  const configured = process.env.OLTP_CURSOR_SIGNING_SECRET?.trim();
  return hasValidCursorSigningSecretLength(configured, MIN_CURSOR_SIGNING_SECRET_LENGTH)
    ? configured!
    : EPHEMERAL_CURSOR_SECRET;
}

export function hasConfiguredCursorSigningSecret(
  minLength = MIN_CURSOR_SIGNING_SECRET_LENGTH
): boolean {
  return hasValidCursorSigningSecretLength(process.env.OLTP_CURSOR_SIGNING_SECRET, minLength);
}

export function signOpaqueCursorPayload(payloadB64: string): string {
  return crypto
    .createHmac('sha256', getCursorSigningKey())
    .update(payloadB64, 'utf8')
    .digest('hex')
    .slice(0, 32);
}

export function verifyOpaqueCursorSignature(payloadB64: string, sig: string): boolean {
  if (!CURSOR_SIG_RE.test(sig)) return false;
  const expected = signOpaqueCursorPayload(payloadB64);
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export interface KeysetCursor {
  sortVal: string;
  id: string;
  authzEpoch: string;
  sortBy?: DirectorySortBy;
  sortDir?: DirectorySortDir;
  principalHash?: string;
}

export function computeKeysetPrincipalHash(
  tenantId: string,
  userId: string,
  apiTokenId: string | null,
  scopeKey: string
): string {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify({ tenantId, userId, apiTokenId, scopeKey }), 'utf8')
    .digest('hex')
    .slice(0, 32);
}

export function encodeKeysetCursor(cursor: KeysetCursor): string {
  const payloadB64 = Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url');
  return `${payloadB64}.${signOpaqueCursorPayload(payloadB64)}`;
}

export function decodeKeysetCursor(raw: string | undefined | null): KeysetCursor | null {
  if (!raw) return null;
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
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as Partial<KeysetCursor>;
    if (
      typeof parsed.sortVal !== 'string' ||
      typeof parsed.id !== 'string' ||
      parsed.id.length === 0 ||
      typeof parsed.authzEpoch !== 'string' ||
      parsed.authzEpoch.length === 0
    ) {
      return null;
    }
    if (parsed.sortBy !== undefined && !VALID_DIRECTORY_SORT_BY.has(parsed.sortBy)) {
      return null;
    }
    if (parsed.sortDir !== undefined && !VALID_DIRECTORY_SORT_DIR.has(parsed.sortDir)) {
      return null;
    }
    if (parsed.sortBy === 'classification' && !CLASSIFICATION_SORT_RE.test(parsed.sortVal)) {
      return null;
    }
    if (parsed.sortBy === 'size_bytes' && !SIZE_SORT_RE.test(parsed.sortVal)) {
      return null;
    }
    if (
      parsed.sortBy === 'updated_at' &&
      (!UPDATED_AT_SORT_RE.test(parsed.sortVal) || Number.isNaN(Date.parse(parsed.sortVal)))
    ) {
      return null;
    }
    if (parsed.principalHash !== undefined && (typeof parsed.principalHash !== 'string' || !PRINCIPAL_HASH_RE.test(parsed.principalHash))) {
      return null;
    }
    return {
      sortVal: parsed.sortVal,
      id: parsed.id,
      authzEpoch: parsed.authzEpoch,
      ...(parsed.principalHash !== undefined ? { principalHash: parsed.principalHash } : {}),
      ...(parsed.sortBy ? { sortBy: parsed.sortBy } : {}),
      ...(parsed.sortDir ? { sortDir: parsed.sortDir } : {}),
    };
  } catch {
    return null;
  }
}

export async function readDbClockTimestampInTx(
  tx: Transaction<OltpDatabase>
): Promise<Date> {
  const res = await sql<{ ts: Date }>`SELECT clock_timestamp() AS ts`.execute(tx);
  const raw = res.rows[0]?.ts;
  return raw instanceof Date ? raw : new Date(raw ?? Date.now());
}

/**
 * Reads both the expiry-aware resource authorization epoch (`accessEpoch`) and
 * the two-component governance epoch (`governanceAccessEpoch`) from a single
 * atomic SQL statement so both always reflect the exact same DB snapshot.
 */
export async function resolveAuthzAndGovernanceEpochs(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  options?: { asOf?: Date }
): Promise<{ accessEpoch: string; governanceAccessEpoch: string } | null> {
  const refTs = options?.asOf
    ? sql`${options.asOf.toISOString()}::timestamptz`
    : sql`now()`;
  const res = await sql<{
    tenant_epoch: string;
    user_epoch: string | null;
    expired_cnt: string | null;
    latest_expired_ts: string | null;
  }>`
    SELECT t.authz_epoch::text AS tenant_epoch,
           (
             SELECT u.permission_epoch::text
               FROM users u
              WHERE u.tenant_id = t.id
                AND u.id = ${userId}
           ) AS user_epoch,
           exp.expired_cnt::text AS expired_cnt,
           exp.latest_expired_ts AS latest_expired_ts
      FROM tenants t
      LEFT JOIN LATERAL (
        SELECT COUNT(*) AS expired_cnt,
               to_char(MAX(p.expires_at) AT TIME ZONE 'UTC', 'YYYYMMDDHH24MISSUS') AS latest_expired_ts
          FROM permissions p
         WHERE p.tenant_id = t.id
           AND p.expires_at IS NOT NULL
           AND p.expires_at <= ${refTs}
           AND (
             (p.grantee_type = 'user' AND p.grantee_id = ${userId})
             OR (
               p.grantee_type = 'group'
               AND EXISTS (
                 SELECT 1
                   FROM group_members gm
                  WHERE gm.tenant_id = p.tenant_id
                    AND gm.group_id = p.grantee_id
                    AND gm.user_id = ${userId}
               )
             )
           )
      ) exp ON TRUE
     WHERE t.id = ${tenantId}
  `.execute(tx);
  const row = res.rows[0];
  if (!row || row.user_epoch === null) {
    return null;
  }
  const governanceAccessEpoch = `${row.tenant_epoch}:${row.user_epoch}`;
  const accessEpoch =
    !row.expired_cnt || row.expired_cnt === '0'
      ? governanceAccessEpoch
      : `${governanceAccessEpoch}:x${row.expired_cnt}:${row.latest_expired_ts ?? '0'}`;
  return { accessEpoch, governanceAccessEpoch };
}

export async function resolveAuthzEpoch(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  options?: { asOf?: Date }
): Promise<string> {
  const res = await resolveAuthzAndGovernanceEpochs(tx, tenantId, userId, options);
  return res?.accessEpoch ?? '1:1';
}

function parsePgRoleArray(raw: string[] | string | null | undefined): ResourceRole[] {
  if (!raw) return [];
  const items = Array.isArray(raw)
    ? raw
    : raw
        .replace(/^\{|\}$/g, '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
  const out = new Set<ResourceRole>();
  for (const item of items) {
    if (isResourceRole(item)) out.add(item);
  }
  return [...out];
}

const TRGM_CANDIDATE_CAP = 5_000;

export function selectPrimaryTrigramTerm(terms: readonly string[]): string | null {
  let best: string | null = null;
  let bestCodePoints = 0;
  for (const raw of terms) {
    const trimmed = raw.trim();
    const codePoints = Array.from(trimmed).length;
    if (codePoints < 3) continue;
    if (best === null || codePoints > bestCodePoints) {
      best = trimmed;
      bestCodePoints = codePoints;
    }
  }
  return best;
}

function escapeLikePattern(term: string): string {
  return term.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

const FOLDER_PREVIEW_ROLES_SQL = sql.raw(
  FILE_PREVIEW_FOLDER_ROLES.map((r) => `'${r}'`).join(', ')
);
const DIRECT_FILE_PREVIEW_ROLES_SQL = sql.raw(
  FILE_PREVIEW_DIRECT_FILE_ROLES.map((r) => `'${r}'`).join(', ')
);

export function permissionNotExpiredSql(alias: string, asOf?: Date) {
  const refTs = asOf ? sql`${asOf.toISOString()}::timestamptz` : sql`now()`;
  return sql<boolean>`(${sql.raw(alias)}.expires_at IS NULL OR ${sql.raw(alias)}.expires_at > ${refTs})`;
}

function granteeMatchSql(alias: string, tenantCol: string, userId: string) {
  return sql<boolean>`(
    (${sql.raw(alias)}.grantee_type = 'user' AND ${sql.raw(alias)}.grantee_id = ${userId})
    OR (
      ${sql.raw(alias)}.grantee_type = 'group'
      AND EXISTS (
        SELECT 1
          FROM group_members gm
         WHERE gm.tenant_id = ${sql.raw(tenantCol)}
           AND gm.group_id = ${sql.raw(alias)}.grantee_id
           AND gm.user_id = ${userId}
      )
    )
  )`;
}

export function folderHasNoDeletedAncestorSql(
  folderIdExpr: string,
  tenantIdExpr: string,
  strictOnly: boolean
) {
  const folderId = sql.raw(folderIdExpr);
  const tenantId = sql.raw(tenantIdExpr);
  const depthClause = strictOnly ? sql`AND fc_del.depth > 0` : sql``;
  return sql<boolean>`NOT EXISTS (
    SELECT 1
      FROM folder_closures fc_del
      JOIN folders anc_del
        ON anc_del.tenant_id = fc_del.tenant_id
       AND anc_del.id = fc_del.ancestor_id
     WHERE fc_del.tenant_id = ${tenantId}
       AND fc_del.descendant_id = ${folderId}
       ${depthClause}
       AND anc_del.deleted_at IS NOT NULL
  )`;
}

/**
 * SQL predicate verifying that `folderIdExpr` falls within the immutable folder-ID
 * scope bound to an API token (empty scope fails closed to `FALSE`).
 */
export function folderInTokenScopeSql(
  folderIdExpr: string,
  tenantIdExpr: string,
  token: Pick<ApiTokenContext, 'folderIds' | 'includeSubfolders'>
) {
  if (!token.folderIds || token.folderIds.length === 0) {
    return sql<boolean>`FALSE`;
  }
  const folderId = sql.raw(folderIdExpr);
  const tenantId = sql.raw(tenantIdExpr);
  const ids = [...token.folderIds];
  if (!token.includeSubfolders) {
    return sql<boolean>`(
      ${folderId} IS NOT NULL
      AND ${folderId} = ANY(${ids}::text[])
      AND EXISTS (
        SELECT 1
          FROM folders f_tok
         WHERE f_tok.tenant_id = ${tenantId}
           AND f_tok.id = ${folderId}
           AND f_tok.deleted_at IS NULL
           AND ${folderHasNoDeletedAncestorSql('f_tok.id', 'f_tok.tenant_id', true)}
      )
    )`;
  }
  return sql<boolean>`(
    ${folderId} IS NOT NULL
    AND EXISTS (
      SELECT 1
        FROM folder_closures fc_tok
        JOIN folders f_tok
          ON f_tok.tenant_id = fc_tok.tenant_id
         AND f_tok.id = fc_tok.ancestor_id
         AND f_tok.deleted_at IS NULL
        JOIN folders f_desc
          ON f_desc.tenant_id = fc_tok.tenant_id
         AND f_desc.id = fc_tok.descendant_id
         AND f_desc.deleted_at IS NULL
       WHERE fc_tok.tenant_id = ${tenantId}
         AND fc_tok.descendant_id = ${folderId}
         AND fc_tok.ancestor_id = ANY(${ids}::text[])
         AND ${folderHasNoDeletedAncestorSql('fc_tok.descendant_id', 'fc_tok.tenant_id', false)}
    )
  )`;
}

/**
 * Parameterized single-folder check verifying that `folderId` falls inside
 * the immutable folder-ID scope bound to an API token (empty scope fails closed).
 */
export async function isFolderInTokenScopeInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string | null,
  token: Pick<ApiTokenContext, 'folderIds' | 'includeSubfolders'>
): Promise<boolean> {
  if (!folderId || !token.folderIds || token.folderIds.length === 0) {
    return false;
  }
  const ids = [...token.folderIds];
  if (!token.includeSubfolders) {
    const res = await sql<{ allowed: boolean }>`
      SELECT (
        ${folderId}::text = ANY(${ids}::text[])
        AND EXISTS (
          SELECT 1
            FROM folders f_tok
           WHERE f_tok.tenant_id = ${tenantId}
             AND f_tok.id = ${folderId}
             AND f_tok.deleted_at IS NULL
             AND ${folderHasNoDeletedAncestorSql('f_tok.id', 'f_tok.tenant_id', true)}
        )
      ) AS allowed
    `.execute(tx);
    return Boolean(res.rows[0]?.allowed);
  }
  const res = await sql<{ allowed: boolean }>`
    SELECT EXISTS (
      SELECT 1
        FROM folder_closures fc_tok
        JOIN folders f_tok
          ON f_tok.tenant_id = fc_tok.tenant_id
         AND f_tok.id = fc_tok.ancestor_id
         AND f_tok.deleted_at IS NULL
        JOIN folders f_desc
          ON f_desc.tenant_id = fc_tok.tenant_id
         AND f_desc.id = fc_tok.descendant_id
         AND f_desc.deleted_at IS NULL
       WHERE fc_tok.tenant_id = ${tenantId}
         AND fc_tok.descendant_id = ${folderId}
         AND fc_tok.ancestor_id = ANY(${ids}::text[])
         AND ${folderHasNoDeletedAncestorSql('fc_tok.descendant_id', 'fc_tok.tenant_id', false)}
    ) AS allowed
  `.execute(tx);
  return Boolean(res.rows[0]?.allowed);
}

function folderHasReachableDescendantSql(folderAlias: string, userId: string, asOf?: Date) {
  const f = sql.raw(folderAlias);
  return sql<boolean>`(
    EXISTS (
      SELECT 1
        FROM folder_closures fc
        JOIN folders d
          ON d.tenant_id = fc.tenant_id
         AND d.id = fc.descendant_id
         AND d.deleted_at IS NULL
       WHERE fc.tenant_id = ${f}.tenant_id
         AND fc.ancestor_id = ${f}.id
         AND fc.depth > 0
         AND ${folderHasNoDeletedAncestorSql('d.id', 'fc.tenant_id', true)}
         AND EXISTS (
           SELECT 1
             FROM permissions p
            WHERE p.tenant_id = fc.tenant_id
              AND p.target_type = 'folder'
              AND p.target_id = d.id
              AND ${permissionNotExpiredSql('p', asOf)}
              AND ${granteeMatchSql('p', 'fc.tenant_id', userId)}
         )
    )
    OR EXISTS (
      SELECT 1
        FROM permissions p
        JOIN files fl
          ON fl.tenant_id = p.tenant_id
         AND fl.id = p.target_id
       WHERE p.tenant_id = ${f}.tenant_id
         AND p.target_type = 'file'
         AND p.role IN (${DIRECT_FILE_PREVIEW_ROLES_SQL})
         AND ${permissionNotExpiredSql('p', asOf)}
         AND ${granteeMatchSql('p', 'p.tenant_id', userId)}
         AND fl.deleted_at IS NULL
         AND fl.upload_state = 'active'
         AND fl.folder_id IS NOT NULL
         AND ${folderHasNoDeletedAncestorSql('fl.folder_id', 'fl.tenant_id', false)}
         AND (
           fl.folder_id = ${f}.id
           OR EXISTS (
             SELECT 1
               FROM folder_closures fc2
              WHERE fc2.tenant_id = ${f}.tenant_id
                AND fc2.ancestor_id = ${f}.id
                AND fc2.descendant_id = fl.folder_id
                AND fc2.depth > 0
           )
         )
    )
  )`;
}

export function filePreviewAuthorizedSql(fileAlias: string, userId: string) {
  const fl = sql.raw(fileAlias);
  return sql<boolean>`(
    (${fl}.folder_id IS NULL OR ${folderHasNoDeletedAncestorSql(`${fileAlias}.folder_id`, `${fileAlias}.tenant_id`, false)})
    AND (
      EXISTS (
        SELECT 1
          FROM permissions p
         WHERE p.tenant_id = ${fl}.tenant_id
           AND p.target_type = 'file'
           AND p.target_id = ${fl}.id
           AND p.role IN (${DIRECT_FILE_PREVIEW_ROLES_SQL})
           AND ${permissionNotExpiredSql('p')}
           AND ${granteeMatchSql('p', `${fileAlias}.tenant_id`, userId)}
      )
      OR (
        ${fl}.folder_id IS NOT NULL
        AND EXISTS (
          SELECT 1
            FROM folder_closures fc
            JOIN folders anc
              ON anc.tenant_id = fc.tenant_id
             AND anc.id = fc.ancestor_id
             AND anc.deleted_at IS NULL
            JOIN permissions p
              ON p.tenant_id = fc.tenant_id
             AND p.target_type = 'folder'
             AND p.target_id = fc.ancestor_id
           WHERE fc.tenant_id = ${fl}.tenant_id
             AND fc.descendant_id = ${fl}.folder_id
             AND p.role IN (${FOLDER_PREVIEW_ROLES_SQL})
             AND ${permissionNotExpiredSql('p')}
             AND ${granteeMatchSql('p', 'fc.tenant_id', userId)}
        )
      )
    )
  )`;
}

/**
 * Single-target RBAC evaluation combining direct permissions and Closure Table
 * ancestors with non-linear 8-role capability composition.
 */
export async function resolveTargetAccess(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status' | 'apiToken'>,
  targetType: 'folder' | 'file',
  targetId: string,
  options?: { asOf?: Date }
): Promise<TargetMetadata | null> {
  if (user.status !== 'active') {
    return null;
  }
  const asOf = options?.asOf;

  const applyTokenConstraint = async (
    meta: TargetMetadata | null
  ): Promise<TargetMetadata | null> => {
    if (!meta || !user.apiToken) return meta;
    if (meta.deletedAt !== null || !meta.folderId) {
      return null;
    }
    const allowed = await isFolderInTokenScopeInTx(
      tx,
      user.tenantId,
      meta.folderId,
      user.apiToken
    );
    if (!allowed) {
      return null;
    }
    let capabilities = intersectCapabilitiesWithTokenScopes(
      meta.capabilities,
      user.apiToken.scopes
    );
    if (meta.targetType === 'file') {
      capabilities = capabilities.filter((cap) => !cap.startsWith('folder.'));
    }
    return {
      ...meta,
      accessMode: capabilities.length === 0 ? null : meta.accessMode,
      capabilities,
    };
  };

  if (targetType === 'folder') {
    const res = await sql<{
      id: string;
      classification: ClassificationLabel;
      deleted_at: Date | null;
      ancestor_deleted_at: Date | null;
      roles: string[] | string | null;
      path_reachable: boolean;
    }>`
      SELECT f.id,
             f.classification,
             f.deleted_at,
             (
               SELECT MIN(anc_del.deleted_at)
                 FROM folder_closures fc_del
                 JOIN folders anc_del
                   ON anc_del.tenant_id = fc_del.tenant_id
                  AND anc_del.id = fc_del.ancestor_id
                WHERE fc_del.tenant_id = f.tenant_id
                  AND fc_del.descendant_id = f.id
                  AND fc_del.depth > 0
                  AND anc_del.deleted_at IS NOT NULL
             ) AS ancestor_deleted_at,
             COALESCE((
               SELECT array_agg(DISTINCT p.role)
                 FROM folder_closures fc
                 JOIN folders anc
                   ON anc.tenant_id = fc.tenant_id
                  AND anc.id = fc.ancestor_id
                 JOIN permissions p
                   ON p.tenant_id = fc.tenant_id
                  AND p.target_type = 'folder'
                  AND p.target_id = fc.ancestor_id
                WHERE fc.tenant_id = f.tenant_id
                  AND fc.descendant_id = f.id
                  AND ${permissionNotExpiredSql('p', asOf)}
                  AND ${granteeMatchSql('p', 'f.tenant_id', user.id)}
                  AND (
                    fc.depth = 0
                    OR (
                      anc.deleted_at IS NULL
                      AND ${folderHasNoDeletedAncestorSql('f.id', 'f.tenant_id', true)}
                    )
                  )
             ), ARRAY[]::text[]) AS roles,
             (
               f.deleted_at IS NULL
               AND ${folderHasNoDeletedAncestorSql('f.id', 'f.tenant_id', true)}
               AND ${folderHasReachableDescendantSql('f', user.id, asOf)}
             ) AS path_reachable
        FROM folders f
       WHERE f.tenant_id = ${user.tenantId}
         AND f.id = ${targetId}
    `.execute(tx);

    const row = res.rows[0];
    if (!row) return null;

    const effectiveDeletedAt = row.deleted_at ?? row.ancestor_deleted_at;
    const grantedRoles = parsePgRoleArray(row.roles);
    if (grantedRoles.length > 0) {
      const access = synthesizeEffectiveAccess(grantedRoles);
      return applyTokenConstraint({
        exists: true,
        targetType: 'folder',
        targetId: row.id,
        folderId: row.id,
        classification: row.classification,
        deletedAt: effectiveDeletedAt,
        accessMode: 'full',
        effectiveRole: access.effectiveRole,
        capabilities: access.capabilities,
        grantedRoles,
      });
    }

    const pathReachable = Boolean(row.path_reachable) && effectiveDeletedAt === null;
    return applyTokenConstraint({
      exists: true,
      targetType: 'folder',
      targetId: row.id,
      folderId: row.id,
      classification: row.classification,
      deletedAt: effectiveDeletedAt,
      accessMode: pathReachable ? 'path' : null,
      effectiveRole: null,
      capabilities: pathReachable ? ['folder.traverse'] : [],
      grantedRoles: [],
    });
  }

  const res = await sql<{
    id: string;
    folder_id: string | null;
    classification: ClassificationLabel;
    deleted_at: Date | null;
    ancestor_deleted_at: Date | null;
    upload_state: 'pending' | 'active' | 'failed';
    direct_roles: string[] | string | null;
    inherited_roles: string[] | string | null;
  }>`
    SELECT fl.id,
           fl.folder_id,
           fl.classification,
           fl.deleted_at,
           CASE
             WHEN fl.folder_id IS NULL THEN NULL
             ELSE (
               SELECT MIN(anc_del.deleted_at)
                 FROM folder_closures fc_del
                 JOIN folders anc_del
                   ON anc_del.tenant_id = fc_del.tenant_id
                  AND anc_del.id = fc_del.ancestor_id
                WHERE fc_del.tenant_id = fl.tenant_id
                  AND fc_del.descendant_id = fl.folder_id
                  AND anc_del.deleted_at IS NOT NULL
             )
           END AS ancestor_deleted_at,
           fl.upload_state,
           COALESCE((
             SELECT array_agg(DISTINCT p.role)
               FROM permissions p
              WHERE p.tenant_id = fl.tenant_id
                AND p.target_type = 'file'
                AND p.target_id = fl.id
                AND ${permissionNotExpiredSql('p', asOf)}
                AND ${granteeMatchSql('p', 'fl.tenant_id', user.id)}
           ), ARRAY[]::text[]) AS direct_roles,
           COALESCE((
             SELECT array_agg(DISTINCT p.role)
               FROM folder_closures fc
               JOIN folders anc
                 ON anc.tenant_id = fc.tenant_id
                AND anc.id = fc.ancestor_id
                AND anc.deleted_at IS NULL
               JOIN permissions p
                 ON p.tenant_id = fc.tenant_id
                AND p.target_type = 'folder'
                AND p.target_id = fc.ancestor_id
              WHERE fl.folder_id IS NOT NULL
                AND fc.tenant_id = fl.tenant_id
                AND fc.descendant_id = fl.folder_id
                AND ${folderHasNoDeletedAncestorSql('fl.folder_id', 'fl.tenant_id', false)}
                AND ${permissionNotExpiredSql('p', asOf)}
                AND ${granteeMatchSql('p', 'fl.tenant_id', user.id)}
           ), ARRAY[]::text[]) AS inherited_roles
      FROM files fl
     WHERE fl.tenant_id = ${user.tenantId}
       AND fl.id = ${targetId}
  `.execute(tx);

  const row = res.rows[0];
  if (!row) return null;

  const grantedRoles = [
    ...filterFileTargetRoles(parsePgRoleArray(row.direct_roles)),
    ...parsePgRoleArray(row.inherited_roles),
  ];
  const access = synthesizeEffectiveAccess(grantedRoles);
  return applyTokenConstraint({
    exists: true,
    targetType: 'file',
    targetId: row.id,
    folderId: row.folder_id,
    classification: row.classification,
    deletedAt: row.deleted_at ?? row.ancestor_deleted_at,
    uploadState: row.upload_state,
    accessMode: access.effectiveRole ? 'full' : null,
    effectiveRole: access.effectiveRole,
    capabilities: access.capabilities,
    grantedRoles: [...new Set(grantedRoles)],
  });
}

export interface ListAuthorizedFoldersOptions {
  parentId?: string | null;
  subtreeAncestorId?: string;
  classification?: ClassificationLabel;
  query?: string;
  queryTerms?: string[];
  updatedFrom?: string;
  updatedTo?: string;
  fullAccessOnly?: boolean;
  limit?: number;
  cursor?: KeysetCursor | null;
  sortBy?: DirectorySortBy;
  sortDir?: DirectorySortDir;
  includeTotalCount?: boolean;
}

export async function listAuthorizedFolders(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status' | 'apiToken'>,
  options?: ListAuthorizedFoldersOptions & { includeTotalCount?: true }
): Promise<{
  items: AuthorizedFolderItem[];
  totalCount: number;
  nextCursor: string | null;
}>;
export async function listAuthorizedFolders(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status' | 'apiToken'>,
  options: ListAuthorizedFoldersOptions & { includeTotalCount: false }
): Promise<{
  items: AuthorizedFolderItem[];
  totalCount: null;
  nextCursor: string | null;
}>;
export async function listAuthorizedFolders(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status' | 'apiToken'>,
  options?: ListAuthorizedFoldersOptions
): Promise<{
  items: AuthorizedFolderItem[];
  totalCount: number | null;
  nextCursor: string | null;
}> {
  const includeTotalCount = options?.includeTotalCount !== false;
  if (user.status !== 'active') {
    return { items: [], totalCount: includeTotalCount ? 0 : null, nextCursor: null };
  }
  if (
    user.apiToken &&
    !can(
      intersectCapabilitiesWithTokenScopes(['folder.list', 'folder.traverse'], user.apiToken.scopes),
      'folder.list'
    ) &&
    !can(
      intersectCapabilitiesWithTokenScopes(['folder.list', 'folder.traverse'], user.apiToken.scopes),
      'folder.traverse'
    )
  ) {
    return { items: [], totalCount: includeTotalCount ? 0 : null, nextCursor: null };
  }

  const currentAuthzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id);
  const requestedSortBy: DirectorySortBy = options?.sortBy ?? 'name';
  const requestedSortDir: DirectorySortDir = options?.sortDir ?? 'asc';
  const effectiveSortBy: Exclude<DirectorySortBy, 'size_bytes'> =
    requestedSortBy === 'size_bytes' ? 'name' : requestedSortBy;
  const effectiveSortDir: DirectorySortDir =
    requestedSortBy === 'size_bytes' ? 'asc' : requestedSortDir;

  const cursor = options?.cursor ?? null;
  if (cursor && cursor.authzEpoch !== currentAuthzEpoch) {
    throw new StaleCursorError();
  }
  if (
    cursor &&
    ((cursor.sortBy ?? 'name') !== effectiveSortBy ||
      (cursor.sortDir ?? 'asc') !== effectiveSortDir)
  ) {
    throw new StaleCursorError('Pagination cursor sort order does not match request');
  }

  const limit = Math.max(1, Math.min(200, options?.limit ?? 50));
  const parentFilter =
    options?.parentId === undefined
      ? sql`TRUE`
      : options.parentId === null
        ? sql`f.parent_id IS NULL`
        : sql`f.parent_id = ${options.parentId}`;
  const subtreeFilter = options?.subtreeAncestorId
    ? sql`f.id IN (
        SELECT fc.descendant_id
          FROM folder_closures fc
         WHERE fc.tenant_id = f.tenant_id
           AND fc.ancestor_id = ${options.subtreeAncestorId}
      )`
    : sql`TRUE`;
  const classFilter = options?.classification
    ? sql`f.classification = ${options.classification}`
    : sql`TRUE`;
  const trimmedQuery = options?.query?.trim() ?? '';
  const cleanFolderTerms = (options?.queryTerms ?? [])
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
  const folderRawTerms =
    cleanFolderTerms.length > 0 ? cleanFolderTerms : trimmedQuery ? [trimmedQuery] : [];
  const primaryFolderTrgmTerm = selectPrimaryTrigramTerm(folderRawTerms);
  let folderCandidateFilter = sql`TRUE`;
  if (primaryFolderTrgmTerm !== null) {
    const candRes = await sql<{ folder_id: string }>`
      SELECT folder_id
        FROM public.search_tenant_folder_ids_trgm(${primaryFolderTrgmTerm}, ${TRGM_CANDIDATE_CAP + 1})
    `.execute(tx);
    if (candRes.rows.length === 0) {
      return {
        items: [],
        totalCount: (includeTotalCount ? 0 : null) as number,
        nextCursor: null,
      };
    }
    if (candRes.rows.length <= TRGM_CANDIDATE_CAP) {
      const candidateIds = candRes.rows.map((r) => r.folder_id);
      folderCandidateFilter = sql`f.id = ANY(${candidateIds}::text[])`;
    }
  }
  const queryFilter =
    cleanFolderTerms.length > 0
      ? sql.join(
          cleanFolderTerms.map(
            (term) => sql`f.name ILIKE ${`%${escapeLikePattern(term)}%`} ESCAPE ${'\\'}`
          ),
          sql` AND `
        )
      : trimmedQuery
        ? sql`f.name ILIKE ${`%${escapeLikePattern(trimmedQuery)}%`} ESCAPE ${'\\'}`
        : sql`TRUE`;
  const updatedFromFilter = options?.updatedFrom
    ? sql`f.updated_at >= ${options.updatedFrom}::timestamptz`
    : sql`TRUE`;
  const updatedToFilter = options?.updatedTo
    ? sql`f.updated_at <= ${options.updatedTo}::timestamptz`
    : sql`TRUE`;

  const directOrInheritedGrantSql = sql<boolean>`EXISTS (
    SELECT 1
      FROM folder_closures fc
      JOIN folders anc
        ON anc.tenant_id = fc.tenant_id
       AND anc.id = fc.ancestor_id
       AND anc.deleted_at IS NULL
      JOIN permissions p
        ON p.tenant_id = fc.tenant_id
       AND p.target_type = 'folder'
       AND p.target_id = fc.ancestor_id
     WHERE fc.tenant_id = f.tenant_id
       AND fc.descendant_id = f.id
       AND ${permissionNotExpiredSql('p')}
       AND ${granteeMatchSql('p', 'f.tenant_id', user.id)}
  )`;

  const visibilityPredicate =
    options?.fullAccessOnly || user.apiToken
      ? directOrInheritedGrantSql
      : sql<boolean>`(${directOrInheritedGrantSql} OR ${folderHasReachableDescendantSql('f', user.id)})`;

  const tokenFolderFilter = user.apiToken
    ? folderInTokenScopeSql('f.id', 'f.tenant_id', user.apiToken)
    : sql`TRUE`;

  const noDeletedAncestor = folderHasNoDeletedAncestorSql('f.id', 'f.tenant_id', true);

  let totalCount: number | null = null;
  if (includeTotalCount) {
    const countRes = await sql<{ cnt: string }>`
      SELECT COUNT(*)::text AS cnt
        FROM folders f
       WHERE f.tenant_id = ${user.tenantId}
         AND f.deleted_at IS NULL
         AND ${noDeletedAncestor}
         AND ${tokenFolderFilter}
         AND ${parentFilter}
         AND ${subtreeFilter}
         AND ${classFilter}
         AND ${folderCandidateFilter}
         AND ${queryFilter}
         AND ${updatedFromFilter}
         AND ${updatedToFilter}
         AND ${visibilityPredicate}
    `.execute(tx);
    totalCount = Number.parseInt(countRes.rows[0]?.cnt ?? '0', 10);
  }

  const dirSql = effectiveSortDir === 'desc' ? sql.raw('DESC') : sql.raw('ASC');
  const opSql = effectiveSortDir === 'desc' ? sql.raw('<') : sql.raw('>');
  const folderClassExpr = sql`CASE f.classification WHEN 'confidential' THEN 3 WHEN 'internal' THEN 2 WHEN 'public' THEN 1 ELSE 0 END`;

  const sortKeyExpr =
    effectiveSortBy === 'updated_at'
      ? sql`to_char(f.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`
      : effectiveSortBy === 'classification'
        ? sql`(${folderClassExpr})::text`
        : sql`lower(f.name)`;

  const orderBySql =
    effectiveSortBy === 'updated_at'
      ? sql`ORDER BY f.updated_at ${dirSql}, f.id COLLATE "C" ${dirSql}`
      : effectiveSortBy === 'classification'
        ? sql`ORDER BY (${folderClassExpr}) ${dirSql}, f.id COLLATE "C" ${dirSql}`
        : sql`ORDER BY lower(f.name) COLLATE "C" ${dirSql}, f.id COLLATE "C" ${dirSql}`;

  const cursorSql = cursor
    ? effectiveSortBy === 'updated_at'
      ? sql`AND ((f.updated_at, f.id COLLATE "C") ${opSql} (${cursor.sortVal}::timestamptz, ${cursor.id}::text COLLATE "C"))`
      : effectiveSortBy === 'classification'
        ? sql`AND (((${folderClassExpr}), f.id COLLATE "C") ${opSql} (${Number.parseInt(cursor.sortVal, 10)}::int, ${cursor.id}::text COLLATE "C"))`
        : sql`AND ((lower(f.name) COLLATE "C", f.id COLLATE "C") ${opSql} (${cursor.sortVal}::text COLLATE "C", ${cursor.id}::text COLLATE "C"))`
    : sql``;

  const listRes = await sql<{
    id: string;
    parent_id: string | null;
    name: string;
    sort_key: string;
    depth: number;
    version: string;
    is_pinned: boolean;
    classification: ClassificationLabel;
    roles: string[] | string | null;
  }>`
    SELECT f.id,
           f.parent_id,
           f.name,
           ${sortKeyExpr} AS sort_key,
           f.depth,
           f.version::text AS version,
           f.is_pinned,
           f.classification,
           COALESCE((
             SELECT array_agg(DISTINCT p.role)
               FROM folder_closures fc
               JOIN folders anc
                 ON anc.tenant_id = fc.tenant_id
                AND anc.id = fc.ancestor_id
                AND anc.deleted_at IS NULL
               JOIN permissions p
                 ON p.tenant_id = fc.tenant_id
                AND p.target_type = 'folder'
                AND p.target_id = fc.ancestor_id
              WHERE fc.tenant_id = f.tenant_id
                AND fc.descendant_id = f.id
                AND ${permissionNotExpiredSql('p')}
                AND ${granteeMatchSql('p', 'f.tenant_id', user.id)}
           ), ARRAY[]::text[]) AS roles
      FROM folders f
     WHERE f.tenant_id = ${user.tenantId}
       AND f.deleted_at IS NULL
       AND ${noDeletedAncestor}
       AND ${tokenFolderFilter}
       AND ${parentFilter}
       AND ${subtreeFilter}
       AND ${classFilter}
       AND ${folderCandidateFilter}
       AND ${queryFilter}
       AND ${updatedFromFilter}
       AND ${updatedToFilter}
       AND ${visibilityPredicate}
       ${cursorSql}
     ${orderBySql}
     LIMIT ${limit + 1}
  `.execute(tx);

  const hasMore = listRes.rows.length > limit;
  const slice = hasMore ? listRes.rows.slice(0, limit) : listRes.rows;

  const items: AuthorizedFolderItem[] = slice.map((row) => {
    const grantedRoles = parsePgRoleArray(row.roles);
    if (grantedRoles.length > 0) {
      const access = synthesizeEffectiveAccess(grantedRoles);
      const capabilities = user.apiToken
        ? intersectCapabilitiesWithTokenScopes(access.capabilities, user.apiToken.scopes)
        : access.capabilities;
      return {
        id: row.id,
        parentId: row.parent_id,
        name: row.name,
        depth: row.depth,
        version: row.version,
        isPinned: row.is_pinned,
        classification: row.classification,
        accessMode: 'full',
        effectiveRole: access.effectiveRole,
        capabilities,
      };
    }
    return {
      id: row.id,
      parentId: row.parent_id,
      name: row.name,
      depth: row.depth,
      version: row.version,
      isPinned: row.is_pinned,
      classification: row.classification,
      accessMode: 'path',
      effectiveRole: null,
      capabilities: ['folder.traverse'],
    };
  });

  const lastRow = slice[slice.length - 1];
  const nextCursor =
    hasMore && lastRow
      ? encodeKeysetCursor({
          sortVal: lastRow.sort_key,
          id: lastRow.id,
          authzEpoch: currentAuthzEpoch,
          sortBy: effectiveSortBy,
          sortDir: effectiveSortDir,
        })
      : null;

  return { items, totalCount, nextCursor };
}

/**
 * List/search active files authorized for `item.preview`.
 *
 * Uses the exact same closure + non-linear capability predicate as
 * `resolveTargetAccess(..., 'file', id)` (`can(access, 'item.preview')`) so
 * single-item authorization, paginated lists, search, and `COUNT(*)` are
 * mathematically equivalent (`AC-09`).
 */
export interface ListAndSearchAuthorizedFilesOptions {
  folderId?: string | null;
  subtreeAncestorId?: string;
  classification?: ClassificationLabel;
  query?: string;
  queryTerms?: string[];
  extension?: string;
  ownerId?: string;
  tag?: string;
  updatedFrom?: string;
  updatedTo?: string;
  minSize?: number;
  maxSize?: number;
  limit?: number;
  cursor?: KeysetCursor | null;
  sortBy?: DirectorySortBy;
  sortDir?: DirectorySortDir;
  includeTotalCount?: boolean;
}

export async function listAndSearchAuthorizedFiles(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status' | 'apiToken'>,
  options?: ListAndSearchAuthorizedFilesOptions & { includeTotalCount?: true }
): Promise<{
  items: AuthorizedFileItem[];
  totalCount: number;
  nextCursor: string | null;
  accessEpoch: string;
}>;
export async function listAndSearchAuthorizedFiles(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status' | 'apiToken'>,
  options: ListAndSearchAuthorizedFilesOptions & { includeTotalCount: false }
): Promise<{
  items: AuthorizedFileItem[];
  totalCount: null;
  nextCursor: string | null;
  accessEpoch: string;
}>;
export async function listAndSearchAuthorizedFiles(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status' | 'apiToken'>,
  options?: ListAndSearchAuthorizedFilesOptions
): Promise<{
  items: AuthorizedFileItem[];
  totalCount: number | null;
  nextCursor: string | null;
  accessEpoch: string;
}> {
  const includeTotalCount = options?.includeTotalCount !== false;
  const currentAuthzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id);
  if (user.status !== 'active') {
    return {
      items: [],
      totalCount: includeTotalCount ? 0 : null,
      nextCursor: null,
      accessEpoch: currentAuthzEpoch,
    };
  }
  if (
    user.apiToken &&
    !can(intersectCapabilitiesWithTokenScopes(['item.preview'], user.apiToken.scopes), 'item.preview')
  ) {
    return {
      items: [],
      totalCount: includeTotalCount ? 0 : null,
      nextCursor: null,
      accessEpoch: currentAuthzEpoch,
    };
  }
  const sortBy: DirectorySortBy = options?.sortBy ?? 'name';
  const sortDir: DirectorySortDir = options?.sortDir ?? 'asc';
  const normalizedOwnerId = options?.ownerId?.trim() || undefined;
  const normalizedTag = options?.tag?.trim().toLowerCase() || undefined;
  const normalizedScopeKey = JSON.stringify({
    sortBy,
    sortDir,
    folderId: options?.folderId === undefined ? '__any__' : options.folderId,
    subtreeAncestorId: options?.subtreeAncestorId ?? null,
    classification: options?.classification ?? null,
    query: options?.query?.trim() ?? '',
    queryTerms: (options?.queryTerms ?? []).map((t) => t.trim()).filter(Boolean),
    extension: options?.extension ?? null,
    updatedFrom: options?.updatedFrom ?? null,
    updatedTo: options?.updatedTo ?? null,
    minSize: options?.minSize ?? null,
    maxSize: options?.maxSize ?? null,
    ...(normalizedOwnerId ? { ownerId: normalizedOwnerId } : {}),
    ...(normalizedTag ? { tag: normalizedTag } : {}),
  });
  const expectedPrincipalHash = computeKeysetPrincipalHash(
    user.tenantId,
    user.id,
    user.apiToken?.id ?? null,
    normalizedScopeKey
  );
  const cursor = options?.cursor ?? null;
  if (cursor && cursor.authzEpoch !== currentAuthzEpoch) {
    throw new StaleCursorError();
  }
  if (
    cursor &&
    ((cursor.sortBy ?? 'name') !== sortBy || (cursor.sortDir ?? 'asc') !== sortDir)
  ) {
    throw new StaleCursorError('Pagination cursor sort order does not match request');
  }
  if (cursor && cursor.principalHash !== expectedPrincipalHash) {
    throw new StaleCursorError('Pagination cursor principal or filter scope does not match request');
  }

  const limit = Math.max(1, Math.min(200, options?.limit ?? 50));
  const folderFilter =
    options?.folderId === undefined
      ? sql`TRUE`
      : options.folderId === null
        ? sql`fl.folder_id IS NULL`
        : sql`fl.folder_id = ${options.folderId}`;
  const subtreeFilter = options?.subtreeAncestorId
    ? sql`(
        fl.folder_id IS NOT NULL
        AND EXISTS (
          SELECT 1
            FROM folders f_anc
           WHERE f_anc.tenant_id = fl.tenant_id
             AND f_anc.id = ${options.subtreeAncestorId}
             AND f_anc.deleted_at IS NULL
        )
        AND fl.folder_id IN (
          SELECT fc.descendant_id
            FROM folder_closures fc
           WHERE fc.tenant_id = fl.tenant_id
             AND fc.ancestor_id = ${options.subtreeAncestorId}
        )
        AND NOT EXISTS (
          SELECT 1
            FROM folder_closures fc_mid
            JOIN folder_closures fc_under
              ON fc_under.tenant_id = fc_mid.tenant_id
             AND fc_under.ancestor_id = ${options.subtreeAncestorId}
             AND fc_under.descendant_id = fc_mid.ancestor_id
            JOIN folders f_mid
              ON f_mid.tenant_id = fc_mid.tenant_id
             AND f_mid.id = fc_mid.ancestor_id
           WHERE fc_mid.tenant_id = fl.tenant_id
             AND fc_mid.descendant_id = fl.folder_id
             AND f_mid.deleted_at IS NOT NULL
        )
      )`
    : sql`TRUE`;
  const classFilter = options?.classification
    ? sql`fl.classification = ${options.classification}`
    : sql`TRUE`;
  const trimmedQuery = options?.query?.trim() ?? '';
  const cleanFileTerms = (options?.queryTerms ?? [])
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
  const fileRawTerms =
    cleanFileTerms.length > 0 ? cleanFileTerms : trimmedQuery ? [trimmedQuery] : [];
  const primaryFileTrgmTerm = selectPrimaryTrigramTerm(fileRawTerms);
  let fileCandidateFilter = sql`TRUE`;
  if (primaryFileTrgmTerm !== null) {
    const candRes = await sql<{ file_id: string }>`
      SELECT file_id
        FROM public.search_tenant_file_ids_trgm(${primaryFileTrgmTerm}, ${TRGM_CANDIDATE_CAP + 1})
    `.execute(tx);
    if (candRes.rows.length === 0) {
      return {
        items: [],
        totalCount: (includeTotalCount ? 0 : null) as number,
        nextCursor: null,
        accessEpoch: currentAuthzEpoch,
      };
    }
    if (candRes.rows.length <= TRGM_CANDIDATE_CAP) {
      const candidateIds = candRes.rows.map((r) => r.file_id);
      fileCandidateFilter = sql`fl.id = ANY(${candidateIds}::text[])`;
    }
  }
  const queryFilter =
    cleanFileTerms.length > 0
      ? sql.join(
          cleanFileTerms.map(
            (term) => sql`fl.name ILIKE ${`%${escapeLikePattern(term)}%`} ESCAPE ${'\\'}`
          ),
          sql` AND `
        )
      : trimmedQuery
        ? sql`fl.name ILIKE ${`%${escapeLikePattern(trimmedQuery)}%`} ESCAPE ${'\\'}`
        : sql`TRUE`;
  const extFilter = options?.extension
    ? sql`lower(fl.extension) = ${options.extension}`
    : sql`TRUE`;
  const ownerFilter = normalizedOwnerId
    ? sql`fl.created_by = ${normalizedOwnerId}`
    : sql`TRUE`;
  const tagFilter = normalizedTag
    ? sql`EXISTS (
        SELECT 1
          FROM file_tags ft
         WHERE ft.tenant_id = fl.tenant_id
           AND ft.file_id = fl.id
           AND lower(ft.tag) = ${normalizedTag}
      )`
    : sql`TRUE`;
  const updatedFromFilter = options?.updatedFrom
    ? sql`fl.updated_at >= ${options.updatedFrom}::timestamptz`
    : sql`TRUE`;
  const updatedToFilter = options?.updatedTo
    ? sql`fl.updated_at <= ${options.updatedTo}::timestamptz`
    : sql`TRUE`;
  const minSizeFilter =
    options?.minSize !== undefined
      ? sql`fl.size_bytes >= ${String(options.minSize)}::bigint`
      : sql`TRUE`;
  const maxSizeFilter =
    options?.maxSize !== undefined
      ? sql`fl.size_bytes <= ${String(options.maxSize)}::bigint`
      : sql`TRUE`;

  const authSql = filePreviewAuthorizedSql('fl', user.id);
  const tokenFileScopeFilter = user.apiToken
    ? sql<boolean>`(fl.folder_id IS NOT NULL AND ${folderInTokenScopeSql('fl.folder_id', 'fl.tenant_id', user.apiToken)})`
    : sql`TRUE`;

  let totalCount: number | null = null;
  if (includeTotalCount) {
    const countRes = await sql<{ cnt: string }>`
      SELECT COUNT(*)::text AS cnt
        FROM files fl
       WHERE fl.tenant_id = ${user.tenantId}
         AND fl.deleted_at IS NULL
         AND fl.upload_state = 'active'
         AND ${tokenFileScopeFilter}
         AND ${folderFilter}
         AND ${subtreeFilter}
         AND ${classFilter}
         AND ${fileCandidateFilter}
         AND ${queryFilter}
         AND ${extFilter}
         AND ${ownerFilter}
         AND ${tagFilter}
         AND ${updatedFromFilter}
         AND ${updatedToFilter}
         AND ${minSizeFilter}
         AND ${maxSizeFilter}
         AND ${authSql}
    `.execute(tx);
    totalCount = Number.parseInt(countRes.rows[0]?.cnt ?? '0', 10);
  }

  const dirSql = sortDir === 'desc' ? sql.raw('DESC') : sql.raw('ASC');
  const opSql = sortDir === 'desc' ? sql.raw('<') : sql.raw('>');
  const fileClassExpr = sql`CASE fl.classification WHEN 'confidential' THEN 3 WHEN 'internal' THEN 2 WHEN 'public' THEN 1 ELSE 0 END`;

  const sortKeyExpr =
    sortBy === 'updated_at'
      ? sql`to_char(fl.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`
      : sortBy === 'size_bytes'
        ? sql`fl.size_bytes::text`
        : sortBy === 'classification'
          ? sql`(${fileClassExpr})::text`
          : sql`lower(fl.name)`;

  const orderBySql =
    sortBy === 'updated_at'
      ? sql`ORDER BY fl.updated_at ${dirSql}, fl.id COLLATE "C" ${dirSql}`
      : sortBy === 'size_bytes'
        ? sql`ORDER BY fl.size_bytes ${dirSql}, fl.id COLLATE "C" ${dirSql}`
        : sortBy === 'classification'
          ? sql`ORDER BY (${fileClassExpr}) ${dirSql}, fl.id COLLATE "C" ${dirSql}`
          : sql`ORDER BY lower(fl.name) COLLATE "C" ${dirSql}, fl.id COLLATE "C" ${dirSql}`;

  const cursorSql = cursor
    ? sortBy === 'updated_at'
      ? sql`AND ((fl.updated_at, fl.id COLLATE "C") ${opSql} (${cursor.sortVal}::timestamptz, ${cursor.id}::text COLLATE "C"))`
      : sortBy === 'size_bytes'
        ? sql`AND ((fl.size_bytes, fl.id COLLATE "C") ${opSql} (${cursor.sortVal}::bigint, ${cursor.id}::text COLLATE "C"))`
        : sortBy === 'classification'
          ? sql`AND (((${fileClassExpr}), fl.id COLLATE "C") ${opSql} (${Number.parseInt(cursor.sortVal, 10)}::int, ${cursor.id}::text COLLATE "C"))`
          : sql`AND ((lower(fl.name) COLLATE "C", fl.id COLLATE "C") ${opSql} (${cursor.sortVal}::text COLLATE "C", ${cursor.id}::text COLLATE "C"))`
    : sql``;

  const listRes = await sql<{
    id: string;
    folder_id: string | null;
    name: string;
    sort_key: string;
    extension: string | null;
    mime_type: string;
    size_bytes: string;
    classification: ClassificationLabel;
    updated_at: string;
    version: string;
    current_version_id: string | null;
    direct_roles: string[] | string | null;
    inherited_roles: string[] | string | null;
  }>`
    SELECT fl.id,
           fl.folder_id,
           fl.name,
           ${sortKeyExpr} AS sort_key,
           fl.extension,
           fl.mime_type,
           fl.size_bytes::text AS size_bytes,
           fl.classification,
           to_char(fl.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS updated_at,
           fl.version::text AS version,
           fl.current_version_id,
           COALESCE((
             SELECT array_agg(DISTINCT p.role)
               FROM permissions p
              WHERE p.tenant_id = fl.tenant_id
                AND p.target_type = 'file'
                AND p.target_id = fl.id
                AND ${permissionNotExpiredSql('p')}
                AND ${granteeMatchSql('p', 'fl.tenant_id', user.id)}
           ), ARRAY[]::text[]) AS direct_roles,
           COALESCE((
             SELECT array_agg(DISTINCT p.role)
               FROM folder_closures fc
               JOIN folders anc
                 ON anc.tenant_id = fc.tenant_id
                AND anc.id = fc.ancestor_id
                AND anc.deleted_at IS NULL
               JOIN permissions p
                 ON p.tenant_id = fc.tenant_id
                AND p.target_type = 'folder'
                AND p.target_id = fc.ancestor_id
              WHERE fl.folder_id IS NOT NULL
                AND fc.tenant_id = fl.tenant_id
                AND fc.descendant_id = fl.folder_id
                AND ${folderHasNoDeletedAncestorSql('fl.folder_id', 'fl.tenant_id', false)}
                AND ${permissionNotExpiredSql('p')}
                AND ${granteeMatchSql('p', 'fl.tenant_id', user.id)}
           ), ARRAY[]::text[]) AS inherited_roles
      FROM files fl
     WHERE fl.tenant_id = ${user.tenantId}
       AND fl.deleted_at IS NULL
       AND fl.upload_state = 'active'
       AND ${tokenFileScopeFilter}
       AND ${folderFilter}
       AND ${subtreeFilter}
       AND ${classFilter}
       AND ${fileCandidateFilter}
       AND ${queryFilter}
       AND ${extFilter}
       AND ${ownerFilter}
       AND ${tagFilter}
       AND ${updatedFromFilter}
       AND ${updatedToFilter}
       AND ${minSizeFilter}
       AND ${maxSizeFilter}
       AND ${authSql}
       ${cursorSql}
     ${orderBySql}
     LIMIT ${limit + 1}
  `.execute(tx);

  const hasMore = listRes.rows.length > limit;
  const slice = hasMore ? listRes.rows.slice(0, limit) : listRes.rows;

  const items: AuthorizedFileItem[] = [];
  for (const row of slice) {
    const grantedRoles = [
      ...filterFileTargetRoles(parsePgRoleArray(row.direct_roles)),
      ...parsePgRoleArray(row.inherited_roles),
    ];
    const access = synthesizeEffectiveAccess(grantedRoles);
    if (!access.effectiveRole) {
      continue;
    }
    const capabilities = user.apiToken
      ? intersectCapabilitiesWithTokenScopes(access.capabilities, user.apiToken.scopes).filter(
          (cap) => !cap.startsWith('folder.')
        )
      : access.capabilities;
    if (!can(capabilities, 'item.preview')) {
      continue;
    }
    items.push({
      id: row.id,
      folderId: row.folder_id,
      name: row.name,
      extension: row.extension,
      mimeType: row.mime_type,
      sizeBytes: row.size_bytes,
      classification: row.classification,
      updatedAt: row.updated_at,
      version: row.version,
      currentVersionId: row.current_version_id ?? null,
      effectiveRole: access.effectiveRole,
      capabilities,
    });
  }

  const last = slice[slice.length - 1];
  const nextCursor =
    hasMore && last
      ? encodeKeysetCursor({
          sortVal: last.sort_key,
          id: last.id,
          authzEpoch: currentAuthzEpoch,
          sortBy,
          sortDir,
          principalHash: expectedPrincipalHash,
        })
      : null;

  return { items, totalCount, nextCursor, accessEpoch: currentAuthzEpoch };
}

export async function resolveTrashedPermissionManageRoleInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  target: { targetType: 'file' | 'folder'; targetId: string; folderId: string | null },
  asOf: Date
): Promise<'owner' | 'co_owner' | null> {
  const lookupFolderId = target.targetType === 'folder' ? target.targetId : target.folderId;
  const folderClause = lookupFolderId
    ? sql`OR (
        p.target_type = 'folder'
        AND p.target_id IN (
          SELECT fc.ancestor_id
            FROM folder_closures fc
           WHERE fc.tenant_id = ${tenantId}
             AND fc.descendant_id = ${lookupFolderId}
        )
      )`
    : sql``;
  const directFileClause =
    target.targetType === 'file'
      ? sql`(p.target_type = 'file' AND p.target_id = ${target.targetId})`
      : sql`false`;
  const res = await sql<{ role: 'owner' | 'co_owner' }>`
    SELECT DISTINCT p.role
      FROM permissions p
     WHERE p.tenant_id = ${tenantId}
       AND p.role IN ('owner', 'co_owner')
       AND ${permissionNotExpiredSql('p', asOf)}
       AND ${granteeMatchSql('p', 'p.tenant_id', userId)}
       AND (
         ${directFileClause}
         ${folderClause}
       )
  `.execute(tx);
  if (res.rows.some((r) => r.role === 'owner')) {
    return 'owner';
  }
  if (res.rows.some((r) => r.role === 'co_owner')) {
    return 'co_owner';
  }
  return null;
}

export async function countEffectiveOwners(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  targetType: 'folder' | 'file',
  targetId: string,
  folderIdForFile: string | null,
  excludePermissionId?: string,
  options?: { includeExpiring?: boolean; includeDeletedAncestors?: boolean }
): Promise<number> {
  const excludeClause = excludePermissionId
    ? sql`AND p.id <> ${excludePermissionId}`
    : sql``;
  const expiryClause = options?.includeExpiring
    ? permissionNotExpiredSql('p')
    : sql`p.expires_at IS NULL`;
  const ancestorAliveClause = options?.includeDeletedAncestors
    ? sql``
    : sql`AND anc.deleted_at IS NULL`;

  if (targetType === 'folder') {
    const res = await sql<{ cnt: string }>`
      SELECT COUNT(DISTINCT u.id)::text AS cnt
        FROM permissions p
        LEFT JOIN group_members gm
          ON p.grantee_type = 'group'
         AND gm.tenant_id = p.tenant_id
         AND gm.group_id = p.grantee_id
        JOIN users u
          ON u.tenant_id = p.tenant_id
         AND u.id = CASE WHEN p.grantee_type = 'user' THEN p.grantee_id ELSE gm.user_id END
         AND u.status = 'active'
       WHERE p.tenant_id = ${tenantId}
         AND p.target_type = 'folder'
         AND p.role = 'owner'
         AND ${expiryClause}
         ${excludeClause}
         AND p.target_id IN (
           SELECT fc.ancestor_id
             FROM folder_closures fc
             JOIN folders anc
               ON anc.tenant_id = fc.tenant_id
              AND anc.id = fc.ancestor_id
              ${ancestorAliveClause}
            WHERE fc.tenant_id = ${tenantId}
              AND fc.descendant_id = ${targetId}
         )
    `.execute(tx);
    return Number.parseInt(res.rows[0]?.cnt ?? '0', 10);
  }

  const res = await sql<{ cnt: string }>`
    SELECT COUNT(DISTINCT u.id)::text AS cnt
      FROM permissions p
      LEFT JOIN group_members gm
        ON p.grantee_type = 'group'
       AND gm.tenant_id = p.tenant_id
       AND gm.group_id = p.grantee_id
      JOIN users u
        ON u.tenant_id = p.tenant_id
       AND u.id = CASE WHEN p.grantee_type = 'user' THEN p.grantee_id ELSE gm.user_id END
       AND u.status = 'active'
     WHERE p.tenant_id = ${tenantId}
       AND p.role = 'owner'
       AND ${expiryClause}
       ${excludeClause}
       AND (
         (p.target_type = 'file' AND p.target_id = ${targetId})
         OR (
           p.target_type = 'folder'
           AND ${folderIdForFile}::text IS NOT NULL
           AND p.target_id IN (
             SELECT fc.ancestor_id
               FROM folder_closures fc
               JOIN folders anc
                 ON anc.tenant_id = fc.tenant_id
                AND anc.id = fc.ancestor_id
                ${ancestorAliveClause}
              WHERE fc.tenant_id = ${tenantId}
                AND fc.descendant_id = ${folderIdForFile}
           )
         )
       )
  `.execute(tx);
  return Number.parseInt(res.rows[0]?.cnt ?? '0', 10);
}

export async function insertPermissionRowInTx(
  tx: Transaction<OltpDatabase>,
  values: {
    id: string;
    tenant_id: string;
    target_type: 'folder' | 'file';
    target_id: string;
    grantee_type: 'user' | 'group';
    grantee_id: string;
    role: ResourceRole;
    version: string;
    expires_at?: Date | null;
    granted_by: string;
    created_at: Date;
    updated_at: Date;
  }
): Promise<void> {
  await tx
    .insertInto('permissions')
    .values({
      ...values,
      expires_at: values.expires_at ?? null,
    })
    .execute();
}

export async function updatePermissionRoleOptimisticallyInTx(
  tx: Transaction<OltpDatabase>,
  params: {
    tenantId: string;
    id: string;
    expectedVersion: string;
    role: ResourceRole;
    expiresAt?: Date | null;
    reactivatedAt?: Date;
    grantedBy: string;
    updatedAt: Date;
  }
): Promise<{ id: string; version: string; role: ResourceRole; expires_at: Date | null } | undefined> {
  const patch: {
    role: ResourceRole;
    version: ReturnType<typeof sql<string>>;
    granted_by: string;
    updated_at: Date;
    expires_at?: Date | null;
    reactivated_at?: Date;
  } = {
    role: params.role,
    version: sql<string>`version + 1`,
    granted_by: params.grantedBy,
    updated_at: params.updatedAt,
  };
  if (params.expiresAt !== undefined) {
    patch.expires_at = params.expiresAt;
  }
  if (params.reactivatedAt !== undefined) {
    patch.reactivated_at = params.reactivatedAt;
  }
  return tx
    .updateTable('permissions')
    .set(patch)
    .where('tenant_id', '=', params.tenantId)
    .where('id', '=', params.id)
    .where('version', '=', params.expectedVersion)
    .returning(['id', 'version', 'role', 'expires_at'])
    .executeTakeFirst();
}

export async function deletePermissionRowOptimisticallyInTx(
  tx: Transaction<OltpDatabase>,
  params: {
    tenantId: string;
    id: string;
    expectedVersion: string;
  }
): Promise<{ id: string } | undefined> {
  return tx
    .deleteFrom('permissions')
    .where('tenant_id', '=', params.tenantId)
    .where('id', '=', params.id)
    .where('version', '=', params.expectedVersion)
    .returning('id')
    .executeTakeFirst();
}
