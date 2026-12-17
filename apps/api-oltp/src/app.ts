import { Hono } from 'hono';
import type { Kysely } from 'kysely';
import { sql } from 'kysely';
import type { PgBoss } from 'pg-boss';
import type {
  ReadEnforcement,
  WriteEnforcement,
} from '@accesskit/enforcement';
import type { ProtectedResponse } from '@accesskit/protector-json';
import { withTenantTransaction } from './db/connection.js';
import type { OltpDatabase } from './db/types.js';
import {
  can,
  type ClassificationLabel,
} from './domain/capabilities.js';
import { recordAuditLog } from './outbox/outbox-service.js';
import {
  decodeKeysetCursor,
  listAndSearchAuthorizedFiles,
  listAuthorizedFolders,
  resolveTargetAccess,
  StaleCursorError,
  type OltpAuthUser,
} from './repositories/authorization-repository.js';
import {
  buildCreateFolderPayloadHash,
  buildMoveFolderPayloadHash,
  createFolder,
  lockTenantFolderHierarchy,
  lookupIdempotentOperation,
  moveFolderSubtree,
  OltpDomainError,
  type CreateFolderResult,
  type MoveFolderResult,
} from './repositories/folder-repository.js';
import {
  enforceDlpRuleRead,
  enforceDlpRuleUpdate,
  enforceFileGovernanceRead,
  enforceTenantPolicyRead,
  enforceTenantPolicyUpdate,
} from './repositories/governance-repository.js';
import {
  deleteTimelineComment,
  editTimelineComment,
  getTimelineSubmissionStatus,
  listTimelinePage,
  submitTimelineComment,
  type TimelineItemType,
} from './repositories/timeline-repository.js';

const TRASH_CAPABILITIES = new Set(['trash.restore', 'trash.purge']);
const TIMELINE_COMMENT_KEYS = new Set([
  'itemType',
  'itemId',
  'submissionId',
  'audience',
  'body',
]);
const TIMELINE_PLAIN_BODY_KEYS = new Set(['format', 'text']);

export type RequestAuthenticator = (headers: Headers) => Promise<OltpAuthUser | null>;

export interface OltpAppOptions {
  db: Kysely<OltpDatabase>;
  boss?: PgBoss;
  authenticate?: RequestAuthenticator;
  /**
   * Synthetic test/local header authentication (`X-Oltp-Tenant-Id`, `X-Oltp-User-Id`).
   * Disabled by default; fail-closed unless explicitly enabled or custom `authenticate` is passed.
   */
  allowTestHeaderAuth?: boolean;
}

const VALID_CLASSIFICATIONS = new Set<ClassificationLabel>([
  'unset',
  'confidential',
  'internal',
  'public',
]);

function sendSealedProtectedResponse(
  response: ProtectedResponse,
  status = 200
): Response {
  const bytes = response.copyBytes();
  return new Response(Buffer.from(bytes), {
    status,
    headers: {
      'Content-Type': `${response.contentType}; charset=utf-8`,
      'Cache-Control': 'private, no-store',
      'X-AccessKit-Protection-Outcome': response.evidence.outcome,
    },
  });
}

function enforcementReasonToHttpStatus(
  reasonCode: string | undefined
): 400 | 403 | 404 | 409 | 422 | 500 {
  switch (reasonCode) {
    case 'NOT_FOUND':
      return 404;
    case 'STALE_CONTEXT':
    case 'FINAL_CHECK_FAILED':
    case 'RESOURCE_MISMATCH':
    case 'RESOURCE_VERSION_MISMATCH':
    case 'ACCESS_EPOCH_MISMATCH':
      return 409;
    case 'UNKNOWN_FIELD':
    case 'FIELD_NOT_ALLOWED':
    case 'FIELD_NOT_WRITABLE':
    case 'PROHIBITED_FIELD':
    case 'TYPE_MISMATCH':
    case 'INVALID_VALUE':
    case 'TOO_MANY_FIELDS':
    case 'INVALID_INPUT':
    case 'LIMIT_EXCEEDED':
    case 'OUTPUT_INVALID':
    case 'INVALID_SOURCE':
      return 422;
    case 'INVALID_ACTION':
    case 'UNKNOWN_ACTION':
      return 400;
    case 'HOST_ERROR':
    case 'ABORTED':
    case 'DEADLINE_EXCEEDED':
      return 500;
    default:
      return 403;
  }
}

function sendReadEnforcementResult(result: ReadEnforcement): Response {
  if (result.status === 'deliver') {
    return sendSealedProtectedResponse(result.response, 200);
  }
  return new Response(
    JSON.stringify({
      error: 'Governance read refused',
      code: result.reasonCode,
      stage: result.stage,
    }),
    {
      status: enforcementReasonToHttpStatus(result.reasonCode),
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'private, no-store',
      },
    }
  );
}

function sendWriteEnforcementResult(result: WriteEnforcement): Response {
  if (result.status === 'committed') {
    if (result.response) {
      return sendSealedProtectedResponse(result.response, 200);
    }
    return new Response(
      JSON.stringify({
        error: 'Governance write committed but response withheld',
        code: result.responseRefused?.reasonCode ?? 'FINAL_CHECK_FAILED',
        stage: result.responseRefused?.stage ?? 'final_check',
      }),
      {
        status: enforcementReasonToHttpStatus(
          result.responseRefused?.reasonCode ?? 'FINAL_CHECK_FAILED'
        ),
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'private, no-store',
        },
      }
    );
  }
  if (result.status === 'rejected') {
    return new Response(
      JSON.stringify({
        error: 'Governance write rejected due to concurrent state or epoch change',
        code: 'STALE_CONTEXT',
        stage: 'commit',
      }),
      {
        status: 409,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'private, no-store',
        },
      }
    );
  }
  const reasonCode =
    result.status === 'refused' ? result.reasonCode : result.reasonCode;
  const stage = result.status === 'refused' ? result.stage : 'commit';
  return new Response(
    JSON.stringify({
      error: 'Governance write refused',
      code: reasonCode,
      stage,
    }),
    {
      status: enforcementReasonToHttpStatus(reasonCode),
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'private, no-store',
      },
    }
  );
}

export function createOltpApp(options: OltpAppOptions): Hono<{
  Variables: { authUser: OltpAuthUser };
}> {
  const app = new Hono<{ Variables: { authUser: OltpAuthUser } }>();
  const { db, boss } = options;

  app.get('/health', async (c) => {
    try {
      const roleRes = await sql<{
        current_user: string;
        rolsuper: boolean;
        rolbypassrls: boolean;
      }>`
        SELECT current_user::text AS current_user,
               r.rolsuper,
               r.rolbypassrls
          FROM pg_roles r
         WHERE r.rolname = current_user
      `.execute(db);

      const row = roleRes.rows[0];
      return c.json({
        status: 'ok',
        profile: 'enterprise_oltp',
        runtimeRole: row?.current_user ?? 'unknown',
        isSuperuser: Boolean(row?.rolsuper),
        bypassRls: Boolean(row?.rolbypassrls),
      });
    } catch {
      return c.json({ status: 'unhealthy', code: 'DB_UNAVAILABLE' }, 503);
    }
  });

  app.use('/v1/oltp/*', async (c, next) => {
    let user: OltpAuthUser | null = null;
    if (options.authenticate) {
      user = await options.authenticate(c.req.raw.headers);
    } else if (options.allowTestHeaderAuth) {
      const tenantId = c.req.header('x-oltp-tenant-id')?.trim();
      const userId = c.req.header('x-oltp-user-id')?.trim();
      if (tenantId && userId) {
        user = await withTenantTransaction(db, tenantId, async (tx) => {
          const row = await tx
            .selectFrom('users')
            .select(['id', 'tenant_id', 'email', 'role', 'user_type', 'status'])
            .where('tenant_id', '=', tenantId)
            .where('id', '=', userId)
            .executeTakeFirst();
          if (!row) return null;
          return {
            id: row.id,
            tenantId: row.tenant_id,
            email: row.email,
            role: row.role,
            userType: row.user_type,
            status: row.status,
          };
        });
      }
    }

    if (!user || user.status !== 'active') {
      return c.json({ error: 'Authentication required', code: 'UNAUTHORIZED' }, 401);
    }

    c.set('authUser', user);
    await next();
  });

  app.post('/v1/oltp/authz/check', async (c) => {
    const user = c.get('authUser');
    const body = (await c.req.json().catch(() => null)) as {
      targetType?: unknown;
      targetId?: unknown;
      capability?: unknown;
    } | null;

    if (
      !body ||
      (body.targetType !== 'folder' && body.targetType !== 'file') ||
      typeof body.targetId !== 'string' ||
      body.targetId.length === 0
    ) {
      return c.json({ error: 'Invalid authz check payload', code: 'INVALID_REQUEST' }, 400);
    }

    const access = await withTenantTransaction(db, user.tenantId, (tx) =>
      resolveTargetAccess(tx, user, body.targetType as 'folder' | 'file', body.targetId as string)
    );

    if (!access) {
      return c.json({ error: 'Target not found', code: 'NOT_FOUND' }, 404);
    }

    const isInactiveUpload = access.targetType === 'file' && access.uploadState !== 'active';
    const isDeleted = access.deletedAt !== null;
    const effectiveCapabilities = isInactiveUpload
      ? []
      : isDeleted
        ? access.capabilities.filter((cap) => TRASH_CAPABILITIES.has(cap))
        : access.capabilities.filter((cap) => !TRASH_CAPABILITIES.has(cap));
    const isActiveResource = !isInactiveUpload && !isDeleted;
    const allowed =
      typeof body.capability === 'string'
        ? can(effectiveCapabilities, body.capability as never)
        : isActiveResource && access.accessMode !== null;

    return c.json({
      allowed,
      accessMode: isActiveResource ? access.accessMode : null,
      effectiveRole: access.effectiveRole,
      capabilities: effectiveCapabilities,
      deleted: isDeleted,
      ...(access.targetType === 'file' ? { uploadState: access.uploadState } : {}),
    });
  });

  app.get('/v1/oltp/folders', async (c) => {
    const user = c.get('authUser');
    const rawParentId = c.req.query('parentId');
    const parentId =
      rawParentId === undefined
        ? undefined
        : rawParentId === '' || rawParentId === 'null'
          ? null
          : rawParentId;

    const rawCursor = c.req.query('cursor');
    const cursor = decodeKeysetCursor(rawCursor);
    if (rawCursor && !cursor) {
      return c.json({ error: 'Invalid pagination cursor', code: 'INVALID_CURSOR' }, 400);
    }

    const limitRaw = c.req.query('limit');
    const limit = limitRaw ? Number.parseInt(limitRaw, 10) : 50;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200) {
      return c.json({ error: 'Invalid limit (1..200)', code: 'INVALID_LIMIT' }, 400);
    }

    try {
      const list = await withTenantTransaction(db, user.tenantId, (tx) =>
        listAuthorizedFolders(tx, user, { parentId, limit, cursor })
      );
      return c.json(list);
    } catch (err) {
      if (err instanceof StaleCursorError) {
        return c.json({ error: err.message, code: err.code }, 409);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/folders', async (c) => {
    const user = c.get('authUser');
    const body = (await c.req.json().catch(() => null)) as {
      parentId?: unknown;
      name?: unknown;
      classification?: unknown;
      idempotencyKey?: unknown;
    } | null;

    if (!body || typeof body.name !== 'string') {
      return c.json({ error: 'Folder name is required', code: 'INVALID_REQUEST' }, 400);
    }
    const parentId =
      body.parentId === undefined || body.parentId === null
        ? null
        : typeof body.parentId === 'string' && body.parentId.length > 0
          ? body.parentId
          : undefined;
    if (parentId === undefined) {
      return c.json({ error: 'Invalid parentId', code: 'INVALID_REQUEST' }, 400);
    }
    let classification: ClassificationLabel | undefined;
    if (body.classification !== undefined) {
      if (
        typeof body.classification !== 'string' ||
        !VALID_CLASSIFICATIONS.has(body.classification as ClassificationLabel)
      ) {
        return c.json({ error: 'Invalid classification', code: 'INVALID_REQUEST' }, 400);
      }
      classification = body.classification as ClassificationLabel;
    }
    const trimmedName = body.name.trim();
    if (trimmedName.length === 0 || trimmedName.length > 255) {
      return c.json(
        { error: 'Folder name must be 1..255 characters', code: 'INVALID_NAME' },
        400
      );
    }

    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() ||
      (typeof body.idempotencyKey === 'string' ? body.idempotencyKey.trim() : undefined);

    try {
      const outcome = await withTenantTransaction(db, user.tenantId, async (tx) => {
        if (idempotencyKey) {
          const replayed = await lookupIdempotentOperation<CreateFolderResult>(tx, {
            tenantId: user.tenantId,
            actorId: user.id,
            idempotencyKey,
            action: 'folder.create',
            payloadHash: buildCreateFolderPayloadHash({
              parentId,
              name: trimmedName,
              classification,
            }),
          });
          if (replayed) {
            return { created: { ...replayed.replay, replayed: true } } as const;
          }
        }
        await lockTenantFolderHierarchy(tx, user.tenantId);

        if (parentId !== null) {
          const access = await resolveTargetAccess(tx, user, 'folder', parentId);
          if (!access || access.deletedAt !== null) {
            throw new OltpDomainError('PARENT_NOT_FOUND', 404, 'Parent folder not found');
          }
          if (!can(access.capabilities, 'folder.create')) {
            return {
              denied: {
                action: 'folder.create.denied',
                targetType: 'folder',
                targetId: parentId,
                reason: 'missing folder.create capability',
                message: 'Forbidden: missing folder.create capability on parent folder',
              },
            } as const;
          }
        } else if (user.role === 'member') {
          // Root folder creation is permitted only for admins.
          return {
            denied: {
              action: 'folder.create_root.denied',
              targetType: 'tenant',
              targetId: user.tenantId,
              reason: 'root folder creation requires admin role',
              message: 'Forbidden: root folder creation requires sys_admin or sec_admin',
            },
          } as const;
        }

        const created = await createFolder(
          tx,
          {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            parentId,
            name: body.name as string,
            classification,
            idempotencyKey,
          },
          boss
        );
        return { created } as const;
      });

      if ('denied' in outcome) {
        const denied = outcome.denied!;
        await withTenantTransaction(db, user.tenantId, (tx) =>
          recordAuditLog(tx, {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            action: denied.action,
            targetType: denied.targetType,
            targetId: denied.targetId,
            status: 'blocked',
            metadata: { reason: denied.reason },
          })
        );
        return c.json({ error: denied.message, code: 'FORBIDDEN' }, 403);
      }

      return c.json(outcome.created, outcome.created.replayed ? 200 : 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/folders/:id/move', async (c) => {
    const user = c.get('authUser');
    const folderId = c.req.param('id');
    const body = (await c.req.json().catch(() => null)) as {
      targetParentId?: unknown;
      expectedVersion?: unknown;
      idempotencyKey?: unknown;
    } | null;

    if (!body) {
      return c.json({ error: 'Request body required', code: 'INVALID_REQUEST' }, 400);
    }
    const targetParentId =
      body.targetParentId === undefined || body.targetParentId === null
        ? null
        : typeof body.targetParentId === 'string' && body.targetParentId.length > 0
          ? body.targetParentId
          : undefined;
    if (targetParentId === undefined) {
      return c.json({ error: 'Invalid targetParentId', code: 'INVALID_REQUEST' }, 400);
    }
    const expectedVersion =
      body.expectedVersion === undefined
        ? undefined
        : typeof body.expectedVersion === 'number' && Number.isSafeInteger(body.expectedVersion)
          ? body.expectedVersion
          : Number.NaN;
    if (expectedVersion !== undefined && !Number.isSafeInteger(expectedVersion)) {
      return c.json({ error: 'expectedVersion must be an integer', code: 'INVALID_REQUEST' }, 400);
    }
    if (targetParentId === folderId) {
      return c.json({ error: 'Cannot move a folder into itself', code: 'CYCLE_DETECTED' }, 400);
    }

    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() ||
      (typeof body.idempotencyKey === 'string' ? body.idempotencyKey.trim() : undefined);

    try {
      const outcome = await withTenantTransaction(db, user.tenantId, async (tx) => {
        if (idempotencyKey) {
          const replayed = await lookupIdempotentOperation<MoveFolderResult>(tx, {
            tenantId: user.tenantId,
            actorId: user.id,
            idempotencyKey,
            action: 'folder.move',
            payloadHash: buildMoveFolderPayloadHash({
              folderId,
              targetParentId,
              expectedVersion,
            }),
          });
          if (replayed) {
            return { moved: { ...replayed.replay, replayed: true } } as const;
          }
        }
        await lockTenantFolderHierarchy(tx, user.tenantId);

        const srcAccess = await resolveTargetAccess(tx, user, 'folder', folderId);
        if (!srcAccess || srcAccess.deletedAt !== null) {
          throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Source folder not found');
        }
        if (!can(srcAccess.capabilities, 'folder.move')) {
          return {
            denied: {
              action: 'folder.move.denied',
              targetType: 'folder',
              targetId: folderId,
              reason: 'missing folder.move capability',
              message: 'Forbidden: missing folder.move capability',
            },
          } as const;
        }
        if (targetParentId !== null) {
          const dstAccess = await resolveTargetAccess(tx, user, 'folder', targetParentId);
          if (!dstAccess || dstAccess.deletedAt !== null) {
            throw new OltpDomainError('TARGET_NOT_FOUND', 404, 'Target parent folder not found');
          }
          if (!can(dstAccess.capabilities, 'folder.create')) {
            return {
              denied: {
                action: 'folder.move.denied',
                targetType: 'folder',
                targetId: targetParentId,
                reason: 'missing folder.create capability on target',
                message: 'Forbidden: missing folder.create capability on destination folder',
              },
            } as const;
          }
        } else {
          const srcRow = await tx
            .selectFrom('folders')
            .select('parent_id')
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', folderId)
            .where('deleted_at', 'is', null)
            .executeTakeFirst();

          if (srcRow && srcRow.parent_id !== null) {
            if (user.role === 'member') {
              return {
                denied: {
                  action: 'folder.move_root.denied',
                  targetType: 'folder',
                  targetId: folderId,
                  reason: 'root promotion requires admin role',
                  message:
                    'Forbidden: promoting a folder to workspace root requires sys_admin or sec_admin',
                },
              } as const;
            }
            if (srcAccess.effectiveRole !== 'owner') {
              return {
                denied: {
                  action: 'folder.move_root.denied',
                  targetType: 'folder',
                  targetId: folderId,
                  reason: 'root promotion requires owner role',
                  message: 'Forbidden: owner role required to promote a folder to workspace root',
                },
              } as const;
            }
          }
        }

        const moved = await moveFolderSubtree(
          tx,
          {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            folderId,
            targetParentId,
            expectedVersion,
            idempotencyKey,
          },
          boss
        );
        return { moved } as const;
      });

      if ('denied' in outcome) {
        const denied = outcome.denied!;
        await withTenantTransaction(db, user.tenantId, (tx) =>
          recordAuditLog(tx, {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            action: denied.action,
            targetType: denied.targetType,
            targetId: denied.targetId,
            status: 'blocked',
            metadata: { reason: denied.reason },
          })
        );
        return c.json({ error: denied.message, code: 'FORBIDDEN' }, 403);
      }

      return c.json(outcome.moved);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409);
      }
      throw err;
    }
  });

  app.get('/v1/oltp/files/search', async (c) => {
    const user = c.get('authUser');
    const rawFolderId = c.req.query('folderId');
    const folderId =
      rawFolderId === undefined
        ? undefined
        : rawFolderId === '' || rawFolderId === 'null'
          ? null
          : rawFolderId;
    const rawClass = c.req.query('classification');
    let classification: ClassificationLabel | undefined;
    if (rawClass) {
      if (!VALID_CLASSIFICATIONS.has(rawClass as ClassificationLabel)) {
        return c.json({ error: 'Invalid classification filter', code: 'INVALID_REQUEST' }, 400);
      }
      classification = rawClass as ClassificationLabel;
    }

    const rawCursor = c.req.query('cursor');
    const cursor = decodeKeysetCursor(rawCursor);
    if (rawCursor && !cursor) {
      return c.json({ error: 'Invalid pagination cursor', code: 'INVALID_CURSOR' }, 400);
    }

    const limitRaw = c.req.query('limit');
    const limit = limitRaw ? Number.parseInt(limitRaw, 10) : 50;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200) {
      return c.json({ error: 'Invalid limit (1..200)', code: 'INVALID_LIMIT' }, 400);
    }

    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        listAndSearchAuthorizedFiles(tx, user, {
          folderId,
          classification,
          query: c.req.query('q'),
          limit,
          cursor,
        })
      );
      return c.json(result);
    } catch (err) {
      if (err instanceof StaleCursorError) {
        return c.json({ error: err.message, code: err.code }, 409);
      }
      throw err;
    }
  });

  app.get('/v1/oltp/timeline', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const itemType = c.req.query('itemType');
    const itemId = c.req.query('itemId')?.trim();
    if ((itemType !== 'file' && itemType !== 'folder') || !itemId) {
      return c.json({ error: 'itemType and itemId are required', code: 'INVALID_REQUEST' }, 400);
    }

    const cursor = c.req.query('cursor');
    const limitRaw = c.req.query('limit');
    const limit = limitRaw ? Number.parseInt(limitRaw, 10) : undefined;
    const rawEventTypes = c.req.queries('eventType') ?? [];
    const filter = rawEventTypes.length > 0 ? { eventTypes: rawEventTypes } : undefined;

    try {
      const page = await withTenantTransaction(db, user.tenantId, (tx) =>
        listTimelinePage(tx, user, {
          itemType: itemType as TimelineItemType,
          itemId,
          cursor,
          limit,
          filter,
        })
      );
      return c.json(page);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/timeline/comments', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const rawBody = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
      return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
    }
    for (const key of Object.keys(rawBody)) {
      if (!TIMELINE_COMMENT_KEYS.has(key)) {
        return c.json(
          { error: `Unknown property "${key}"`, code: 'UNKNOWN_PROPERTY' },
          422
        );
      }
    }
    const { itemType, itemId, submissionId, audience, body } = rawBody;
    if (
      (itemType !== 'file' && itemType !== 'folder') ||
      typeof itemId !== 'string' ||
      itemId.trim().length === 0 ||
      typeof submissionId !== 'string' ||
      (audience !== 'participants' && audience !== 'internal')
    ) {
      return c.json({ error: 'Invalid timeline comment payload', code: 'INVALID_REQUEST' }, 400);
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'body must be a PlainBody object', code: 'INVALID_REQUEST' }, 400);
    }
    const bodyObj = body as Record<string, unknown>;
    for (const key of Object.keys(bodyObj)) {
      if (!TIMELINE_PLAIN_BODY_KEYS.has(key)) {
        return c.json(
          { error: `Unknown property "body.${key}"`, code: 'UNKNOWN_PROPERTY' },
          422
        );
      }
    }
    if (bodyObj.format !== 'plain' || typeof bodyObj.text !== 'string') {
      return c.json(
        { error: 'body must be { format: "plain", text: string }', code: 'INVALID_REQUEST' },
        400
      );
    }

    try {
      const status = await withTenantTransaction(db, user.tenantId, (tx) =>
        submitTimelineComment(
          tx,
          user,
          {
            itemType,
            itemId: itemId.trim(),
            submissionId,
            audience,
            bodyText: bodyObj.text,
            actorDisplayName: user.email,
          },
          boss
        )
      );
      return c.json(status, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/timeline/submissions/:submissionId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const submissionId = c.req.param('submissionId');
    const itemType = c.req.query('itemType');
    const itemId = c.req.query('itemId')?.trim();
    if ((itemType !== 'file' && itemType !== 'folder') || !itemId) {
      return c.json({ error: 'itemType and itemId are required', code: 'INVALID_REQUEST' }, 400);
    }

    try {
      const status = await withTenantTransaction(db, user.tenantId, (tx) =>
        getTimelineSubmissionStatus(tx, user, {
          itemType,
          itemId,
          submissionId,
        })
      );
      return c.json(status);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.patch('/v1/oltp/timeline/comments/:entryId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const entryId = c.req.param('entryId');
    const rawBody = (await c.req.json().catch(() => null)) as { body?: unknown } | null;
    if (!rawBody || typeof rawBody.body !== 'string') {
      return c.json({ error: 'body string is required', code: 'INVALID_REQUEST' }, 400);
    }

    try {
      const updated = await withTenantTransaction(db, user.tenantId, (tx) =>
        editTimelineComment(tx, user, { entryId, bodyText: rawBody.body }, boss)
      );
      return c.json(updated);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.delete('/v1/oltp/timeline/comments/:entryId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const entryId = c.req.param('entryId');

    try {
      const deleted = await withTenantTransaction(db, user.tenantId, (tx) =>
        deleteTimelineComment(tx, user, { entryId }, boss)
      );
      return c.json(deleted);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/governance/tenant-policy', async (c) => {
    const user = c.get('authUser');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    const result = await enforceTenantPolicyRead(db, {
      user,
      callerExpectedEpoch,
      signal: c.req.raw.signal,
    });
    return sendReadEnforcementResult(result);
  });

  app.patch('/v1/oltp/governance/tenant-policy', async (c) => {
    const user = c.get('authUser');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    const rawBody = await c.req.json().catch(() => null);
    if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
      return c.json(
        { error: 'JSON object payload required', code: 'INVALID_REQUEST' },
        400
      );
    }
    const result = await enforceTenantPolicyUpdate(db, {
      user,
      input: rawBody,
      callerExpectedEpoch,
      boss,
      signal: c.req.raw.signal,
    });
    return sendWriteEnforcementResult(result);
  });

  app.get('/v1/oltp/governance/dlp-rules/:ruleId', async (c) => {
    const user = c.get('authUser');
    const ruleId = c.req.param('ruleId');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    const result = await enforceDlpRuleRead(db, {
      user,
      ruleId,
      callerExpectedEpoch,
      signal: c.req.raw.signal,
    });
    return sendReadEnforcementResult(result);
  });

  app.patch('/v1/oltp/governance/dlp-rules/:ruleId', async (c) => {
    const user = c.get('authUser');
    const ruleId = c.req.param('ruleId');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    const rawBody = await c.req.json().catch(() => null);
    if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
      return c.json(
        { error: 'JSON object payload required', code: 'INVALID_REQUEST' },
        400
      );
    }
    const result = await enforceDlpRuleUpdate(db, {
      user,
      ruleId,
      input: rawBody,
      callerExpectedEpoch,
      boss,
      signal: c.req.raw.signal,
    });
    return sendWriteEnforcementResult(result);
  });

  app.get('/v1/oltp/files/:fileId/governance', async (c) => {
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    const result = await enforceFileGovernanceRead(db, {
      user,
      fileId,
      callerExpectedEpoch,
      signal: c.req.raw.signal,
    });
    if (result.status === 'not_found') {
      c.header('Cache-Control', 'private, no-store');
      return c.json({ error: 'File not found', code: 'NOT_FOUND' }, 404);
    }
    if (result.status === 'acl_denied') {
      c.header('Cache-Control', 'private, no-store');
      return c.json(
        { error: result.reason, code: 'FILES_ACL_DENIED' },
        403
      );
    }
    return sendReadEnforcementResult(result.enforcement);
  });

  return app;
}
