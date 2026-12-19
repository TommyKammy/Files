import crypto from 'node:crypto';
import { SpanKind, SpanStatusCode, isSpanContextValid } from '@opentelemetry/api';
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
  isTenantAdmin,
  type ClassificationLabel,
} from './domain/capabilities.js';
import {
  MAX_ATTACHMENT_BYTES,
  MAX_NOTE_DOC_BYTES,
  NoteValidationError,
} from './domain/nobita-note.js';
import {
  MAX_GOVERNANCE_RULE_BYTES,
  MAX_GOVERNANCE_WORKFLOW_BYTES,
} from './domain/draflow-governance.js';
import {
  DEFAULT_DELIVERY_TICKET_TTL_SECONDS,
  type DeliveryIntent,
} from './domain/data-plane-ticket.js';
import {
  issueDeliveryTicket,
  reauthorizeDelivery,
} from './repositories/delivery-repository.js';
import {
  AuditCapacityExceededError,
  type OutboxCapacityPolicy,
} from './observability/audit-types.js';
import type { OltpTelemetry } from './observability/otel.js';
import type { RetracedPublisher } from './observability/retraced-publisher.js';
import {
  normalizeHttpRoute,
  resolveSafeCorrelationId,
} from './observability/telemetry-sanitizer.js';
import { recordAuditLog } from './outbox/outbox-service.js';
import {
  authorizeAuditViewer,
  decodeAuditCursor,
  getAuthorizedAuditBacklog,
  issueAuthorizedRetracedViewerToken,
  listAuthorizedAuditEvents,
} from './repositories/audit-repository.js';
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
  cancelGovernanceOperation,
  decideGovernanceApproval,
  getGovernanceOperation,
  listGovernanceApprovals,
  publishGovernanceRule,
  publishGovernanceWorkflow,
  triggerGovernanceEvent,
} from './repositories/draflow-governance-repository.js';
import type { GovernanceApprovalStatus } from './db/types.js';
import {
  createFilesNote,
  getAuthorizedNoteAttachment,
  getFilesNote,
  listNoteVersions,
  NoteVersionConflictError,
  registerNoteAttachment,
  restoreNoteVersion,
  saveFilesNote,
  softDeleteFilesNote,
} from './repositories/note-repository.js';
import {
  deleteTimelineComment,
  editTimelineComment,
  getTimelineSubmissionStatus,
  listTimelinePage,
  submitTimelineComment,
  type TimelineItemType,
} from './repositories/timeline-repository.js';
import type { AiModelRuntime } from './domain/ai-egress-guard.js';
import {
  classifyFileWithAiGuard,
  decideAiClassificationSuggestion,
  manualClassifyFile,
} from './repositories/ai-governance-repository.js';
import type { SyncObjectStore } from './repositories/sync-object-store.js';
import {
  cleanupExpiredSyncUploadSessions,
  commitSyncUpload,
  downloadSyncChunk,
  getSyncBootstrap,
  getSyncDelta,
  initSyncUpload,
  MAX_SYNC_CHUNK_BYTES,
  uploadSyncChunk,
  type SyncContentInspector,
} from './repositories/sync-repository.js';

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
  telemetry?: OltpTelemetry;
  retracedPublisher?: RetracedPublisher;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  noteAttachmentStore?: {
    putObject: (objectKey: string, bytes: Uint8Array, mimeType: string) => Promise<void>;
    getObject: (objectKey: string) => Promise<{ bytes: Uint8Array; mimeType: string } | null>;
  };
  dataPlane?: {
    gatewayBaseUrl: string;
    ticketSecret: string;
    internalToken: string;
    ticketTtlSeconds?: number;
  };
  syncObjectStore?: SyncObjectStore;
  syncContentInspector?: SyncContentInspector;
  aiRuntime?: AiModelRuntime;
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
  Variables: { authUser: OltpAuthUser; correlationId: string };
}> {
  const app = new Hono<{ Variables: { authUser: OltpAuthUser; correlationId: string } }>();
  const {
    db,
    boss,
    telemetry,
    retracedPublisher,
    auditCapacityPolicy,
    noteAttachmentStore,
    dataPlane,
    syncObjectStore,
    syncContentInspector,
    aiRuntime,
  } = options;

  app.onError((err, c) => {
    if (err instanceof AuditCapacityExceededError) {
      c.header('Cache-Control', 'private, no-store');
      return c.json(
        {
          error: err.message,
          code: err.code,
          haltReason: err.haltReason,
        },
        503
      );
    }
    console.error('[api-oltp] unhandled error:', err);
    return c.json({ error: 'Internal Server Error', code: 'INTERNAL_ERROR' }, 500);
  });

  app.use('*', async (c, next) => {
    const startMs = Date.now();
    const correlationId =
      resolveSafeCorrelationId(c.req.header('x-request-id')) ?? crypto.randomUUID();
    c.set('correlationId', correlationId);

    const routeTemplate = normalizeHttpRoute(c.req.method, c.req.path);
    const parentCtx = telemetry?.extractContext(c.req.raw.headers);
    const spanHandle = telemetry?.startSpan(
      `HTTP ${c.req.method} ${routeTemplate}`,
      {
        'http.method': c.req.method,
        'http.route': routeTemplate,
        'correlation.id': correlationId,
      },
      parentCtx,
      SpanKind.SERVER
    );

    try {
      await next();
    } catch (err) {
      if (spanHandle) {
        telemetry?.recordExceptionSafe(spanHandle.span, err);
      }
      throw err;
    } finally {
      const durationMs = Math.max(0, Date.now() - startMs);
      const statusCode = c.res?.status ?? 500;
      try {
        c.header('X-Request-Id', correlationId);
        const spanCtx = spanHandle?.span.spanContext();
        if (spanCtx && isSpanContextValid(spanCtx)) {
          c.header('X-Trace-Id', spanCtx.traceId);
        }
      } catch {
        // Ignore immutable response headers if any.
      }
      if (spanHandle) {
        if (statusCode >= 500) {
          spanHandle.span.setStatus({ code: SpanStatusCode.ERROR });
        }
        spanHandle.span.setAttribute('http.status_code', statusCode);
        spanHandle.span.end();
      }
      telemetry?.recordHttpRequest({
        method: c.req.method,
        routeTemplate,
        statusCode,
        durationMs,
      });
      const spanCtx = spanHandle?.span.spanContext();
      telemetry?.log(
        statusCode >= 500 ? 'error' : statusCode >= 400 ? 'warn' : 'info',
        'http.request',
        {
          correlationId,
          ...(spanCtx && isSpanContextValid(spanCtx)
            ? { traceId: spanCtx.traceId, spanId: spanCtx.spanId }
            : {}),
          fields: {
            'http.method': c.req.method,
            'http.route': routeTemplate,
            'http.status_code': statusCode,
            'duration.ms': durationMs,
          },
        }
      );
    }
  });

  app.get('/health', async (c) => {
    try {
      await sql`SELECT 1`.execute(db);
      return c.json({
        status: 'ok',
        profile: 'enterprise_oltp',
      });
    } catch {
      return c.json({ status: 'unhealthy', code: 'DB_UNAVAILABLE' }, 503);
    }
  });

  const verifyInternalBearerToken = (authHeader: string | undefined): boolean => {
    if (!dataPlane || !authHeader || !authHeader.startsWith('Bearer ')) {
      return false;
    }
    const provided = Buffer.from(authHeader.slice('Bearer '.length), 'utf8');
    const expected = Buffer.from(dataPlane.internalToken, 'utf8');
    if (expected.length < 32) {
      return false;
    }
    return provided.length === expected.length && crypto.timingSafeEqual(provided, expected);
  };

  app.post('/v1/oltp/internal/delivery/reauthorize', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!dataPlane) {
      return c.json(
        { error: 'Data plane gateway is not configured', code: 'DATA_PLANE_UNCONFIGURED' },
        503
      );
    }
    if (!verifyInternalBearerToken(c.req.header('authorization'))) {
      return c.json({ error: 'Invalid internal bearer token', code: 'UNAUTHORIZED' }, 401);
    }
    const body = (await c.req.json().catch(() => null)) as {
      ticketJti?: unknown;
      tenantId?: unknown;
      actorId?: unknown;
      fileId?: unknown;
      fileVersion?: unknown;
      authzEpoch?: unknown;
      intent?: unknown;
      shareGrantId?: unknown;
      correlationId?: unknown;
    } | null;
    if (
      !body ||
      typeof body.ticketJti !== 'string' ||
      typeof body.tenantId !== 'string' ||
      typeof body.actorId !== 'string' ||
      typeof body.fileId !== 'string' ||
      typeof body.fileVersion !== 'string' ||
      typeof body.authzEpoch !== 'string' ||
      (body.intent !== 'preview' && body.intent !== 'download')
    ) {
      return c.json({ error: 'Invalid reauthorization payload', code: 'INVALID_REQUEST' }, 400);
    }

    const decision = await withTenantTransaction(db, body.tenantId, (tx) =>
      reauthorizeDelivery(
        tx,
        {
          ticketJti: body.ticketJti as string,
          tenantId: body.tenantId as string,
          actorId: body.actorId as string,
          fileId: body.fileId as string,
          fileVersion: body.fileVersion as string,
          authzEpoch: body.authzEpoch as string,
          intent: body.intent as DeliveryIntent,
          shareGrantId:
            typeof body.shareGrantId === 'string' && body.shareGrantId.trim().length > 0
              ? body.shareGrantId.trim()
              : null,
          correlationId:
            typeof body.correlationId === 'string'
              ? body.correlationId
              : c.get('correlationId'),
          auditCapacityPolicy,
        },
        boss
      )
    );
    if (!decision.allowed) {
      return c.json(
        { error: decision.message, code: decision.code },
        decision.status
      );
    }
    return c.json(decision, 200);
  });

  app.use('/v1/oltp/*', async (c, next) => {
    if (c.req.path.startsWith('/v1/oltp/internal/')) {
      await next();
      return;
    }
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
        } else if (!isTenantAdmin(user)) {
          // Root folder creation is permitted only for active non-guest admins.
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
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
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
            correlationId: c.get('correlationId'),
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
            if (!isTenantAdmin(user)) {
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
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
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
            correlationId: c.get('correlationId'),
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
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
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
        editTimelineComment(
          tx,
          user,
          {
            entryId,
            bodyText: rawBody.body,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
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
        deleteTimelineComment(
          tx,
          user,
          {
            entryId,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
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
      correlationId: c.get('correlationId'),
      auditCapacityPolicy,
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
      correlationId: c.get('correlationId'),
      auditCapacityPolicy,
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

  app.get('/v1/oltp/audit/events', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    const rawCursor = c.req.query('cursor');
    const cursor = decodeAuditCursor(rawCursor);
    if (rawCursor && !cursor) {
      return c.json({ error: 'Invalid pagination cursor', code: 'INVALID_CURSOR' }, 400);
    }

    const limitRaw = c.req.query('limit');
    const limit = limitRaw ? Number.parseInt(limitRaw, 10) : 50;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200) {
      return c.json({ error: 'Invalid limit (1..200)', code: 'INVALID_LIMIT' }, 400);
    }

    const rawClass = c.req.query('classification');
    if (rawClass && !VALID_CLASSIFICATIONS.has(rawClass as ClassificationLabel)) {
      return c.json({ error: 'Invalid classification filter', code: 'INVALID_REQUEST' }, 400);
    }

    try {
      const page = await listAuthorizedAuditEvents(db, {
        user,
        callerExpectedEpoch,
        action: c.req.query('action')?.trim() || undefined,
        targetType: c.req.query('targetType')?.trim() || undefined,
        targetId: c.req.query('targetId')?.trim() || undefined,
        classification: rawClass || undefined,
        limit,
        cursor,
      });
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

  app.post('/v1/oltp/audit/viewer-token', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    const rawBody = (await c.req.json().catch(() => ({}))) as {
      targetType?: unknown;
      targetId?: unknown;
      ttlSeconds?: unknown;
    } | null;

    if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
      return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
    }

    const targetType =
      typeof rawBody.targetType === 'string' && rawBody.targetType.trim().length > 0
        ? rawBody.targetType.trim()
        : undefined;
    const targetId =
      typeof rawBody.targetId === 'string' && rawBody.targetId.trim().length > 0
        ? rawBody.targetId.trim()
        : undefined;
    const ttlSeconds =
      typeof rawBody.ttlSeconds === 'number' && Number.isFinite(rawBody.ttlSeconds)
        ? rawBody.ttlSeconds
        : undefined;

    try {
      const issued = await issueAuthorizedRetracedViewerToken(db, {
        user,
        callerExpectedEpoch,
        targetType,
        targetId,
        ttlSeconds,
        retracedPublisher,
        correlationId: c.get('correlationId'),
        boss,
        auditCapacityPolicy,
      });
      return c.json(issued, 201);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        throw err;
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 422 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/ops/health', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;

    try {
      const diagnostics = await withTenantTransaction(db, user.tenantId, async (tx) => {
        await authorizeAuditViewer(tx, user, callerExpectedEpoch);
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
        `.execute(tx);
        const row = roleRes.rows[0];
        return {
          status: 'ok' as const,
          profile: 'enterprise_oltp' as const,
          runtimeRole: row?.current_user ?? 'unknown',
          isSuperuser: Boolean(row?.rolsuper),
          bypassRls: Boolean(row?.rolbypassrls),
        };
      });
      return c.json(diagnostics);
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

  const recordNoteDenialAndRespond = async (
    c: {
      req: { header: (name: string) => string | undefined };
      get: (key: 'correlationId') => string;
      json: (data: unknown, status: 403) => Response;
    },
    user: { tenantId: string; id: string; email: string },
    denied: {
      action:
        | 'note.create.denied'
        | 'note.read.denied'
        | 'note.update.denied'
        | 'note.restore.denied'
        | 'note.delete.denied'
        | 'note.attachment_upload.denied'
        | 'note.attachment_read.denied';
      targetType: 'folder' | 'file';
      targetId: string;
      reason: string;
      message: string;
    }
  ) => {
    await withTenantTransaction(db, user.tenantId, (tx) =>
      recordAuditLog(tx, {
        tenantId: user.tenantId,
        operationId: crypto.randomUUID(),
        actorId: user.id,
        actorEmail: user.email,
        actorIp: c.req.header('x-forwarded-for') ?? undefined,
        action: denied.action,
        targetType: denied.targetType,
        targetId: denied.targetId,
        status: 'blocked',
        scopeSnapshot: {
          tenantId: user.tenantId,
          targetType: denied.targetType,
          targetId: denied.targetId,
          actorId: user.id,
          capturedAt: new Date().toISOString(),
        },
        correlationId: c.get('correlationId') ?? null,
        metadata: { reason: denied.reason },
      })
    );
    return c.json({ error: denied.message, code: 'FORBIDDEN' }, 403);
  };

  app.post('/v1/oltp/notes', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const rawText = await c.req.text();
    if (Buffer.byteLength(rawText, 'utf8') > MAX_NOTE_DOC_BYTES + 16_384) {
      return c.json({ error: 'Note request body too large', code: 'NOTE_TOO_LARGE' }, 413);
    }
    let body: {
      folderId?: unknown;
      name?: unknown;
      doc?: unknown;
      classification?: unknown;
      idempotencyKey?: unknown;
    } | null;
    try {
      body = JSON.parse(rawText) as {
        folderId?: unknown;
        name?: unknown;
        doc?: unknown;
        classification?: unknown;
        idempotencyKey?: unknown;
      } | null;
    } catch {
      body = null;
    }
    if (
      !body ||
      typeof body !== 'object' ||
      Array.isArray(body) ||
      typeof body.folderId !== 'string' ||
      !body.folderId.trim() ||
      typeof body.name !== 'string'
    ) {
      return c.json({ error: 'folderId and name are required', code: 'INVALID_REQUEST' }, 400);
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
    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() ||
      (typeof body.idempotencyKey === 'string' ? body.idempotencyKey.trim() : undefined);

    try {
      const outcome = await withTenantTransaction(db, user.tenantId, (tx) =>
        createFilesNote(
          tx,
          user,
          {
            folderId: body.folderId as string,
            name: body.name as string,
            doc: body.doc,
            classification,
            idempotencyKey,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in outcome) {
        return recordNoteDenialAndRespond(c, user, outcome.denied);
      }
      return c.json(outcome, outcome.replayed ? 200 : 201);
    } catch (err) {
      if (err instanceof NoteValidationError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 413 | 415 | 422 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/notes/:fileId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    try {
      const snapshot = await withTenantTransaction(db, user.tenantId, (tx) =>
        getFilesNote(tx, user, fileId)
      );
      if ('denied' in snapshot) {
        return recordNoteDenialAndRespond(c, user, snapshot.denied);
      }
      return c.json(snapshot);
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

  app.put('/v1/oltp/notes/:fileId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    const rawText = await c.req.text();
    if (Buffer.byteLength(rawText, 'utf8') > MAX_NOTE_DOC_BYTES + 16_384) {
      return c.json({ error: 'Note request body too large', code: 'NOTE_TOO_LARGE' }, 413);
    }
    let body: {
      doc?: unknown;
      expectedVersion?: unknown;
      comment?: unknown;
      idempotencyKey?: unknown;
    } | null;
    try {
      body = JSON.parse(rawText) as {
        doc?: unknown;
        expectedVersion?: unknown;
        comment?: unknown;
        idempotencyKey?: unknown;
      } | null;
    } catch {
      body = null;
    }
    if (!body || typeof body !== 'object' || Array.isArray(body) || body.doc === undefined) {
      return c.json({ error: 'doc payload is required', code: 'INVALID_REQUEST' }, 400);
    }
    let expectedVersion: number | undefined;
    if (body.expectedVersion !== undefined) {
      if (
        typeof body.expectedVersion !== 'number' ||
        !Number.isSafeInteger(body.expectedVersion) ||
        body.expectedVersion < 1
      ) {
        return c.json({ error: 'Invalid expectedVersion', code: 'INVALID_REQUEST' }, 400);
      }
      expectedVersion = body.expectedVersion;
    }
    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() ||
      (typeof body.idempotencyKey === 'string' ? body.idempotencyKey.trim() : undefined);

    try {
      const outcome = await withTenantTransaction(db, user.tenantId, (tx) =>
        saveFilesNote(
          tx,
          user,
          {
            fileId,
            doc: body.doc,
            expectedVersion,
            comment: typeof body.comment === 'string' ? body.comment : undefined,
            idempotencyKey,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in outcome) {
        return recordNoteDenialAndRespond(c, user, outcome.denied);
      }
      return c.json(outcome);
    } catch (err) {
      if (err instanceof NoteVersionConflictError) {
        return c.json(
          { error: err.message, code: err.code, ...err.details },
          409
        );
      }
      if (err instanceof NoteValidationError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 413 | 415 | 422 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/notes/:fileId/versions', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    try {
      const versions = await withTenantTransaction(db, user.tenantId, (tx) =>
        listNoteVersions(tx, user, fileId)
      );
      if ('denied' in versions) {
        return recordNoteDenialAndRespond(c, user, versions.denied);
      }
      return c.json({ versions });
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

  app.post('/v1/oltp/notes/:fileId/versions/:versionNum/restore', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    const targetVersionNum = Number.parseInt(c.req.param('versionNum'), 10);
    if (!Number.isSafeInteger(targetVersionNum) || targetVersionNum < 1) {
      return c.json({ error: 'Invalid version number', code: 'INVALID_REQUEST' }, 400);
    }
    const rawBody = (await c.req.json().catch(() => ({}))) as {
      expectedVersion?: unknown;
      idempotencyKey?: unknown;
    } | null;
    let expectedVersion: number | undefined;
    if (rawBody && rawBody.expectedVersion !== undefined) {
      if (
        typeof rawBody.expectedVersion !== 'number' ||
        !Number.isSafeInteger(rawBody.expectedVersion) ||
        rawBody.expectedVersion < 1
      ) {
        return c.json({ error: 'Invalid expectedVersion', code: 'INVALID_REQUEST' }, 400);
      }
      expectedVersion = rawBody.expectedVersion;
    }
    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() ||
      (rawBody && typeof rawBody.idempotencyKey === 'string'
        ? rawBody.idempotencyKey.trim()
        : undefined);

    try {
      const outcome = await withTenantTransaction(db, user.tenantId, (tx) =>
        restoreNoteVersion(
          tx,
          user,
          {
            fileId,
            targetVersionNum,
            expectedVersion,
            idempotencyKey,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in outcome) {
        return recordNoteDenialAndRespond(c, user, outcome.denied);
      }
      return c.json(outcome);
    } catch (err) {
      if (err instanceof NoteVersionConflictError) {
        return c.json(
          { error: err.message, code: err.code, ...err.details },
          409
        );
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 422 | 500
        );
      }
      throw err;
    }
  });

  app.delete('/v1/oltp/notes/:fileId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    try {
      const res = await withTenantTransaction(db, user.tenantId, (tx) =>
        softDeleteFilesNote(
          tx,
          user,
          {
            fileId,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in res) {
        return recordNoteDenialAndRespond(c, user, res.denied);
      }
      return c.json(res);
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

  app.post('/v1/oltp/notes/:fileId/attachments', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!noteAttachmentStore) {
      return c.json(
        {
          error: 'Note attachment storage is not configured',
          code: 'ATTACHMENT_STORE_UNCONFIGURED',
        },
        503
      );
    }
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    const contentType = c.req.header('content-type')?.toLowerCase() ?? '';
    let declaredMimeType = '';
    let fileName = c.req.header('x-file-name')?.trim() || 'image';
    let bytes: Uint8Array;

    if (contentType.startsWith('multipart/form-data')) {
      const form = await c.req.formData().catch(() => null);
      const uploaded = form?.get('file');
      if (!uploaded || typeof uploaded === 'string') {
        return c.json({ error: 'Multipart file field is required', code: 'INVALID_REQUEST' }, 400);
      }
      declaredMimeType = uploaded.type || '';
      fileName = uploaded.name || fileName;
      if (uploaded.size > MAX_ATTACHMENT_BYTES) {
        return c.json(
          { error: `Attachment exceeds ${MAX_ATTACHMENT_BYTES} bytes`, code: 'PAYLOAD_TOO_LARGE' },
          413
        );
      }
      bytes = new Uint8Array(await uploaded.arrayBuffer());
    } else {
      declaredMimeType = contentType;
      const buf = await c.req.arrayBuffer();
      if (buf.byteLength > MAX_ATTACHMENT_BYTES) {
        return c.json(
          { error: `Attachment exceeds ${MAX_ATTACHMENT_BYTES} bytes`, code: 'PAYLOAD_TOO_LARGE' },
          413
        );
      }
      bytes = new Uint8Array(buf);
    }

    try {
      const record = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const created = await registerNoteAttachment(
          tx,
          user,
          {
            fileId,
            fileName,
            declaredMimeType,
            bytes,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        );
        if ('denied' in created) {
          return created;
        }
        await noteAttachmentStore.putObject(created.objectKey, bytes, created.mimeType);
        return created;
      });
      if ('denied' in record) {
        return recordNoteDenialAndRespond(c, user, record.denied);
      }
      return c.json(record, 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 413 | 415 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/notes/:fileId/attachments/:attachmentId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!noteAttachmentStore) {
      return c.json(
        {
          error: 'Note attachment storage is not configured',
          code: 'ATTACHMENT_STORE_UNCONFIGURED',
        },
        503
      );
    }
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    const attachmentId = c.req.param('attachmentId');
    try {
      const record = await withTenantTransaction(db, user.tenantId, (tx) =>
        getAuthorizedNoteAttachment(tx, user, fileId, attachmentId)
      );
      if ('denied' in record) {
        return recordNoteDenialAndRespond(c, user, record.denied);
      }
      const stored = await noteAttachmentStore.getObject(record.objectKey);
      if (!stored) {
        return c.json({ error: 'Attachment payload missing', code: 'NOT_FOUND' }, 404);
      }
      return new Response(Buffer.from(stored.bytes), {
        status: 200,
        headers: {
          'Content-Type': stored.mimeType,
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': "default-src 'none'; sandbox",
          'Cache-Control': 'private, no-store',
        },
      });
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

  app.post('/v1/oltp/governance/rules', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const rawText = await c.req.text();
    if (Buffer.byteLength(rawText, 'utf8') > MAX_GOVERNANCE_RULE_BYTES + 4_096) {
      return c.json(
        {
          error: `Rule request body exceeds maximum size (${MAX_GOVERNANCE_RULE_BYTES} bytes)`,
          code: 'PAYLOAD_TOO_LARGE',
        },
        413
      );
    }
    let body: { rule?: unknown } | null = null;
    try {
      body = JSON.parse(rawText) as { rule?: unknown } | null;
    } catch {
      body = null;
    }
    if (!body || typeof body !== 'object' || Array.isArray(body) || body.rule === undefined) {
      return c.json({ error: 'rule payload is required', code: 'INVALID_REQUEST' }, 400);
    }
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        publishGovernanceRule(
          tx,
          user,
          {
            rule: body.rule,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in result) {
        return c.json({ error: result.message, code: result.code }, result.status);
      }
      return c.json(result, 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 413 | 422 | 500
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/governance/workflows', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const rawText = await c.req.text();
    if (Buffer.byteLength(rawText, 'utf8') > MAX_GOVERNANCE_WORKFLOW_BYTES + 8_192) {
      return c.json(
        {
          error: `Workflow request body exceeds maximum size (${MAX_GOVERNANCE_WORKFLOW_BYTES} bytes)`,
          code: 'PAYLOAD_TOO_LARGE',
        },
        413
      );
    }
    let body: Record<string, unknown> | null = null;
    try {
      body = JSON.parse(rawText) as Record<string, unknown> | null;
    } catch {
      body = null;
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'Invalid JSON body', code: 'INVALID_REQUEST' }, 400);
    }
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        publishGovernanceWorkflow(
          tx,
          user,
          {
            definitionId: body.definitionId,
            revision: body.revision,
            name: body.name,
            triggerEvent: body.triggerEvent,
            pinnedRuleId: body.pinnedRuleId,
            pinnedRuleRevision: body.pinnedRuleRevision,
            approvalPolicyId: body.approvalPolicyId,
            approvalPolicyRevision: body.approvalPolicyRevision,
            autoCommitWhenUnmatched: body.autoCommitWhenUnmatched,
            workflow: body.workflow,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in result) {
        return c.json({ error: result.message, code: result.code }, result.status);
      }
      return c.json(result, 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 413 | 422 | 500
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/governance/events', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body) {
      return c.json({ error: 'Invalid JSON body', code: 'INVALID_REQUEST' }, 400);
    }
    const idempotencyKey =
      c.req.header('idempotency-key') ??
      (typeof body.idempotencyKey === 'string' ? body.idempotencyKey : undefined);
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        triggerGovernanceEvent(
          tx,
          user,
          {
            idempotencyKey,
            triggerEvent: body.triggerEvent,
            targetFileId: body.targetFileId,
            purpose: body.purpose,
            actionPayload: body.actionPayload,
            eventFacts: body.eventFacts,
            definitionId: body.definitionId,
            definitionRevision: body.definitionRevision,
            approvalTtlSeconds: body.approvalTtlSeconds,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in result) {
        return c.json({ error: result.message, code: result.code }, result.status);
      }
      return c.json(result, result.replayed ? 200 : 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 422 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/governance/operations/:operationId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const operationId = c.req.param('operationId');
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        getGovernanceOperation(tx, user, operationId)
      );
      if ('denied' in result) {
        return c.json({ error: result.message, code: result.code }, result.status);
      }
      return c.json(result);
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

  app.post('/v1/oltp/governance/operations/:operationId/cancel', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const operationId = c.req.param('operationId');
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        cancelGovernanceOperation(
          tx,
          user,
          {
            operationId,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in result) {
        return c.json({ error: result.message, code: result.code }, result.status);
      }
      return c.json(result, 200);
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

  app.get('/v1/oltp/governance/approvals', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const rawStatus = c.req.query('status');
    const validStatuses = new Set<GovernanceApprovalStatus>([
      'pending',
      'approved',
      'rejected',
      'expired',
      'canceled',
    ]);
    let status: GovernanceApprovalStatus | undefined;
    if (rawStatus !== undefined && rawStatus !== '') {
      if (!validStatuses.has(rawStatus as GovernanceApprovalStatus)) {
        return c.json({ error: 'Invalid status filter', code: 'INVALID_REQUEST' }, 400);
      }
      status = rawStatus as GovernanceApprovalStatus;
    }
    const rawLimit = c.req.query('limit');
    const limit = rawLimit ? Number.parseInt(rawLimit, 10) : undefined;
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        listGovernanceApprovals(tx, user, {
          status,
          limit: limit && Number.isFinite(limit) ? limit : undefined,
        })
      );
      if ('denied' in result) {
        return c.json({ error: result.message, code: result.code }, result.status);
      }
      return c.json(result);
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

  app.post('/v1/oltp/governance/approvals/:requestId/decide', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const requestId = c.req.param('requestId');
    const body = (await c.req.json().catch(() => null)) as {
      decision?: unknown;
      reason?: unknown;
    } | null;
    if (!body || (body.decision !== 'approved' && body.decision !== 'rejected')) {
      return c.json(
        { error: 'decision must be "approved" or "rejected"', code: 'INVALID_REQUEST' },
        400
      );
    }
    const decision = body.decision;
    if (body.reason !== undefined && body.reason !== null && body.reason !== 'returned') {
      return c.json(
        { error: 'reason may only be "returned" when rejecting', code: 'INVALID_REQUEST' },
        400
      );
    }
    const reason = body.reason === 'returned' ? 'returned' : undefined;
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        decideGovernanceApproval(
          tx,
          user,
          {
            requestId,
            decision,
            reason,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in result) {
        return c.json({ error: result.message, code: result.code }, result.status);
      }
      if (result.expired) {
        return c.json(
          {
            error: 'Approval request expired before decision',
            code: 'APPROVAL_EXPIRED',
            ...result,
          },
          409
        );
      }
      return c.json(result, 200);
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

  app.post('/v1/oltp/files/:fileId/delivery-ticket', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!dataPlane) {
      return c.json(
        { error: 'Data plane gateway is not configured', code: 'DATA_PLANE_UNCONFIGURED' },
        503
      );
    }
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    const body = (await c.req.json().catch(() => ({}))) as {
      intent?: unknown;
      shareGrantId?: unknown;
      ttlSeconds?: unknown;
    } | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'Invalid JSON body', code: 'INVALID_REQUEST' }, 400);
    }
    const intent = body.intent === undefined ? 'preview' : body.intent;
    if (intent !== 'preview' && intent !== 'download') {
      return c.json(
        { error: 'intent must be "preview" or "download"', code: 'INVALID_REQUEST' },
        400
      );
    }
    const shareGrantId =
      typeof body.shareGrantId === 'string' && body.shareGrantId.trim().length > 0
        ? body.shareGrantId.trim()
        : undefined;
    const configuredTtlSeconds =
      dataPlane.ticketTtlSeconds ?? DEFAULT_DELIVERY_TICKET_TTL_SECONDS;
    const ttlSeconds =
      typeof body.ttlSeconds === 'number' && Number.isSafeInteger(body.ttlSeconds)
        ? Math.min(body.ttlSeconds, configuredTtlSeconds)
        : configuredTtlSeconds;

    try {
      const outcome = await withTenantTransaction(db, user.tenantId, (tx) =>
        issueDeliveryTicket(
          tx,
          user,
          {
            fileId,
            intent,
            shareGrantId,
            ttlSeconds,
            gatewayBaseUrl: dataPlane.gatewayBaseUrl,
            ticketSecret: dataPlane.ticketSecret,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in outcome) {
        return c.json({ error: outcome.message, code: outcome.code }, outcome.status);
      }
      return c.json(outcome, 201);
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

  app.get('/v1/oltp/sync/bootstrap', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!syncObjectStore) {
      return c.json(
        { error: 'Sync object store is not configured', code: 'SYNC_STORE_UNAVAILABLE' },
        503
      );
    }
    const user = c.get('authUser');
    const folderId = c.req.query('folderId')?.trim();
    const afterId = c.req.query('afterId')?.trim() || undefined;
    const limitRaw = c.req.query('limit')?.trim();
    if (!folderId) {
      return c.json({ error: 'folderId query parameter is required', code: 'INVALID_REQUEST' }, 400);
    }
    let limit: number | undefined;
    if (limitRaw !== undefined && limitRaw.length > 0) {
      if (!/^[1-9][0-9]*$/.test(limitRaw)) {
        return c.json({ error: 'limit must be a positive integer', code: 'INVALID_REQUEST' }, 400);
      }
      limit = Number.parseInt(limitRaw, 10);
    }
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        getSyncBootstrap(tx, user, { folderId, afterId, limit })
      );
      return c.json(result, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          {
            error: err.message,
            code: err.code,
            ...(err.status === 403 || err.status === 404
              ? { tenantId: user.tenantId, principalId: user.id }
              : {}),
          },
          err.status as 400 | 403 | 404 | 409 | 422 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/sync/delta', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!syncObjectStore) {
      return c.json(
        { error: 'Sync object store is not configured', code: 'SYNC_STORE_UNAVAILABLE' },
        503
      );
    }
    const user = c.get('authUser');
    const folderId = c.req.query('folderId')?.trim();
    const sinceSeqRaw = c.req.query('sinceSeq')?.trim() ?? '0';
    const limitRaw = c.req.query('limit')?.trim();
    const clientAuthzEpoch = c.req.query('authzEpoch')?.trim() || undefined;
    const clientTenantId = c.req.query('tenantId')?.trim() || undefined;
    const clientPrincipalId = c.req.query('principalId')?.trim() || undefined;
    if (!folderId) {
      return c.json({ error: 'folderId query parameter is required', code: 'INVALID_REQUEST' }, 400);
    }
    if (!/^[0-9]+$/.test(sinceSeqRaw)) {
      return c.json({ error: 'sinceSeq must be a non-negative integer', code: 'INVALID_REQUEST' }, 400);
    }
    const sinceSeq = Number.parseInt(sinceSeqRaw, 10);
    if (!Number.isSafeInteger(sinceSeq) || sinceSeq < 0) {
      return c.json({ error: 'sinceSeq out of range', code: 'INVALID_REQUEST' }, 400);
    }
    let limit: number | undefined;
    if (limitRaw !== undefined && limitRaw.length > 0) {
      if (!/^[1-9][0-9]*$/.test(limitRaw)) {
        return c.json({ error: 'limit must be a positive integer', code: 'INVALID_REQUEST' }, 400);
      }
      limit = Number.parseInt(limitRaw, 10);
    }
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        getSyncDelta(tx, user, {
          folderId,
          sinceSeq,
          clientAuthzEpoch,
          clientTenantId,
          clientPrincipalId,
          limit,
        })
      );
      return c.json(result, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          {
            error: err.message,
            code: err.code,
            ...(err.status === 403 || err.status === 404
              ? { tenantId: user.tenantId, principalId: user.id }
              : {}),
          },
          err.status as 400 | 403 | 404 | 409 | 422 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/sync/uploads/init', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!syncObjectStore) {
      return c.json(
        { error: 'Sync object store is not configured', code: 'SYNC_STORE_UNAVAILABLE' },
        503
      );
    }
    const user = c.get('authUser');
    const body = (await c.req.json().catch(() => null)) as {
      folderId?: unknown;
      relativePath?: unknown;
      mimeType?: unknown;
      expectedFileId?: unknown;
      expectedVersion?: unknown;
      expectedSha256?: unknown;
      totalSizeBytes?: unknown;
      chunkSizeBytes?: unknown;
      chunkCount?: unknown;
    } | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'Invalid JSON body', code: 'INVALID_REQUEST' }, 400);
    }
    if (
      typeof body.folderId !== 'string' ||
      typeof body.relativePath !== 'string' ||
      typeof body.expectedSha256 !== 'string' ||
      typeof body.totalSizeBytes !== 'number' ||
      typeof body.chunkSizeBytes !== 'number' ||
      typeof body.chunkCount !== 'number'
    ) {
      return c.json({ error: 'Missing or invalid required fields', code: 'INVALID_REQUEST' }, 400);
    }
    let expectedFileId: string | null | undefined;
    if (body.expectedFileId === null || body.expectedFileId === undefined) {
      expectedFileId = body.expectedFileId;
    } else if (typeof body.expectedFileId === 'string') {
      expectedFileId = body.expectedFileId;
    } else {
      return c.json({ error: 'expectedFileId must be a string or null', code: 'INVALID_REQUEST' }, 400);
    }
    let expectedVersion: string | null | undefined;
    if (body.expectedVersion === null || body.expectedVersion === undefined) {
      expectedVersion = body.expectedVersion;
    } else if (typeof body.expectedVersion === 'string') {
      expectedVersion = body.expectedVersion;
    } else {
      return c.json({ error: 'expectedVersion must be a string or null', code: 'INVALID_REQUEST' }, 400);
    }
    try {
      const { outcome, expiredSessionKeys } = await withTenantTransaction(
        db,
        user.tenantId,
        async (tx) => {
          const expired = await cleanupExpiredSyncUploadSessions(tx, user.tenantId);
          const initOutcome = await initSyncUpload(
            tx,
            user,
            {
              folderId: body.folderId as string,
              relativePath: body.relativePath as string,
              mimeType: typeof body.mimeType === 'string' ? body.mimeType : undefined,
              expectedFileId,
              expectedVersion,
              expectedSha256: body.expectedSha256 as string,
              totalSizeBytes: body.totalSizeBytes as number,
              chunkSizeBytes: body.chunkSizeBytes as number,
              chunkCount: body.chunkCount as number,
              correlationId: c.get('correlationId'),
              actorIp: c.req.header('x-forwarded-for') ?? undefined,
              auditCapacityPolicy,
            },
            boss
          );
          return { outcome: initOutcome, expiredSessionKeys: expired };
        }
      );
      for (const expiredKey of expiredSessionKeys) {
        await syncObjectStore.deleteSessionChunks(expiredKey).catch(() => undefined);
      }
      if (outcome.status === 'conflict') {
        return c.json(outcome, 409);
      }
      if (outcome.status === 'already_synced') {
        return c.json(outcome, 200);
      }
      return c.json(outcome, 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 422 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.put('/v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!syncObjectStore) {
      return c.json(
        { error: 'Sync object store is not configured', code: 'SYNC_STORE_UNAVAILABLE' },
        503
      );
    }
    const user = c.get('authUser');
    const sessionId = c.req.param('sessionId');
    const chunkIndexRaw = c.req.param('chunkIndex');
    if (!/^[0-9]+$/.test(chunkIndexRaw)) {
      return c.json({ error: 'chunkIndex must be a non-negative integer', code: 'INVALID_REQUEST' }, 400);
    }
    const chunkIndex = Number.parseInt(chunkIndexRaw, 10);
    if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0) {
      return c.json({ error: 'chunkIndex out of range', code: 'INVALID_REQUEST' }, 400);
    }
    const chunkSha256 = c.req.header('x-chunk-sha256')?.trim();
    if (!chunkSha256) {
      return c.json({ error: 'x-chunk-sha256 header is required', code: 'INVALID_REQUEST' }, 400);
    }
    const contentLengthRaw = c.req.header('content-length');
    if (contentLengthRaw !== undefined) {
      const contentLength = Number.parseInt(contentLengthRaw, 10);
      if (Number.isFinite(contentLength) && contentLength > MAX_SYNC_CHUNK_BYTES) {
        return c.json(
          { error: `Chunk exceeds max size ${MAX_SYNC_CHUNK_BYTES}`, code: 'PAYLOAD_TOO_LARGE' },
          413
        );
      }
    }

    let bytes: Uint8Array;
    const reader = c.req.raw.body?.getReader();
    if (!reader) {
      bytes = new Uint8Array(0);
    } else {
      const parts: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          total += value.byteLength;
          if (total > MAX_SYNC_CHUNK_BYTES) {
            await reader.cancel().catch(() => undefined);
            return c.json(
              { error: `Chunk exceeds max size ${MAX_SYNC_CHUNK_BYTES}`, code: 'PAYLOAD_TOO_LARGE' },
              413
            );
          }
          parts.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const part of parts) {
        merged.set(part, offset);
        offset += part.byteLength;
      }
      bytes = merged;
    }

    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        uploadSyncChunk(tx, user, syncObjectStore, {
          sessionId,
          chunkIndex,
          bytes,
          chunkSha256,
        })
      );
      return c.json(result, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        if (err.code === 'UPLOAD_SESSION_EXPIRED') {
          const reclaimed = await withTenantTransaction(db, user.tenantId, (tx) =>
            cleanupExpiredSyncUploadSessions(tx, user.tenantId)
          ).catch(() => [] as string[]);
          for (const key of reclaimed) {
            await syncObjectStore.deleteSessionChunks(key).catch(() => undefined);
          }
        }
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 422 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/sync/uploads/:sessionId/commit', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!syncObjectStore) {
      return c.json(
        { error: 'Sync object store is not configured', code: 'SYNC_STORE_UNAVAILABLE' },
        503
      );
    }
    const user = c.get('authUser');
    const sessionId = c.req.param('sessionId');
    let writtenObjectKey: string | undefined;
    try {
      const { result, cleanupSessionKey, writtenObjectKey: savedKey } =
        await withTenantTransaction(db, user.tenantId, async (tx) => {
          const out = await commitSyncUpload(tx, user, syncObjectStore, boss, {
            sessionId,
            correlationId: c.get('correlationId'),
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            auditCapacityPolicy,
          });
          writtenObjectKey = out.writtenObjectKey;
          return out;
        });
      void savedKey;
      if (cleanupSessionKey) {
        await syncObjectStore.deleteSessionChunks(cleanupSessionKey).catch(() => undefined);
      }
      if (result.status === 'conflict') {
        return c.json(result, 409);
      }
      return c.json(result, 200);
    } catch (err) {
      if (writtenObjectKey) {
        await syncObjectStore.deleteObject(writtenObjectKey).catch(() => undefined);
      }
      if (err instanceof OltpDomainError) {
        if (err.code === 'UPLOAD_SESSION_EXPIRED') {
          const reclaimed = await withTenantTransaction(db, user.tenantId, (tx) =>
            cleanupExpiredSyncUploadSessions(tx, user.tenantId)
          ).catch(() => [] as string[]);
          for (const key of reclaimed) {
            await syncObjectStore.deleteSessionChunks(key).catch(() => undefined);
          }
        }
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 422 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/sync/files/:fileId/chunks', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!syncObjectStore) {
      return c.json(
        { error: 'Sync object store is not configured', code: 'SYNC_STORE_UNAVAILABLE' },
        503
      );
    }
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    const offsetRaw = c.req.query('offset');
    const lengthRaw = c.req.query('length');
    const expectedVersion =
      c.req.query('expectedVersion')?.trim() || c.req.query('version')?.trim() || undefined;
    if (offsetRaw === undefined || !/^[0-9]+$/.test(offsetRaw)) {
      return c.json({ error: 'offset must be a non-negative integer', code: 'INVALID_REQUEST' }, 400);
    }
    if (lengthRaw === undefined || !/^[0-9]+$/.test(lengthRaw)) {
      return c.json({ error: 'length must be a non-negative integer', code: 'INVALID_REQUEST' }, 400);
    }
    const offset = Number.parseInt(offsetRaw, 10);
    const length = Number.parseInt(lengthRaw, 10);
    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length)) {
      return c.json({ error: 'offset/length out of range', code: 'INVALID_REQUEST' }, 400);
    }
    try {
      const chunk = await withTenantTransaction(db, user.tenantId, (tx) =>
        downloadSyncChunk(
          tx,
          user,
          syncObjectStore,
          {
            fileId,
            expectedVersion,
            offset,
            length,
            contentInspector: syncContentInspector,
            correlationId: c.get('correlationId'),
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            auditCapacityPolicy,
          },
          boss
        )
      );
      return new Response(Buffer.from(chunk.bytes), {
        status: 200,
        headers: {
          'Content-Type': chunk.mimeType || 'application/octet-stream',
          'X-Content-Type-Options': 'nosniff',
          'Cache-Control': 'private, no-store',
          'X-Files-Total-Size': String(chunk.totalSizeBytes),
          'X-Files-Version': chunk.fileVersion,
          'X-Files-Sha256': chunk.fileSha256,
          'X-Chunk-Sha256': chunk.chunkSha256,
        },
      });
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 422 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/files/:fileId/ai-classify', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    const body = (await c.req.json().catch(() => null)) as {
      operationId?: unknown;
      excerpt?: unknown;
      preferredRouteId?: unknown;
    } | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'Invalid JSON body', code: 'INVALID_REQUEST' }, 400);
    }
    const operationId =
      typeof body.operationId === 'string' && body.operationId.trim().length > 0
        ? body.operationId.trim()
        : crypto.randomUUID();
    if (body.excerpt !== undefined && body.excerpt !== null && typeof body.excerpt !== 'string') {
      return c.json({ error: 'excerpt must be a string or null', code: 'INVALID_REQUEST' }, 400);
    }
    if (
      body.preferredRouteId !== undefined &&
      body.preferredRouteId !== null &&
      typeof body.preferredRouteId !== 'string'
    ) {
      return c.json(
        { error: 'preferredRouteId must be a string', code: 'INVALID_REQUEST' },
        400
      );
    }

    try {
      const suggestion = await classifyFileWithAiGuard(
        db,
        user,
        {
          fileId,
          operationId,
          excerpt: typeof body.excerpt === 'string' ? body.excerpt : null,
          preferredRouteId:
            typeof body.preferredRouteId === 'string' ? body.preferredRouteId : undefined,
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, aiRuntime, auditCapacityPolicy }
      );
      return c.json(suggestion, suggestion.replayed ? 200 : 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 429 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/ai/suggestions/:suggestionId/decide', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const suggestionId = c.req.param('suggestionId');
    const body = (await c.req.json().catch(() => null)) as { decision?: unknown } | null;
    if (!body || (body.decision !== 'accept' && body.decision !== 'reject')) {
      return c.json(
        { error: 'decision must be "accept" or "reject"', code: 'INVALID_REQUEST' },
        400
      );
    }
    try {
      const result = await decideAiClassificationSuggestion(
        db,
        user,
        {
          suggestionId,
          decision: body.decision,
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(result, 200);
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

  app.patch('/v1/oltp/files/:fileId/classification', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    const body = (await c.req.json().catch(() => null)) as {
      classification?: unknown;
      expectedVersion?: unknown;
    } | null;
    if (
      !body ||
      typeof body.classification !== 'string' ||
      !VALID_CLASSIFICATIONS.has(body.classification as ClassificationLabel)
    ) {
      return c.json(
        {
          error: 'classification must be unset, public, internal, or confidential',
          code: 'INVALID_REQUEST',
        },
        400
      );
    }
    const expectedVersion =
      typeof body.expectedVersion === 'string' && body.expectedVersion.trim().length > 0
        ? body.expectedVersion.trim()
        : undefined;
    try {
      const updated = await manualClassifyFile(
        db,
        user,
        {
          fileId,
          classification: body.classification as ClassificationLabel,
          expectedVersion,
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(updated, 200);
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

  app.get('/v1/oltp/audit/backlog', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;

    try {
      const stats = await getAuthorizedAuditBacklog(db, {
        user,
        callerExpectedEpoch,
        capacityPolicy: auditCapacityPolicy,
      });
      return c.json(stats);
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

  return app;
}
