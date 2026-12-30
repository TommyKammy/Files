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
  extractApiTokenFromAuthHeader,
  isApiTokenBearerAttempt,
  parseStoredApiTokenScopes,
  resolveApiTokenRouteRequirement,
  tokenHasAnyScope,
} from './domain/api-tokens.js';
import {
  authenticateApiToken,
  createApiTokenIdempotent,
  getApiToken,
  listApiTokens,
  listFileVersions,
  recordApiTokenAccessDenied,
  recordApiTokenAccessDeniedStrict,
  revokeApiToken,
  rotateApiToken,
  verifyApiTokenLiveInTx,
} from './repositories/api-token-repository.js';
import {
  issueDeliveryTicket,
  reauthorizeDelivery,
} from './repositories/delivery-repository.js';
import { getUploadOperation, cleanupExpiredUploadOperations } from './repositories/upload-operation-repository.js';
import {
  AuditCapacityExceededError,
  type OutboxCapacityPolicy,
} from './observability/audit-types.js';
import type { OltpTelemetry } from './observability/otel.js';
import {
  StartupConfigurationError,
  resolveRuntimeEnvironment,
} from './security/startup-guards.js';
import type { RetracedPublisher } from './observability/retraced-publisher.js';
import {
  normalizeHttpRoute,
  resolveSafeCorrelationId,
} from './observability/telemetry-sanitizer.js';
import {
  enqueueOutboxEvent,
  recordAuditLog,
  recordAuthorizationDeniedAudit,
  type AuditScopeSnapshot,
} from './outbox/outbox-service.js';
import {
  emitSecurityOperationalLog,
  extractRequestTargetContext,
  extractValidatedTargetIds,
  resolveRouteDenialOperation,
  sanitizeDenialReasonCode,
  validateTargetId,
  type Hidden404DenialMetadata,
  type RequestTargetContext,
  type SecurityOperationalLogSink,
} from './security/denial-audit.js';
import { resolveHidden404AuthzDenial } from './repositories/denial-audit-repository.js';
import {
  readBoundedJsonForDenialAudit,
  resolveMatchedRoutePath,
  TIMELINE_COMMENT_CREATE_OLTP_KEYS,
  TIMELINE_PLAIN_BODY_KEYS,
  validateRequestAgainstContract,
} from './security/request-contracts.js';
import {
  parseOptionalExpectedTargetVersion,
  parseOptionalExpectedVersion,
  parseOptionalExpectedVersionFromQueryOrBody,
  parseOptionalExpectedVersionString,
  parseOptionalExpectedVersionStringFromQueryOrBody,
  parseOptionalNonNegativeExpectedVersion,
} from './security/concurrency-contracts.js';
import {
  authorizeAuditViewer,
  decodeAuditCursor,
  getAuthorizedAuditBacklog,
  issueAuthorizedRetracedViewerToken,
  listAuthorizedAuditEvents,
} from './repositories/audit-repository.js';
import {
  decodeKeysetCursor,
  hasConfiguredCursorSigningSecret,
  listAndSearchAuthorizedFiles,
  listAuthorizedFolders,
  readDbClockTimestampInTx,
  resolveAuthzAndGovernanceEpochs,
  resolveAuthzEpoch,
  resolveTargetAccess,
  StaleCursorError,
  type DirectorySortBy,
  type DirectorySortDir,
  type OltpAuthUser,
} from './repositories/authorization-repository.js';
import {
  buildCreateFolderPayloadHash,
  buildMoveFolderPayloadHash,
  createFolder,
  lockTenantFolderHierarchy,
  lookupIdempotentOperation,
  lockMoveFoldersInTx,
  moveFolderSubtree,
  OltpDomainError,
  type CreateFolderResult,
  type MoveFolderResult,
} from './repositories/folder-repository.js';
import { revokeFileShareGrantById } from './repositories/permission-repository.js';
import {
  parseOptionalIdempotencyKeyFromHeader,
  parseOptionalIdempotencyKeyFromHeaderOrBody,
} from './security/idempotency.js';
import {
  isExternalShareExpiryMode,
  parseExternalShareMaxExpiryDays,
  parseOptionalShareExpiresAt,
} from './domain/external-share-expiry.js';
import {
  enforceDlpRuleRead,
  enforceDlpRuleUpdate,
  enforceFileGovernanceRead,
  enforceTenantPolicyRead,
  enforceTenantPolicyUpdate,
  getExternalShareExpiryPolicy,
  GovernanceExpectedVersionRequiredError,
  GovernanceVersionConflictError,
  previewExternalShareExpiryPolicyChange,
  updateExternalShareExpiryPolicy,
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
import { parseStrictRfc3339 } from './mcp/protocol.js';
import type { GovernanceApprovalStatus, LegalHoldStatus } from './db/types.js';
import {
  drainStorageBlobDeletions,
  getTenantStorageStatsInTx,
  isCasBlobCommittedInDb,
  listAuthorizedDuplicateFilesInTx,
  purgeTrashedFileInTx,
  reconcileTenantStorageStatsInTx,
  runTenantCasGcCycle,
} from './repositories/cas-repository.js';
import {
  createLegalHoldWithIdempotencyInTx,
  createRetentionPolicyWithIdempotencyInTx,
  deleteRetentionPolicyInTx,
  listLegalHoldsInTx,
  listRetentionPoliciesInTx,
  releaseLegalHoldInTx,
  updateRetentionPolicyInTx,
} from './repositories/legal-hold-repository.js';
import {
  createFilesNote,
  getAuthorizedNoteAttachment,
  getFilesNote,
  listNoteVersions,
  NoteVersionConflictError,
  restoreNoteVersion,
  saveFilesNote,
  softDeleteFilesNote,
  uploadNoteAttachmentWithStore,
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
  DEFAULT_SESSION_TTL_SECONDS,
  LOCAL_DEV_OIDC_STATE_COOKIE,
  LOCAL_DEV_SESSION_COOKIE,
  OIDC_STATE_COOKIE,
  OIDC_STATE_TTL_MS,
  SESSION_COOKIE,
  decryptCookiePayload,
  encryptCookiePayload,
  fetchBoundedIdpJson,
  fetchOidcDiscovery,
  generateRandomToken,
  getOidcStateCookieName,
  getSessionCookieName,
  isOidcProviderAllowedForTenant,
  parseCookieValue,
  sanitizeReturnTo,
  sha256Base64Url,
  shouldUseSecureHostCookie,
  timingSafeEqualStrings,
  validateOidcConfig,
  verifyCsrfOrigin,
  verifyOidcIdToken,
  type OidcConfig,
  type OidcStatePayload,
} from './domain/oidc.js';
import {
  SCIM_CONTENT_TYPE,
  normalizeScimGroupPayload,
  normalizeScimUserPayload,
  parseScimGroupPatch,
  parseScimPagination,
  parseScimUserPatch,
  scimErrorBody,
  scimListResponse,
  scimServiceProviderConfig,
  toScimGroupResource,
  toScimUserResource,
} from './domain/scim.js';
import {
  authenticateSessionToken,
  recordOidcFailureAudit,
  revokeSessionByToken,
  syncOidcUserAndCreateSession,
  tenantExists,
} from './repositories/auth-session-repository.js';
import {
  authenticateScimBearerToken,
  createScimTokenIdempotent,
  listScimTokens,
  revokeScimToken,
  rotateScimToken,
  scimCreateGroup,
  scimCreateUser,
  scimDeleteGroup,
  scimDeleteUser,
  scimGetGroup,
  scimGetUser,
  scimListGroups,
  scimListUsers,
  scimPatchGroup,
  scimUpdateUser,
  type ScimAuthContext,
} from './repositories/scim-repository.js';
import {
  classifyFileWithAiGuard,
  decideAiClassificationSuggestion,
  manualClassifyFile,
} from './repositories/ai-governance-repository.js';
import {
  cancelQueuedAiJobsForFolder,
  deleteFolderAiPolicy,
  dispatchAiClassificationJobQueue,
  getFileClassificationStatus,
  getFolderAiPolicyView,
  listFolderAiPolicies,
  upsertFolderAiPolicy,
  type AiClassifyQueuePayload,
} from './repositories/folder-ai-policy-repository.js';
import {
  backfillVersionRetentions,
  executeBulkOrFolderPurge,
  getPurgeJob,
  getFileVersionMetadata,
  getRetentionGuarantees,
  listFileVersionsWithRetention,
  previewFileVersionRestore,
  previewTrashRestore,
  pruneOldFileVersions,
  restoreFileVersion,
  restoreFromTrash,
  runScheduledTrashPurgeCycle,
  resolveSyntheticAllowedTenantIds,
  verifyAndAuditMcpDelivery,
} from './repositories/version-retention-repository.js';
import { normalizeRequestedClassification } from './domain/upload-operations.js';
import {
  registerWebBffRoutes,
  toWebAuthUser,
} from './web-bff-routes.js';
import type { SyncObjectStore } from './repositories/sync-object-store.js';
import {
  cleanupExpiredSyncUploadSessions,
  commitSyncUpload,
  downloadSyncChunk,
  getSyncBootstrap,
  getSyncDelta,
  initSyncUpload,
  MAX_SYNC_CHUNK_BYTES,
  UploadClassificationRejectedError,
  uploadSyncChunk,
  type SyncContentInspector,
} from './repositories/sync-repository.js';

const TRASH_CAPABILITIES = new Set(['trash.restore', 'trash.purge']);

async function parseOptionalJsonObject(
  req: Request
): Promise<{ ok: true; body: Record<string, unknown> } | { ok: false }> {
  const text = await req.text();
  if (!text.trim()) {
    return { ok: true, body: {} };
  }
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false };
    }
    return { ok: true, body: parsed as Record<string, unknown> };
  } catch {
    return { ok: false };
  }
}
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
    deleteObject?: (objectKey: string) => Promise<void>;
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
  oidc?: OidcConfig;
  /**
   * Local-dev-only quick login routes (`/auth/dev-accounts`, `/auth/dev-login`).
   * Disabled by default; additionally requires `oidc.allowInsecureLocalCookies` +
   * loopback request URL + `devAuthTenantId`.
   */
  allowDevAuth?: boolean;
  devAuthTenantId?: string;
  /**
   * Optional structured sink for unattributable authentication/CSRF rejection
   * operational logs (e.g. external monitoring / Zabbix shippers or tests).
   */
  onSecurityOperationalLog?: SecurityOperationalLogSink;
  /**
   * Host-owned allow-list of synthetic tenants permitted for read-only MCP delivery.
   * Default empty (deny all) unless explicitly passed or configured via `OLTP_MCP_SYNTHETIC_TENANT_IDS`.
   */
  mcpSyntheticAllowedTenantIds?: readonly string[];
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
  const runtimeEnv = resolveRuntimeEnvironment(process.env);
  if (options.allowTestHeaderAuth && runtimeEnv !== 'test') {
    throw new StartupConfigurationError(
      'Refusing createOltpApp with allowTestHeaderAuth outside integration test environment (NODE_ENV=test)',
      ['allowTestHeaderAuth']
    );
  }
  if (options.allowDevAuth && runtimeEnv === 'production') {
    throw new StartupConfigurationError(
      'Refusing createOltpApp with allowDevAuth in production (or unset NODE_ENV)',
      ['ALLOW_DEV_AUTH']
    );
  }
  const app = new Hono<{
    Variables: {
      authUser: OltpAuthUser;
      correlationId: string;
      denialAuditRecorded?: boolean;
      matchedRouteTemplate?: string;
      requestTargetIds?: string[];
      requestTargetContext?: RequestTargetContext;
      hidden404Denial?: Hidden404DenialMetadata;
    };
  }>();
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
  const oidc = options.oidc ? validateOidcConfig(options.oidc) : undefined;
  const oidcFetch = oidc?.fetch ?? globalThis.fetch;

  const formatCookie = (
    name: string,
    value: string,
    opts: { maxAge: number; secure: boolean }
  ): string => {
    const parts = [
      `${name}=${encodeURIComponent(value)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${Math.max(0, Math.floor(opts.maxAge))}`,
    ];
    if (opts.secure) {
      parts.push('Secure');
    }
    return parts.join('; ');
  };

  const readSessionCookie = (c: { req: { header: (k: string) => string | undefined; url: string } }): string | undefined => {
    const cookieHeader = c.req.header('cookie');
    const hostVal = parseCookieValue(cookieHeader, SESSION_COOKIE);
    if (hostVal) return hostVal;
    if (!shouldUseSecureHostCookie(c.req.url, oidc?.allowInsecureLocalCookies)) {
      return parseCookieValue(cookieHeader, LOCAL_DEV_SESSION_COOKIE);
    }
    return undefined;
  };

  const appendClearCookieHeaders = (headers: Headers, names: string[], reqUrl: string): void => {
    const allowInsecure = Boolean(oidc?.allowInsecureLocalCookies);
    for (const name of names) {
      const secure = name.startsWith('__Host-') || shouldUseSecureHostCookie(reqUrl, allowInsecure);
      headers.append('Set-Cookie', formatCookie(name, '', { maxAge: 0, secure }));
    }
  };

  const scimJson = (payload: unknown, status = 200): Response =>
    new Response(JSON.stringify(payload), {
      status,
      headers: {
        'Content-Type': SCIM_CONTENT_TYPE,
        'Cache-Control': 'private, no-store',
      },
    });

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
      const statusCode = c.res?.status ?? 200;
      const isTrackedNamespace =
        (c.req.path.startsWith('/api/') || c.req.path.startsWith('/v1/oltp/')) &&
        !c.req.path.startsWith('/v1/oltp/internal/');
      const activeUser = c.get('authUser');
      if (
        isTrackedNamespace &&
        activeUser &&
        activeUser.status === 'active' &&
        !c.get('denialAuditRecorded') &&
        (statusCode === 403 || statusCode === 404)
      ) {
        const effectiveRouteTemplate =
          c.get('matchedRouteTemplate') ?? resolveMatchedRoutePath(c) ?? routeTemplate;
        const denialOp = resolveRouteDenialOperation(c.req.method, effectiveRouteTemplate);
        const actorIp = c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null;
        if (statusCode === 403) {
          const errPayload = (await c.res
            .clone()
            .json()
            .catch(() => null)) as { code?: unknown } | null;
          const reasonCode =
            typeof errPayload?.code === 'string' && errPayload.code.trim()
              ? errPayload.code.trim()
              : 'FORBIDDEN';
          const targetIds =
            c.get('requestTargetIds') ??
            extractValidatedTargetIds({
              params: c.req.param(),
              url: c.req.url,
              routeTemplate: effectiveRouteTemplate,
            });
          try {
            await recordAuthorizationDeniedAudit(db, {
              tenantId: activeUser.tenantId,
              actorId: activeUser.id,
              actorEmail: activeUser.email,
              actorIp,
              action: denialOp.action,
              operationKind: denialOp.operationKind,
              targetType: denialOp.targetType,
              targetIds,
              reason: reasonCode,
              routeTemplate: effectiveRouteTemplate,
              correlationId,
            });
          } catch {
            emitSecurityOperationalLog(
              {
                event: 'security.denial_audit_failed',
                routeTemplate: effectiveRouteTemplate,
                method: c.req.method,
                reasonCode,
                correlationId,
              },
              options.onSecurityOperationalLog
            );
          }
        } else if (statusCode === 404 && denialOp.hidden404Kind) {
          const ctx =
            c.get('requestTargetContext') ??
            extractRequestTargetContext({
              params: c.req.param(),
              url: c.req.url,
              routeTemplate: effectiveRouteTemplate,
            }).context;
          try {
            const hidden =
              c.get('hidden404Denial') ??
              (await resolveHidden404AuthzDenial(db, activeUser, {
                kind: denialOp.hidden404Kind,
                method: c.req.method,
                routeTemplate: effectiveRouteTemplate,
                context: ctx,
              }));
            if (hidden) {
              const mergedHiddenTargetIds = [
                ...new Set([
                  ...hidden.targetIds,
                  ...(c.get('requestTargetIds') ?? []),
                ]),
              ];
              await recordAuthorizationDeniedAudit(db, {
                tenantId: activeUser.tenantId,
                actorId: activeUser.id,
                actorEmail: activeUser.email,
                actorIp,
                action: denialOp.action,
                operationKind: denialOp.operationKind,
                targetType: hidden.targetType,
                targetId: hidden.targetId,
                targetIds: mergedHiddenTargetIds,
                reason: hidden.reason,
                routeTemplate: effectiveRouteTemplate,
                correlationId,
              });
            }
          } catch {
            emitSecurityOperationalLog(
              {
                event: 'security.denial_audit_failed',
                routeTemplate: effectiveRouteTemplate,
                method: c.req.method,
                reasonCode: 'hidden_404_check_failed',
                correlationId,
              },
              options.onSecurityOperationalLog
            );
          }
        }
      }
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
      emitSecurityOperationalLog(
        {
          event: 'security.auth_credential_rejected',
          routeTemplate: '/v1/oltp/internal/delivery/reauthorize',
          method: c.req.method,
          credentialKind: 'internal_bearer',
          reasonCode: 'INVALID_INTERNAL_TOKEN',
          correlationId: c.get('correlationId'),
        },
        options.onSecurityOperationalLog
      );
      return c.json({ error: 'Invalid internal bearer token', code: 'UNAUTHORIZED' }, 401);
    }
    const invalidInternal = await validateRequestAgainstContract(c);
    if (invalidInternal) return invalidInternal;
    const body = (await c.req.json().catch(() => null)) as {
      ticketJti?: unknown;
      tenantId?: unknown;
      actorId?: unknown;
      fileId?: unknown;
      fileVersion?: unknown;
      authzEpoch?: unknown;
      intent?: unknown;
      shareGrantId?: unknown;
      apiTokenId?: unknown;
      pinnedVersionId?: unknown;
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

    if (
      body.pinnedVersionId !== undefined &&
      body.pinnedVersionId !== null &&
      (typeof body.pinnedVersionId !== 'string' || body.pinnedVersionId.trim().length === 0)
    ) {
      return c.json({ error: 'Invalid pinnedVersionId', code: 'INVALID_REQUEST' }, 400);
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
          apiTokenId:
            typeof body.apiTokenId === 'string' && body.apiTokenId.trim().length > 0
              ? body.apiTokenId.trim()
              : null,
          pinnedVersionId:
            typeof body.pinnedVersionId === 'string'
              ? body.pinnedVersionId.trim()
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

  // -------------------------------------------------------------------------
  // OIDC Authorization Code + PKCE S256 & Session Cookie Routes
  // -------------------------------------------------------------------------
  const recordOidcFailureSafe = async (params: {
    tenantId?: string | null;
    tenantVerified?: boolean;
    routeTemplate: '/auth/login' | '/auth/callback';
    action:
      | 'auth.oidc_state_failed'
      | 'auth.oidc_idp_error'
      | 'auth.oidc_provider_blocked'
      | 'auth.oidc_discovery_failed'
      | 'auth.token_exchange_failed'
      | 'auth.id_token_missing'
      | 'auth.oidc_verification_failed';
    targetId: string;
    ipAddress: string | null;
    correlationId: string;
    reasonCode?: string;
    metadata: Record<string, unknown>;
  }): Promise<void> => {
    const safeTargetId = validateTargetId(params.targetId) ?? 'unknown';
    const safeReasonCode = sanitizeDenialReasonCode(
      params.reasonCode ?? params.metadata.reason ?? params.metadata.code ?? params.action,
      'AUTH_FAILED'
    );
    const targetTenant = params.tenantId?.trim() ?? '';
    if (targetTenant) {
      try {
        const exists = params.tenantVerified ? true : await tenantExists(db, targetTenant);
        if (exists) {
          await recordOidcFailureAudit(
            db,
            {
              tenantId: targetTenant,
              action: params.action,
              targetId: safeTargetId,
              ipAddress: params.ipAddress,
              correlationId: params.correlationId,
              metadata: params.metadata,
            },
            { boss, auditCapacityPolicy }
          );
          return;
        }
      } catch (err) {
        if (err instanceof AuditCapacityExceededError) {
          throw err;
        }
        // Fall back to structured operational log when tenant cannot be verified/written.
      }
    }
    emitSecurityOperationalLog(
      {
        event: 'security.auth_login_failed',
        routeTemplate: params.routeTemplate,
        method: 'GET',
        credentialKind: 'oidc',
        reasonCode: safeReasonCode,
        correlationId: params.correlationId,
      },
      options.onSecurityOperationalLog
    );
  };

  app.get('/auth/login', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!oidc || oidc.providers.length === 0) {
      return c.json({ error: 'OIDC is not configured', code: 'OIDC_UNCONFIGURED' }, 503);
    }
    const ipAddress = c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null;
    const correlationId = c.get('correlationId');
    const rawTenant = c.req.query('tenant');
    const requestedTenant =
      rawTenant === undefined ? (oidc.defaultTenantId ?? '').trim() : rawTenant.trim();
    const requestedIdp = c.req.query('idp')?.trim();
    const provider = requestedIdp
      ? oidc.providers.find((p) => p.id === requestedIdp || p.provider === requestedIdp)
      : oidc.providers[0];
    if (!provider) {
      await recordOidcFailureSafe({
        tenantId: requestedTenant,
        routeTemplate: '/auth/login',
        action: 'auth.oidc_provider_blocked',
        targetId: requestedIdp ?? 'provider_not_found',
        ipAddress,
        correlationId,
        reasonCode: 'OIDC_PROVIDER_NOT_FOUND',
        metadata: { reason: 'OIDC_PROVIDER_NOT_FOUND' },
      });
      return c.json({ error: 'Requested OIDC provider is not configured', code: 'OIDC_PROVIDER_NOT_FOUND' }, 400);
    }
    const tenantId = requestedTenant;
    if (!tenantId || !isOidcProviderAllowedForTenant(provider, tenantId, oidc.defaultTenantId)) {
      await recordOidcFailureSafe({
        tenantId,
        routeTemplate: '/auth/login',
        action: 'auth.oidc_provider_blocked',
        targetId: provider.id,
        ipAddress,
        correlationId,
        reasonCode: 'OIDC_TENANT_NOT_ALLOWED',
        metadata: { reason: 'OIDC_TENANT_NOT_ALLOWED', provider: provider.provider },
      });
      return c.json(
        { error: 'OIDC provider is not permitted for the requested tenant', code: 'OIDC_TENANT_NOT_ALLOWED' },
        403
      );
    }
    if (!(await tenantExists(db, tenantId))) {
      await recordOidcFailureSafe({
        tenantId: null,
        routeTemplate: '/auth/login',
        action: 'auth.oidc_provider_blocked',
        targetId: 'unknown_tenant',
        ipAddress,
        correlationId,
        reasonCode: 'UNKNOWN_TENANT',
        metadata: { reason: 'UNKNOWN_TENANT' },
      });
      return c.json({ error: 'Unknown tenant', code: 'UNKNOWN_TENANT' }, 400);
    }

    let discovery;
    try {
      discovery = await fetchOidcDiscovery(provider, oidcFetch);
    } catch {
      await recordOidcFailureSafe({
        tenantId,
        tenantVerified: true,
        routeTemplate: '/auth/login',
        action: 'auth.oidc_discovery_failed',
        targetId: provider.id,
        ipAddress,
        correlationId,
        reasonCode: 'OIDC_DISCOVERY_ERROR',
        metadata: { reason: 'OIDC_DISCOVERY_ERROR', provider: provider.provider },
      });
      return c.json({ error: 'Failed to load OIDC discovery document', code: 'OIDC_DISCOVERY_ERROR' }, 502);
    }
    if (!discovery.authorization_endpoint) {
      await recordOidcFailureSafe({
        tenantId,
        tenantVerified: true,
        routeTemplate: '/auth/login',
        action: 'auth.oidc_discovery_failed',
        targetId: provider.id,
        ipAddress,
        correlationId,
        reasonCode: 'MISSING_AUTHORIZATION_ENDPOINT',
        metadata: { reason: 'MISSING_AUTHORIZATION_ENDPOINT', provider: provider.provider },
      });
      return c.json({ error: 'OIDC authorization_endpoint missing', code: 'OIDC_DISCOVERY_ERROR' }, 502);
    }

    const state = generateRandomToken(32);
    const nonce = generateRandomToken(32);
    const codeVerifier = generateRandomToken(48);
    const codeChallenge = await sha256Base64Url(codeVerifier);
    const returnTo = sanitizeReturnTo(c.req.query('returnTo'));

    const sealedState = await encryptCookiePayload(oidc.stateCookieKey, {
      state,
      nonce,
      codeVerifier,
      providerId: provider.id,
      tenantId,
      returnTo,
      exp: Date.now() + OIDC_STATE_TTL_MS,
    } satisfies OidcStatePayload);

    const callbackOrigin = oidc.appOrigin;
    const redirectUri = `${callbackOrigin}/auth/callback`;
    const authUrl = new URL(discovery.authorization_endpoint);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', provider.audience);
    authUrl.searchParams.set('redirect_uri', redirectUri);
    authUrl.searchParams.set('scope', 'openid profile email');
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('nonce', nonce);
    authUrl.searchParams.set('code_challenge', codeChallenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');

    const secure = shouldUseSecureHostCookie(c.req.url, oidc.allowInsecureLocalCookies);
    const cookieName = getOidcStateCookieName(c.req.url, oidc.allowInsecureLocalCookies);
    const headers = new Headers({
      Location: authUrl.toString(),
      'Cache-Control': 'private, no-store',
    });
    headers.append(
      'Set-Cookie',
      formatCookie(cookieName, sealedState, {
        maxAge: Math.floor(OIDC_STATE_TTL_MS / 1000),
        secure,
      })
    );
    return new Response(null, { status: 302, headers });
  });

  app.get('/auth/callback', async (c) => {
    const clearHeaders = new Headers({ 'Cache-Control': 'private, no-store' });
    appendClearCookieHeaders(
      clearHeaders,
      [OIDC_STATE_COOKIE, LOCAL_DEV_OIDC_STATE_COOKIE],
      c.req.url
    );
    const jsonWithClear = (body: unknown, status: number): Response => {
      clearHeaders.set('Content-Type', 'application/json; charset=utf-8');
      return new Response(JSON.stringify(body), { status, headers: clearHeaders });
    };

    if (!oidc) {
      return jsonWithClear({ error: 'OIDC is not configured', code: 'OIDC_UNCONFIGURED' }, 503);
    }
    const ipAddress = c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null;
    const correlationId = c.get('correlationId');
    const cookieName = getOidcStateCookieName(c.req.url, oidc.allowInsecureLocalCookies);
    const sealedState = parseCookieValue(c.req.header('cookie'), cookieName);
    const statePayload = sealedState
      ? await decryptCookiePayload<OidcStatePayload>(oidc.stateCookieKey, sealedState)
      : null;

    const idpError = c.req.query('error');
    if (idpError) {
      const safeErrCode = sanitizeDenialReasonCode(idpError, 'IDP_ERROR');
      await recordOidcFailureSafe({
        tenantId: statePayload?.tenantId ?? null,
        routeTemplate: '/auth/callback',
        action: 'auth.oidc_idp_error',
        targetId: safeErrCode,
        ipAddress,
        correlationId,
        reasonCode: safeErrCode,
        metadata: { code: safeErrCode },
      });
      return jsonWithClear({ error: 'OIDC authentication denied', code: idpError }, 401);
    }

    const code = c.req.query('code');
    const state = c.req.query('state');
    if (!code || !state || !sealedState) {
      await recordOidcFailureSafe({
        tenantId: statePayload?.tenantId ?? null,
        routeTemplate: '/auth/callback',
        action: 'auth.oidc_state_failed',
        targetId: 'state_missing',
        ipAddress,
        correlationId,
        reasonCode: 'MISSING_STATE_OR_CODE',
        metadata: { reason: 'MISSING_STATE_OR_CODE' },
      });
      return jsonWithClear({ error: 'Invalid OIDC callback state', code: 'INVALID_OIDC_STATE' }, 400);
    }

    if (
      !statePayload ||
      Date.now() > statePayload.exp ||
      !timingSafeEqualStrings(state, statePayload.state)
    ) {
      const stateReason = !statePayload
        ? 'STATE_DECRYPT_FAILED'
        : Date.now() > statePayload.exp
          ? 'STATE_EXPIRED'
          : 'STATE_MISMATCH';
      await recordOidcFailureSafe({
        tenantId: statePayload?.tenantId ?? null,
        routeTemplate: '/auth/callback',
        action: 'auth.oidc_state_failed',
        targetId: 'state_invalid',
        ipAddress,
        correlationId,
        reasonCode: stateReason,
        metadata: { reason: stateReason },
      });
      return jsonWithClear({ error: 'Expired or mismatched OIDC state', code: 'INVALID_OIDC_STATE' }, 400);
    }

    const provider = oidc.providers.find((p) => p.id === statePayload.providerId);
    if (!provider) {
      await recordOidcFailureSafe({
        tenantId: statePayload.tenantId,
        routeTemplate: '/auth/callback',
        action: 'auth.oidc_provider_blocked',
        targetId: 'provider_not_found',
        ipAddress,
        correlationId,
        reasonCode: 'OIDC_PROVIDER_NOT_FOUND',
        metadata: { reason: 'OIDC_PROVIDER_NOT_FOUND' },
      });
      return jsonWithClear({ error: 'OIDC provider configuration not found', code: 'OIDC_PROVIDER_NOT_FOUND' }, 400);
    }
    if (!isOidcProviderAllowedForTenant(provider, statePayload.tenantId, oidc.defaultTenantId)) {
      await recordOidcFailureSafe({
        tenantId: statePayload.tenantId,
        routeTemplate: '/auth/callback',
        action: 'auth.oidc_provider_blocked',
        targetId: provider.id,
        ipAddress,
        correlationId,
        reasonCode: 'OIDC_TENANT_NOT_ALLOWED',
        metadata: { reason: 'OIDC_TENANT_NOT_ALLOWED', provider: provider.provider },
      });
      return jsonWithClear(
        { error: 'OIDC provider is not permitted for this tenant', code: 'OIDC_TENANT_NOT_ALLOWED' },
        403
      );
    }

    let discovery;
    try {
      discovery = await fetchOidcDiscovery(provider, oidcFetch);
    } catch {
      await recordOidcFailureSafe({
        tenantId: statePayload.tenantId,
        routeTemplate: '/auth/callback',
        action: 'auth.oidc_discovery_failed',
        targetId: provider.id,
        ipAddress,
        correlationId,
        reasonCode: 'OIDC_DISCOVERY_ERROR',
        metadata: { reason: 'OIDC_DISCOVERY_ERROR', provider: provider.provider },
      });
      return jsonWithClear({ error: 'Failed to load OIDC discovery document', code: 'OIDC_DISCOVERY_ERROR' }, 502);
    }
    if (!discovery.token_endpoint) {
      await recordOidcFailureSafe({
        tenantId: statePayload.tenantId,
        routeTemplate: '/auth/callback',
        action: 'auth.oidc_discovery_failed',
        targetId: provider.id,
        ipAddress,
        correlationId,
        reasonCode: 'MISSING_TOKEN_ENDPOINT',
        metadata: { reason: 'MISSING_TOKEN_ENDPOINT', provider: provider.provider },
      });
      return jsonWithClear({ error: 'OIDC token_endpoint missing', code: 'OIDC_DISCOVERY_ERROR' }, 502);
    }

    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: `${oidc.appOrigin}/auth/callback`,
      client_id: provider.audience,
      code_verifier: statePayload.codeVerifier,
    });
    if (provider.clientSecret) {
      form.set('client_secret', provider.clientSecret);
    }

    let tokenBody: { id_token?: string };
    try {
      tokenBody = await fetchBoundedIdpJson<{ id_token?: string }>(
        discovery.token_endpoint,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json',
          },
          body: form.toString(),
        },
        'OIDC token exchange',
        oidcFetch
      );
    } catch {
      await recordOidcFailureSafe({
        tenantId: statePayload.tenantId,
        routeTemplate: '/auth/callback',
        action: 'auth.token_exchange_failed',
        targetId: provider.id,
        ipAddress,
        correlationId,
        reasonCode: 'TOKEN_EXCHANGE_FAILED',
        metadata: { provider: provider.provider },
      });
      return jsonWithClear({ error: 'Failed to exchange authorization code', code: 'TOKEN_EXCHANGE_FAILED' }, 401);
    }

    if (!tokenBody.id_token || typeof tokenBody.id_token !== 'string') {
      await recordOidcFailureSafe({
        tenantId: statePayload.tenantId,
        routeTemplate: '/auth/callback',
        action: 'auth.id_token_missing',
        targetId: provider.id,
        ipAddress,
        correlationId,
        reasonCode: 'ID_TOKEN_MISSING',
        metadata: { reason: 'ID_TOKEN_MISSING', provider: provider.provider },
      });
      return jsonWithClear({ error: 'ID token missing in token response', code: 'ID_TOKEN_MISSING' }, 401);
    }

    let claims;
    try {
      claims = await verifyOidcIdToken(tokenBody.id_token, provider, statePayload.nonce, oidcFetch);
    } catch (err) {
      const rawCode = err instanceof Error && 'code' in err ? String((err as { code: unknown }).code) : 'OIDC_VERIFICATION_FAILED';
      const codeVal = sanitizeDenialReasonCode(rawCode, 'OIDC_VERIFICATION_FAILED');
      await recordOidcFailureSafe({
        tenantId: statePayload.tenantId,
        routeTemplate: '/auth/callback',
        action: 'auth.oidc_verification_failed',
        targetId: codeVal,
        ipAddress,
        correlationId,
        reasonCode: codeVal,
        metadata: { code: codeVal, provider: provider.provider },
      });
      return jsonWithClear({ error: 'ID token verification failed', code: codeVal }, 401);
    }

    const loginResult = await syncOidcUserAndCreateSession(
      db,
      {
        tenantId: statePayload.tenantId,
        claims,
        ipAddress,
        userAgent: c.req.header('user-agent') ?? null,
        correlationId,
        sessionTtlSeconds: oidc.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS,
      },
      { boss, auditCapacityPolicy }
    );

    if (loginResult.kind === 'denied') {
      return jsonWithClear(
        { error: loginResult.message, code: loginResult.code },
        loginResult.status
      );
    }

    const previousSessionToken = readSessionCookie(c);
    if (previousSessionToken) {
      await revokeSessionByToken(
        db,
        previousSessionToken,
        { ipAddress, correlationId },
        { boss, auditCapacityPolicy }
      );
    }
    const sessionCookieName = getSessionCookieName(c.req.url, oidc.allowInsecureLocalCookies);
    const secure = shouldUseSecureHostCookie(c.req.url, oidc.allowInsecureLocalCookies);
    clearHeaders.set('Location', `${oidc.appOrigin}${sanitizeReturnTo(statePayload.returnTo)}`);
    const otherSessionCookies = [SESSION_COOKIE, LOCAL_DEV_SESSION_COOKIE].filter(
      (name) => name !== sessionCookieName
    );
    appendClearCookieHeaders(clearHeaders, otherSessionCookies, c.req.url);
    clearHeaders.append(
      'Set-Cookie',
      formatCookie(sessionCookieName, loginResult.rawSessionToken, {
        maxAge: oidc.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS,
        secure,
      })
    );
    return new Response(null, { status: 302, headers: clearHeaders });
  });

  app.post('/auth/logout', async (c) => {
    const headers = new Headers({
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'private, no-store',
    });
    const rawToken = readSessionCookie(c);
    if (oidc) {
      const csrf = verifyCsrfOrigin({
        method: c.req.method,
        origin: c.req.header('origin'),
        expectedOrigin: oidc.appOrigin,
        allowLoopbackAliases: Boolean(oidc.allowInsecureLocalCookies),
      });
      if (!csrf.ok) {
        emitSecurityOperationalLog(
          {
            event: 'security.csrf_rejected',
            routeTemplate: '/auth/logout',
            method: 'POST',
            reasonCode: csrf.code,
            correlationId: c.get('correlationId'),
          },
          options.onSecurityOperationalLog
        );
        return new Response(JSON.stringify({ error: csrf.error, code: csrf.code }), {
          status: csrf.status,
          headers,
        });
      }
    } else if (rawToken) {
      const reqOrigin = c.req.header('origin');
      if (!reqOrigin || reqOrigin !== new URL(c.req.url).origin) {
        emitSecurityOperationalLog(
          {
            event: 'security.csrf_rejected',
            routeTemplate: '/auth/logout',
            method: 'POST',
            reasonCode: 'CSRF_ORIGIN_MISMATCH',
            correlationId: c.get('correlationId'),
          },
          options.onSecurityOperationalLog
        );
        return new Response(
          JSON.stringify({ error: 'Cross-site logout rejected', code: 'CSRF_ORIGIN_MISMATCH' }),
          { status: 403, headers }
        );
      }
    }
    await revokeSessionByToken(
      db,
      rawToken,
      {
        ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
        correlationId: c.get('correlationId'),
      },
      { boss, auditCapacityPolicy }
    );
    appendClearCookieHeaders(headers, [SESSION_COOKIE, LOCAL_DEV_SESSION_COOKIE], c.req.url);
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
  });

  app.get('/api/auth/me', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const authHeader = c.req.header('authorization');
    if (isApiTokenBearerAttempt(authHeader)) {
      const rawApiToken = extractApiTokenFromAuthHeader(authHeader);
      if (!rawApiToken) {
        emitSecurityOperationalLog(
          {
            event: 'security.auth_credential_rejected',
            routeTemplate: '/api/auth/me',
            method: 'GET',
            credentialKind: 'api_token',
            reasonCode: 'INVALID_API_TOKEN',
            correlationId: c.get('correlationId'),
          },
          options.onSecurityOperationalLog
        );
        return c.json({ error: 'Invalid API token format', code: 'INVALID_API_TOKEN' }, 401);
      }
      const apiAuth = await authenticateApiToken(db, rawApiToken);
      if (!apiAuth.ok) {
        emitSecurityOperationalLog(
          {
            event: 'security.auth_credential_rejected',
            routeTemplate: '/api/auth/me',
            method: 'GET',
            credentialKind: 'api_token',
            reasonCode: apiAuth.code,
            correlationId: c.get('correlationId'),
          },
          options.onSecurityOperationalLog
        );
        return c.json({ error: apiAuth.message, code: apiAuth.code }, apiAuth.status);
      }
      c.set('authUser', apiAuth.user);
      const invalidReq = await validateRequestAgainstContract(c);
      if (invalidReq) return invalidReq;
      return c.json(
        {
          user: {
            id: apiAuth.user.id,
            tenantId: apiAuth.user.tenantId,
            email: apiAuth.user.email,
            role: apiAuth.user.role,
            userType: apiAuth.user.userType,
            status: apiAuth.user.status,
            apiToken: apiAuth.user.apiToken,
          },
        },
        200
      );
    }
    if (authHeader && /^Bearer\s+/i.test(authHeader.trim())) {
      emitSecurityOperationalLog(
        {
          event: 'security.auth_credential_rejected',
          routeTemplate: '/api/auth/me',
          method: 'GET',
          credentialKind: 'bearer',
          reasonCode: 'INVALID_API_TOKEN',
          correlationId: c.get('correlationId'),
        },
        options.onSecurityOperationalLog
      );
      return c.json({ error: 'Invalid API token format', code: 'INVALID_API_TOKEN' }, 401);
    }
    const rawToken = readSessionCookie(c);
    if (!rawToken) {
      return c.json({ error: 'Authentication required', code: 'UNAUTHORIZED' }, 401);
    }
    const authRes = await authenticateSessionToken(db, rawToken);
    if (!authRes.ok) {
      emitSecurityOperationalLog(
        {
          event: 'security.auth_credential_rejected',
          routeTemplate: '/api/auth/me',
          method: 'GET',
          credentialKind: 'session_cookie',
          reasonCode: authRes.code,
          correlationId: c.get('correlationId'),
        },
        options.onSecurityOperationalLog
      );
      return c.json({ error: authRes.message, code: authRes.code }, authRes.status);
    }
    c.set('authUser', authRes.user);
    const invalidReq = await validateRequestAgainstContract(c);
    if (invalidReq) return invalidReq;
    const ipAddress = c.req.header('x-forwarded-for')?.split(',')[0]?.trim() || '127.0.0.1';
    return c.json(
      {
        user: toWebAuthUser(authRes.user, {
          displayName: authRes.displayName,
          sessionId: authRes.sessionId,
          ipAddress,
        }),
      },
      200
    );
  });

  registerWebBffRoutes(app, {
    db,
    boss,
    oidc,
    allowDevAuth: options.allowDevAuth,
    devAuthTenantId: options.devAuthTenantId,
    auditCapacityPolicy,
    syncObjectStore,
    syncContentInspector,
    noteAttachmentStore,
    aiRuntime,
    dataPlane,
    readSessionCookie,
    formatCookie,
    onSecurityOperationalLog: options.onSecurityOperationalLog,
  });

  // -------------------------------------------------------------------------
  // SCIM 2.0 Provisioning Routes (RFC 7643 / 7644, Bearer token auth only)
  // -------------------------------------------------------------------------
  const scimApp = new Hono<{ Variables: { scim: ScimAuthContext; correlationId: string } }>();
  scimApp.use('*', async (c, next) => {
    const scim = await authenticateScimBearerToken(db, c.req.header('authorization'));
    if (!scim) {
      return scimJson(scimErrorBody(401, 'Invalid or revoked SCIM Bearer token'), 401);
    }
    c.set('scim', scim);
    await next();
  });

  scimApp.get('/ServiceProviderConfig', () => scimJson(scimServiceProviderConfig(), 200));

  scimApp.get('/Users', async (c) => {
    const scim = c.get('scim');
    const { startIndex, limit, offset } = parseScimPagination(
      c.req.query('startIndex'),
      c.req.query('count')
    );
    try {
      const { rows, totalResults } = await scimListUsers(db, scim, {
        filter: c.req.query('filter'),
        offset,
        limit,
      });
      return scimJson(
        scimListResponse(rows.map(toScimUserResource), totalResults, startIndex),
        200
      );
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return scimJson(
          scimErrorBody(
            err.status,
            err.message,
            err.code === 'SCIM_INVALID_FILTER' ? 'invalidFilter' : undefined
          ),
          err.status
        );
      }
      throw err;
    }
  });

  scimApp.get('/Users/:id', async (c) => {
    const scim = c.get('scim');
    const row = await scimGetUser(db, scim, c.req.param('id'));
    if (!row) {
      return scimJson(scimErrorBody(404, `User ${c.req.param('id')} not found`), 404);
    }
    return scimJson(toScimUserResource(row), 200);
  });

  scimApp.post('/Users', async (c) => {
    const scim = c.get('scim');
    const rawBody = await c.req.json().catch(() => null);
    let parsed;
    try {
      parsed = normalizeScimUserPayload(rawBody);
    } catch (err) {
      return scimJson(scimErrorBody(400, (err as Error).message, 'invalidSyntax'), 400);
    }
    try {
      const created = await scimCreateUser(
        db,
        scim,
        parsed,
        {
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return scimJson(toScimUserResource(created), 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return scimJson(
          scimErrorBody(err.status, err.message, err.status === 409 ? 'uniqueness' : undefined),
          err.status
        );
      }
      throw err;
    }
  });

  scimApp.put('/Users/:id', async (c) => {
    const scim = c.get('scim');
    const rawBody = await c.req.json().catch(() => null);
    let parsed;
    try {
      parsed = normalizeScimUserPayload(rawBody);
    } catch (err) {
      return scimJson(scimErrorBody(400, (err as Error).message, 'invalidSyntax'), 400);
    }
    try {
      const updated = await scimUpdateUser(
        db,
        scim,
        c.req.param('id'),
        parsed,
        {
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (!updated) {
        return scimJson(scimErrorBody(404, `User ${c.req.param('id')} not found`), 404);
      }
      return scimJson(toScimUserResource(updated), 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return scimJson(
          scimErrorBody(err.status, err.message, err.status === 409 ? 'uniqueness' : undefined),
          err.status
        );
      }
      throw err;
    }
  });

  scimApp.patch('/Users/:id', async (c) => {
    const scim = c.get('scim');
    const rawBody = await c.req.json().catch(() => null);
    let updates;
    try {
      updates = parseScimUserPatch(rawBody);
    } catch (err) {
      return scimJson(scimErrorBody(400, (err as Error).message, 'invalidSyntax'), 400);
    }
    try {
      const updated = await scimUpdateUser(
        db,
        scim,
        c.req.param('id'),
        updates,
        {
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (!updated) {
        return scimJson(scimErrorBody(404, `User ${c.req.param('id')} not found`), 404);
      }
      return scimJson(toScimUserResource(updated), 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return scimJson(
          scimErrorBody(err.status, err.message, err.status === 409 ? 'uniqueness' : undefined),
          err.status
        );
      }
      throw err;
    }
  });

  scimApp.delete('/Users/:id', async (c) => {
    const scim = c.get('scim');
    const deleted = await scimDeleteUser(
      db,
      scim,
      c.req.param('id'),
      {
        ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
        correlationId: c.get('correlationId'),
      },
      { boss, auditCapacityPolicy }
    );
    if (!deleted) {
      return scimJson(scimErrorBody(404, `User ${c.req.param('id')} not found`), 404);
    }
    return new Response(null, { status: 204, headers: { 'Cache-Control': 'private, no-store' } });
  });

  scimApp.get('/Groups', async (c) => {
    const scim = c.get('scim');
    const { startIndex, limit, offset } = parseScimPagination(
      c.req.query('startIndex'),
      c.req.query('count')
    );
    try {
      const { groups, totalResults } = await scimListGroups(db, scim, {
        filter: c.req.query('filter'),
        offset,
        limit,
      });
      return scimJson(
        scimListResponse(
          groups.map((g) => toScimGroupResource(g.row, g.members)),
          totalResults,
          startIndex
        ),
        200
      );
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return scimJson(
          scimErrorBody(
            err.status,
            err.message,
            err.code === 'SCIM_INVALID_FILTER' ? 'invalidFilter' : undefined
          ),
          err.status
        );
      }
      throw err;
    }
  });

  scimApp.get('/Groups/:id', async (c) => {
    const scim = c.get('scim');
    const found = await scimGetGroup(db, scim, c.req.param('id'));
    if (!found) {
      return scimJson(scimErrorBody(404, `Group ${c.req.param('id')} not found`), 404);
    }
    return scimJson(toScimGroupResource(found.row, found.members), 200);
  });

  scimApp.post('/Groups', async (c) => {
    const scim = c.get('scim');
    const rawBody = await c.req.json().catch(() => null);
    let parsed;
    try {
      parsed = normalizeScimGroupPayload(rawBody);
    } catch (err) {
      return scimJson(scimErrorBody(400, (err as Error).message, 'invalidSyntax'), 400);
    }
    try {
      const created = await scimCreateGroup(
        db,
        scim,
        parsed,
        {
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return scimJson(toScimGroupResource(created.row, created.members), 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return scimJson(
          scimErrorBody(
            err.status,
            err.message,
            err.status === 409 ? 'uniqueness' : err.status === 400 ? 'invalidValue' : undefined
          ),
          err.status
        );
      }
      throw err;
    }
  });

  scimApp.put('/Groups/:id', async (c) => {
    const scim = c.get('scim');
    const rawBody = await c.req.json().catch(() => null);
    let parsed;
    try {
      parsed = normalizeScimGroupPayload(rawBody);
    } catch (err) {
      return scimJson(scimErrorBody(400, (err as Error).message, 'invalidSyntax'), 400);
    }
    try {
      const updated = await scimPatchGroup(
        db,
        scim,
        c.req.param('id'),
        {
          displayName: parsed.displayName,
          externalIdpId: parsed.externalIdpId,
          replaceMembers: parsed.memberIds,
          addMemberIds: [],
          removeMemberIds: [],
        },
        {
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (!updated) {
        return scimJson(scimErrorBody(404, `Group ${c.req.param('id')} not found`), 404);
      }
      return scimJson(toScimGroupResource(updated.row, updated.members), 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return scimJson(
          scimErrorBody(
            err.status,
            err.message,
            err.status === 409 ? 'uniqueness' : err.status === 400 ? 'invalidValue' : undefined
          ),
          err.status
        );
      }
      throw err;
    }
  });

  scimApp.patch('/Groups/:id', async (c) => {
    const scim = c.get('scim');
    const rawBody = await c.req.json().catch(() => null);
    let patch;
    try {
      patch = parseScimGroupPatch(rawBody);
    } catch (err) {
      return scimJson(scimErrorBody(400, (err as Error).message, 'invalidSyntax'), 400);
    }
    try {
      const updated = await scimPatchGroup(
        db,
        scim,
        c.req.param('id'),
        patch,
        {
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (!updated) {
        return scimJson(scimErrorBody(404, `Group ${c.req.param('id')} not found`), 404);
      }
      return scimJson(toScimGroupResource(updated.row, updated.members), 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return scimJson(
          scimErrorBody(
            err.status,
            err.message,
            err.status === 409 ? 'uniqueness' : err.status === 400 ? 'invalidValue' : undefined
          ),
          err.status
        );
      }
      throw err;
    }
  });

  scimApp.delete('/Groups/:id', async (c) => {
    const scim = c.get('scim');
    const deleted = await scimDeleteGroup(
      db,
      scim,
      c.req.param('id'),
      {
        ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
        correlationId: c.get('correlationId'),
      },
      { boss, auditCapacityPolicy }
    );
    if (!deleted) {
      return scimJson(scimErrorBody(404, `Group ${c.req.param('id')} not found`), 404);
    }
    return new Response(null, { status: 204, headers: { 'Cache-Control': 'private, no-store' } });
  });

  app.route('/scim/v2', scimApp);

  app.use('/v1/oltp/*', async (c, next) => {
    if (c.req.path.startsWith('/v1/oltp/internal/')) {
      await next();
      return;
    }
    const authHeader = c.req.header('authorization');
    const oltpRouteTemplate =
      resolveMatchedRoutePath(c) ?? normalizeHttpRoute(c.req.method, c.req.path);
    c.set('matchedRouteTemplate', oltpRouteTemplate);
    let user: OltpAuthUser | null = null;
    if (isApiTokenBearerAttempt(authHeader)) {
      const rawApiToken = extractApiTokenFromAuthHeader(authHeader);
      if (!rawApiToken) {
        emitSecurityOperationalLog(
          {
            event: 'security.auth_credential_rejected',
            routeTemplate: oltpRouteTemplate,
            method: c.req.method,
            credentialKind: 'api_token',
            reasonCode: 'INVALID_API_TOKEN',
            correlationId: c.get('correlationId'),
          },
          options.onSecurityOperationalLog
        );
        return c.json({ error: 'Invalid API token format', code: 'INVALID_API_TOKEN' }, 401);
      }
      const apiAuth = await authenticateApiToken(db, rawApiToken);
      if (!apiAuth.ok) {
        emitSecurityOperationalLog(
          {
            event: 'security.auth_credential_rejected',
            routeTemplate: oltpRouteTemplate,
            method: c.req.method,
            credentialKind: 'api_token',
            reasonCode: apiAuth.code,
            correlationId: c.get('correlationId'),
          },
          options.onSecurityOperationalLog
        );
        return c.json({ error: apiAuth.message, code: apiAuth.code }, apiAuth.status);
      }
      c.set('authUser', apiAuth.user);
      const expectedActorId = c.req.header('x-oltp-expected-actor-id')?.trim();
      if (expectedActorId && (apiAuth.user.id !== expectedActorId || apiAuth.user.status !== 'active')) {
        const denyBody = await readBoundedJsonForDenialAudit(c.req.raw);
        const targetIds = extractValidatedTargetIds({
          params: c.req.param(),
          url: c.req.url,
          routeTemplate: oltpRouteTemplate,
          body: denyBody,
        });
        const denialOp = resolveRouteDenialOperation(c.req.method, oltpRouteTemplate);
        try {
          await recordApiTokenAccessDeniedStrict(db, {
            user: apiAuth.user,
            routeTemplate: oltpRouteTemplate,
            reasonCode: 'ACTOR_SCOPE_MISMATCH',
            correlationId: c.get('correlationId'),
            actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
            targetIds,
            targetType: denialOp.targetType,
            operationKind: denialOp.operationKind,
            boss,
            auditCapacityPolicy,
          });
        } catch {
          console.error(
            JSON.stringify({
              level: 'error',
              event: 'security.audit_persistence_failed',
              reasonCode: 'ACTOR_SCOPE_MISMATCH',
              correlationId: c.get('correlationId'),
            })
          );
          return c.json(
            {
              error: 'Mandatory security audit persistence unavailable',
              code: 'AUDIT_PERSISTENCE_UNAVAILABLE',
            },
            503
          );
        }
        c.set('denialAuditRecorded', true);
        return c.json(
          {
            error: 'API token principal does not match expected acting user',
            code: 'ACTOR_SCOPE_MISMATCH',
          },
          403
        );
      }
      user = apiAuth.user;
    } else if (options.authenticate) {
      user = await options.authenticate(c.req.raw.headers);
    } else if (
      authHeader &&
      /^Bearer\s+/i.test(authHeader.trim()) &&
      !(
        options.allowTestHeaderAuth &&
        c.req.header('x-oltp-tenant-id')?.trim() &&
        c.req.header('x-oltp-user-id')?.trim()
      )
    ) {
      emitSecurityOperationalLog(
        {
          event: 'security.auth_credential_rejected',
          routeTemplate: oltpRouteTemplate,
          method: c.req.method,
          credentialKind: 'bearer',
          reasonCode: 'INVALID_API_TOKEN',
          correlationId: c.get('correlationId'),
        },
        options.onSecurityOperationalLog
      );
      return c.json({ error: 'Invalid API token format', code: 'INVALID_API_TOKEN' }, 401);
    } else {
      const sessionToken = readSessionCookie(c);
      if (sessionToken) {
        const csrf = verifyCsrfOrigin({
          method: c.req.method,
          origin: c.req.header('origin'),
          expectedOrigin: oidc?.appOrigin,
          allowLoopbackAliases: Boolean(oidc?.allowInsecureLocalCookies),
        });
        if (!csrf.ok) {
          const csrfUser = await authenticateSessionToken(db, sessionToken).catch(() => null);
          if (csrfUser?.ok) {
            const denyBody = await readBoundedJsonForDenialAudit(c.req.raw);
            const targetIds = extractValidatedTargetIds({
              params: c.req.param(),
              url: c.req.url,
              routeTemplate: oltpRouteTemplate,
              body: denyBody,
            });
            const denialOp = resolveRouteDenialOperation(c.req.method, oltpRouteTemplate);
            await recordAuthorizationDeniedAudit(db, {
              tenantId: csrfUser.user.tenantId,
              actorId: csrfUser.user.id,
              actorEmail: csrfUser.user.email,
              actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
              action: denialOp.action,
              operationKind: denialOp.operationKind,
              targetType: denialOp.targetType,
              targetIds,
              reason: csrf.code,
              routeTemplate: oltpRouteTemplate,
              correlationId: c.get('correlationId'),
            }).catch(() => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: oltpRouteTemplate,
                  method: c.req.method,
                  reasonCode: csrf.code,
                  correlationId: c.get('correlationId'),
                },
                options.onSecurityOperationalLog
              );
            });
            c.set('denialAuditRecorded', true);
          } else {
            emitSecurityOperationalLog(
              {
                event: 'security.csrf_rejected',
                routeTemplate: oltpRouteTemplate,
                method: c.req.method,
                reasonCode: csrf.code,
                correlationId: c.get('correlationId'),
              },
              options.onSecurityOperationalLog
            );
          }
          return c.json({ error: csrf.error, code: csrf.code }, csrf.status);
        }
        const sessionRes = await authenticateSessionToken(db, sessionToken);
        if (!sessionRes.ok) {
          emitSecurityOperationalLog(
            {
              event: 'security.auth_credential_rejected',
              routeTemplate: oltpRouteTemplate,
              method: c.req.method,
              credentialKind: 'session_cookie',
              reasonCode: sessionRes.code,
              correlationId: c.get('correlationId'),
            },
            options.onSecurityOperationalLog
          );
          return c.json({ error: sessionRes.message, code: sessionRes.code }, sessionRes.status);
        }
        user = sessionRes.user;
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
    }

    if (!user || user.status !== 'active') {
      return c.json({ error: 'Authentication required', code: 'UNAUTHORIZED' }, 401);
    }

    if (user.apiToken) {
      const isMandatoryStrictAudit =
        c.req.path === '/v1/oltp/mcp/audit-and-verify' ||
        c.req.header('x-oltp-expected-actor-id') !== undefined ||
        /^\/v1\/oltp\/(auth\/me|files\/search|files\/[^/]+\/versions(\/[^/]+)?)$/.test(c.req.path);
      const persistMiddlewareDenial = async (reasonCode: string, requiredScope?: string | null) => {
        const denyBody = await readBoundedJsonForDenialAudit(c.req.raw);
        const targetIds = extractValidatedTargetIds({
          params: c.req.param(),
          url: c.req.url,
          routeTemplate: oltpRouteTemplate,
          body: denyBody,
        });
        const denialOp = resolveRouteDenialOperation(c.req.method, oltpRouteTemplate);
        const denyInput = {
          user,
          routeTemplate: oltpRouteTemplate,
          requiredScope: requiredScope ?? null,
          reasonCode,
          correlationId: c.get('correlationId'),
          actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          targetIds,
          targetType: denialOp.targetType,
          operationKind: denialOp.operationKind,
        };
        if (isMandatoryStrictAudit) {
          await recordApiTokenAccessDeniedStrict(db, {
            ...denyInput,
            boss,
            auditCapacityPolicy,
          });
        } else {
          await recordApiTokenAccessDenied(db, {
            ...denyInput,
            onSecurityOperationalLog: options.onSecurityOperationalLog,
          });
        }
        c.set('denialAuditRecorded', true);
      };

      const reqRule = resolveApiTokenRouteRequirement(c.req.method, c.req.path);
      if (!reqRule) {
        try {
          await persistMiddlewareDenial('TOKEN_OPERATION_NOT_ALLOWED');
        } catch {
          console.error(
            JSON.stringify({
              level: 'error',
              event: 'security.audit_persistence_failed',
              reasonCode: 'TOKEN_OPERATION_NOT_ALLOWED',
              correlationId: c.get('correlationId'),
            })
          );
          return c.json(
            { error: 'Mandatory security audit persistence unavailable', code: 'AUDIT_PERSISTENCE_UNAVAILABLE' },
            503
          );
        }
        return c.json(
          { error: 'Operation is not permitted for API tokens', code: 'TOKEN_OPERATION_NOT_ALLOWED' },
          403
        );
      }
      if (!tokenHasAnyScope(user.apiToken.scopes, reqRule.anyOf)) {
        try {
          await persistMiddlewareDenial('TOKEN_SCOPE_INSUFFICIENT', reqRule.anyOf.join('|'));
        } catch {
          console.error(
            JSON.stringify({
              level: 'error',
              event: 'security.audit_persistence_failed',
              reasonCode: 'TOKEN_SCOPE_INSUFFICIENT',
              correlationId: c.get('correlationId'),
            })
          );
          return c.json(
            { error: 'Mandatory security audit persistence unavailable', code: 'AUDIT_PERSISTENCE_UNAVAILABLE' },
            503
          );
        }
        return c.json(
          {
            error: `API token lacks required scope (${reqRule.anyOf.join(' or ')})`,
            code: 'TOKEN_SCOPE_INSUFFICIENT',
          },
          403
        );
      }
    }

    c.set('authUser', user);
    const invalidContract = await validateRequestAgainstContract(c);
    if (invalidContract) return invalidContract;
    await next();
  });

  app.get('/v1/oltp/auth/me', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const epochs = await withTenantTransaction(db, user.tenantId, async (tx) => {
      const resolved = await resolveAuthzAndGovernanceEpochs(tx, user.tenantId, user.id);
      if (!resolved) {
        return { accessEpoch: '0:0', governanceAccessEpoch: '0:0' };
      }
      return resolved;
    });
    const mcpSyntheticEligible = resolveSyntheticAllowedTenantIds(
      options.mcpSyntheticAllowedTenantIds
    ).has(user.tenantId);
    return c.json(
      {
        user,
        accessEpoch: epochs.accessEpoch,
        governanceAccessEpoch: epochs.governanceAccessEpoch,
        mcpSyntheticEligible,
      },
      200
    );
  });

  app.post('/v1/oltp/mcp/audit-and-verify', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const b = parsedBody.body as Record<string, unknown>;
    const toolName = b.toolName;
    if (
      toolName !== 'get_file_version' &&
      toolName !== 'list_file_versions' &&
      toolName !== 'find_files'
    ) {
      return c.json({ error: 'Invalid toolName', code: 'INVALID_REQUEST' }, 400);
    }
    if (typeof b.expectedAccessEpoch !== 'string' || b.expectedAccessEpoch.trim().length === 0) {
      return c.json({ error: 'expectedAccessEpoch is required', code: 'INVALID_REQUEST' }, 400);
    }
    if (typeof b.syntheticOnly !== 'boolean') {
      return c.json({ error: 'syntheticOnly boolean is required', code: 'INVALID_REQUEST' }, 400);
    }
    if (
      typeof b.resultCount !== 'number' ||
      !Number.isSafeInteger(b.resultCount) ||
      b.resultCount < 0 ||
      b.resultCount > 50
    ) {
      return c.json({ error: 'resultCount must be integer 0..50', code: 'INVALID_REQUEST' }, 400);
    }

    const isCanonicalSafeId = (raw: unknown): raw is string => {
      if (typeof raw !== 'string') return false;
      const trimmed = raw.trim();
      if (!/^[A-Za-z0-9._:-]{1,128}$/.test(trimmed)) return false;
      if (trimmed === '.' || trimmed === '..') return false;
      if (/fls_/i.test(trimmed)) return false;
      if (/^(?:bearer|basic)\s/i.test(trimmed)) return false;
      return true;
    };
    const assertExactKeys = (allowed: readonly string[]): boolean => {
      const allowedSet = new Set(allowed);
      return Object.keys(b).every((k) => allowedSet.has(k));
    };
    const isUniqueStringArray = (raw: unknown): raw is string[] => {
      if (!Array.isArray(raw) || raw.length > 50) return false;
      const seen = new Set<string>();
      for (const item of raw) {
        if (!isCanonicalSafeId(item)) return false;
        const trimmed = item.trim();
        if (seen.has(trimmed)) return false;
        seen.add(trimmed);
      }
      return true;
    };

    let fileId: string | undefined;
    let versionId: string | undefined;
    let deliveredVersionIds: string[] | undefined;
    let expectedCurrentVersionId: string | null | undefined;
    let folderId: string | undefined;
    let includeSubfolders: boolean | undefined;
    let deliveredFileIds: string[] | undefined;
    let deliveredFileCurrentVersionIds: Array<string | null> | undefined;

    if (toolName === 'get_file_version') {
      if (
        !assertExactKeys([
          'toolName',
          'expectedAccessEpoch',
          'syntheticOnly',
          'fileId',
          'versionId',
          'expectedCurrentVersionId',
          'resultCount',
        ])
      ) {
        return c.json({ error: 'Unexpected field for get_file_version', code: 'INVALID_REQUEST' }, 400);
      }
      if (b.resultCount !== 1) {
        return c.json({ error: 'resultCount must be 1 for get_file_version', code: 'INVALID_REQUEST' }, 400);
      }
      if (!isCanonicalSafeId(b.fileId)) {
        return c.json({ error: 'Invalid fileId', code: 'INVALID_REQUEST' }, 400);
      }
      if (!isCanonicalSafeId(b.versionId)) {
        return c.json({ error: 'Invalid versionId', code: 'INVALID_REQUEST' }, 400);
      }
      if (b.expectedCurrentVersionId !== null && !isCanonicalSafeId(b.expectedCurrentVersionId)) {
        return c.json({ error: 'Invalid expectedCurrentVersionId', code: 'INVALID_REQUEST' }, 400);
      }
      fileId = b.fileId.trim();
      versionId = b.versionId.trim();
      expectedCurrentVersionId =
        typeof b.expectedCurrentVersionId === 'string' ? b.expectedCurrentVersionId.trim() : null;
    } else if (toolName === 'list_file_versions') {
      if (
        !assertExactKeys([
          'toolName',
          'expectedAccessEpoch',
          'syntheticOnly',
          'fileId',
          'deliveredVersionIds',
          'expectedCurrentVersionId',
          'resultCount',
        ])
      ) {
        return c.json({ error: 'Unexpected field for list_file_versions', code: 'INVALID_REQUEST' }, 400);
      }
      if (!isCanonicalSafeId(b.fileId)) {
        return c.json({ error: 'Invalid fileId', code: 'INVALID_REQUEST' }, 400);
      }
      if (!isUniqueStringArray(b.deliveredVersionIds)) {
        return c.json({ error: 'Invalid deliveredVersionIds', code: 'INVALID_REQUEST' }, 400);
      }
      if (b.deliveredVersionIds.length !== b.resultCount) {
        return c.json({ error: 'resultCount must equal deliveredVersionIds length', code: 'INVALID_REQUEST' }, 400);
      }
      if (b.expectedCurrentVersionId !== null && !isCanonicalSafeId(b.expectedCurrentVersionId)) {
        return c.json({ error: 'Invalid expectedCurrentVersionId', code: 'INVALID_REQUEST' }, 400);
      }
      fileId = b.fileId.trim();
      deliveredVersionIds = b.deliveredVersionIds.map((id) => id.trim());
      expectedCurrentVersionId =
        typeof b.expectedCurrentVersionId === 'string' ? b.expectedCurrentVersionId.trim() : null;
    } else {
      if (
        !assertExactKeys([
          'toolName',
          'expectedAccessEpoch',
          'syntheticOnly',
          'folderId',
          'includeSubfolders',
          'deliveredFileIds',
          'deliveredFileCurrentVersionIds',
          'resultCount',
        ])
      ) {
        return c.json({ error: 'Unexpected field for find_files', code: 'INVALID_REQUEST' }, 400);
      }
      if (!isCanonicalSafeId(b.folderId)) {
        return c.json({ error: 'Invalid folderId', code: 'INVALID_REQUEST' }, 400);
      }
      if (typeof b.includeSubfolders !== 'boolean') {
        return c.json({ error: 'includeSubfolders boolean is required', code: 'INVALID_REQUEST' }, 400);
      }
      if (!isUniqueStringArray(b.deliveredFileIds)) {
        return c.json({ error: 'Invalid deliveredFileIds', code: 'INVALID_REQUEST' }, 400);
      }
      if (b.deliveredFileIds.length !== b.resultCount) {
        return c.json({ error: 'resultCount must equal deliveredFileIds length', code: 'INVALID_REQUEST' }, 400);
      }
      if (
        !Array.isArray(b.deliveredFileCurrentVersionIds) ||
        b.deliveredFileCurrentVersionIds.length !== b.deliveredFileIds.length ||
        !b.deliveredFileCurrentVersionIds.every((v) => v === null || isCanonicalSafeId(v))
      ) {
        return c.json({ error: 'Invalid deliveredFileCurrentVersionIds', code: 'INVALID_REQUEST' }, 400);
      }
      folderId = b.folderId.trim();
      includeSubfolders = b.includeSubfolders;
      deliveredFileIds = b.deliveredFileIds.map((id) => id.trim());
      deliveredFileCurrentVersionIds = (b.deliveredFileCurrentVersionIds as Array<string | null>).map((v) =>
        typeof v === 'string' ? v.trim() : null
      );
    }

    try {
      const res = await verifyAndAuditMcpDelivery(
        db,
        c.get('authUser'),
        {
          toolName,
          expectedAccessEpoch: b.expectedAccessEpoch.trim(),
          syntheticOnly: b.syntheticOnly,
          fileId,
          versionId,
          deliveredVersionIds,
          expectedCurrentVersionId,
          folderId,
          includeSubfolders,
          deliveredFileIds,
          deliveredFileCurrentVersionIds,
          resultCount: b.resultCount,
          correlationId: c.get('correlationId'),
          actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
        },
        {
          boss,
          auditCapacityPolicy,
          mcpSyntheticAllowedTenantIds: options.mcpSyntheticAllowedTenantIds,
        }
      );
      if (!res.ok) {
        if (res.auditRecorded) c.set('denialAuditRecorded', true);
        return c.json(
          { error: res.message, code: res.code, accessEpoch: res.accessEpoch },
          res.status
        );
      }
      return c.json({ ok: true, accessEpoch: res.accessEpoch }, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/api-tokens', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await listApiTokens(db, c.get('authUser'));
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.get('/v1/oltp/api-tokens/:tokenId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const token = await getApiToken(db, c.get('authUser'), c.req.param('tokenId'));
      if (!token) {
        return c.json({ error: 'API token not found', code: 'API_TOKEN_NOT_FOUND' }, 404);
      }
      return c.json({ apiToken: token }, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/api-tokens', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const body = await c.req.json().catch(() => null);
    const bodyObj =
      body && typeof body === 'object' && !Array.isArray(body)
        ? (body as Record<string, unknown>)
        : null;
    const parsedIdem = parseOptionalIdempotencyKeyFromHeaderOrBody(
      c.req.header('idempotency-key'),
      bodyObj?.idempotencyKey
    );
    if (!parsedIdem.ok) {
      return c.json({ error: parsedIdem.message, code: parsedIdem.code }, 400);
    }
    try {
      const res = await createApiTokenIdempotent(
        db,
        c.get('authUser'),
        body,
        {
          idempotencyKey: parsedIdem.value,
          requireIdempotencyKey: true,
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (res.replayed) {
        c.header('Idempotency-Replayed', 'true');
        return c.json({ ok: true, ...res }, 200);
      }
      return c.json({ ok: true, token: res.token, apiToken: res.apiToken }, 201);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 422 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/api-tokens/:tokenId/rotate', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await rotateApiToken(
        db,
        c.get('authUser'),
        c.req.param('tokenId'),
        {
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json({ ok: true, ...res }, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.delete('/v1/oltp/api-tokens/:tokenId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await revokeApiToken(
        db,
        c.get('authUser'),
        c.req.param('tokenId'),
        {
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.get('/v1/oltp/files/:fileId/versions', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const limitRaw = c.req.query('limit');
    let limit: number | undefined;
    if (limitRaw !== undefined) {
      if (!/^[1-9][0-9]*$/.test(limitRaw.trim())) {
        return c.json({ error: 'Invalid limit (1..50)', code: 'INVALID_LIMIT' }, 400);
      }
      limit = Number.parseInt(limitRaw.trim(), 10);
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > 50) {
        return c.json({ error: 'Invalid limit (1..50)', code: 'INVALID_LIMIT' }, 400);
      }
    }
    const cursor = c.req.query('cursor');
    try {
      const res = await listFileVersionsWithRetention(
        db,
        c.get('authUser'),
        c.req.param('fileId'),
        limit !== undefined || cursor !== undefined ? { limit, cursor } : undefined
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.get('/v1/oltp/files/:fileId/versions/:versionId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await getFileVersionMetadata(db, c.get('authUser'), {
        fileId: c.req.param('fileId'),
        versionId: c.req.param('versionId'),
      });
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/governance/retention-guarantees', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await getRetentionGuarantees(db, c.get('authUser'));
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/governance/version-retentions/backfill', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const body = parsedBody.body as {
      fileIds?: unknown;
      folderId?: unknown;
    };
    let fileIds: string[] | undefined;
    if (body.fileIds !== undefined) {
      if (!Array.isArray(body.fileIds)) {
        return c.json(
          { error: 'fileIds must be an array of non-empty strings', code: 'INVALID_REQUEST' },
          400
        );
      }
      const normalized: string[] = [];
      for (const entry of body.fileIds) {
        if (typeof entry !== 'string' || entry.trim().length === 0) {
          return c.json(
            { error: 'fileIds must contain only non-empty strings', code: 'INVALID_REQUEST' },
            400
          );
        }
        normalized.push(entry.trim());
      }
      fileIds = normalized;
    }
    let folderId: string | undefined;
    if (body.folderId !== undefined) {
      if (typeof body.folderId !== 'string' || body.folderId.trim().length === 0) {
        return c.json(
          { error: 'folderId must be a non-empty string', code: 'INVALID_REQUEST' },
          400
        );
      }
      folderId = body.folderId.trim();
    }
    try {
      const res = await backfillVersionRetentions(
        db,
        c.get('authUser'),
        {
          fileIds,
          folderId,
          actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.get('/v1/oltp/files/:fileId/versions/:versionId/restore-preview', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await previewFileVersionRestore(db, c.get('authUser'), {
        fileId: c.req.param('fileId'),
        versionId: c.req.param('versionId'),
      });
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/files/:fileId/versions/:versionId/restore', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const body = parsedBody.body as {
      reason?: unknown;
      expectedVersion?: unknown;
      expectedCurrentVersionId?: unknown;
    };
    let reason: string | undefined;
    if (body.reason !== undefined) {
      if (typeof body.reason !== 'string') {
        return c.json({ error: 'reason must be a string', code: 'INVALID_REQUEST' }, 400);
      }
      reason = body.reason.slice(0, 500);
    }
    let expectedVersion: number | undefined;
    if (body.expectedVersion !== undefined) {
      const rawExpectedVersion = body.expectedVersion;
      const parsedExpectedVersion =
        typeof rawExpectedVersion === 'number'
          ? rawExpectedVersion
          : typeof rawExpectedVersion === 'string' && /^[1-9][0-9]*$/.test(rawExpectedVersion.trim())
            ? Number.parseInt(rawExpectedVersion.trim(), 10)
            : Number.NaN;
      if (!Number.isSafeInteger(parsedExpectedVersion) || parsedExpectedVersion < 1) {
        return c.json({ error: 'Invalid expectedVersion', code: 'INVALID_REQUEST' }, 400);
      }
      expectedVersion = parsedExpectedVersion;
    }
    let expectedCurrentVersionId: string | undefined;
    if (body.expectedCurrentVersionId !== undefined) {
      if (
        typeof body.expectedCurrentVersionId !== 'string' ||
        body.expectedCurrentVersionId.trim().length === 0
      ) {
        return c.json(
          { error: 'expectedCurrentVersionId must be a non-empty string', code: 'INVALID_REQUEST' },
          400
        );
      }
      expectedCurrentVersionId = body.expectedCurrentVersionId.trim();
    }
    try {
      const res = await restoreFileVersion(
        db,
        c.get('authUser'),
        {
          fileId: c.req.param('fileId'),
          versionId: c.req.param('versionId'),
          expectedVersion,
          expectedCurrentVersionId,
          requireExpectedVersion: true,
          reason,
          actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, syncObjectStore, auditCapacityPolicy }
      );
      if (!res.ok) {
        return c.json(
          { error: res.message, code: res.code, incidentId: res.incidentId },
          res.status
        );
      }
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 401 | 403 | 404 | 409 | 422 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/files/:fileId/versions/prune', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const body = parsedBody.body as {
      versionIds?: unknown;
      keepLatest?: unknown;
      dryRun?: unknown;
    };
    let versionIds: string[] | undefined;
    if (body.versionIds !== undefined) {
      if (!Array.isArray(body.versionIds)) {
        return c.json(
          { error: 'versionIds must be an array of non-empty strings', code: 'INVALID_REQUEST' },
          400
        );
      }
      const normalized: string[] = [];
      for (const entry of body.versionIds) {
        if (typeof entry !== 'string' || entry.trim().length === 0) {
          return c.json(
            { error: 'versionIds must contain only non-empty strings', code: 'INVALID_REQUEST' },
            400
          );
        }
        normalized.push(entry.trim());
      }
      versionIds = normalized;
    }
    let keepLatest: number | undefined;
    if (body.keepLatest !== undefined) {
      if (
        typeof body.keepLatest !== 'number' ||
        !Number.isSafeInteger(body.keepLatest) ||
        body.keepLatest < 1
      ) {
        return c.json(
          { error: 'keepLatest must be a positive integer', code: 'INVALID_REQUEST' },
          400
        );
      }
      keepLatest = body.keepLatest;
    }
    if (body.dryRun !== undefined && typeof body.dryRun !== 'boolean') {
      return c.json({ error: 'dryRun must be a boolean', code: 'INVALID_REQUEST' }, 400);
    }
    try {
      const res = await pruneOldFileVersions(
        db,
        c.get('authUser'),
        {
          fileId: c.req.param('fileId'),
          versionIds,
          keepLatest,
          dryRun: body.dryRun === true,
          actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (syncObjectStore && !res.dryRun && res.prunedCount > 0) {
        await drainStorageBlobDeletions(db, syncObjectStore, c.get('authUser').tenantId, {
          limit: Math.max(20, res.prunedCount),
        }).catch(() => undefined);
      }
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/trash/restore-preview', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const body = (await c.req.json().catch(() => null)) as {
      targetType?: unknown;
      targetId?: unknown;
      destinationFolderId?: unknown;
    } | null;
    if (
      !body ||
      (body.targetType !== 'file' && body.targetType !== 'folder') ||
      typeof body.targetId !== 'string' ||
      !body.targetId.trim()
    ) {
      return c.json({ error: 'Invalid targetType or targetId', code: 'INVALID_REQUEST' }, 400);
    }
    try {
      const res = await previewTrashRestore(db, c.get('authUser'), {
        targetType: body.targetType,
        targetId: body.targetId.trim(),
        destinationFolderId:
          typeof body.destinationFolderId === 'string'
            ? body.destinationFolderId
            : body.destinationFolderId === null
              ? null
              : undefined,
      });
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/trash/restore', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const body = (await c.req.json().catch(() => null)) as {
      targetType?: unknown;
      targetId?: unknown;
      conflictStrategy?: unknown;
      reason?: unknown;
    } | null;
    if (
      !body ||
      (body.targetType !== 'file' && body.targetType !== 'folder') ||
      typeof body.targetId !== 'string' ||
      !body.targetId.trim()
    ) {
      return c.json({ error: 'Invalid targetType or targetId', code: 'INVALID_REQUEST' }, 400);
    }
    const conflictStrategy = body.conflictStrategy === 'rename' ? 'rename' : 'fail';
    try {
      const res = await restoreFromTrash(
        db,
        c.get('authUser'),
        {
          targetType: body.targetType,
          targetId: body.targetId.trim(),
          conflictStrategy,
          reason: typeof body.reason === 'string' ? body.reason.slice(0, 500) : undefined,
          actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/trash/bulk-purge', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const body = (await c.req.json().catch(() => null)) as {
      operationId?: unknown;
      fileIds?: unknown;
      dryRun?: unknown;
      maxItemsPerPass?: unknown;
    } | null;
    if (!body || typeof body.operationId !== 'string' || !body.operationId.trim()) {
      return c.json({ error: 'operationId is required', code: 'INVALID_REQUEST' }, 400);
    }
    if (body.dryRun !== undefined && typeof body.dryRun !== 'boolean') {
      return c.json({ error: 'dryRun must be a boolean', code: 'INVALID_REQUEST' }, 400);
    }
    if (
      body.maxItemsPerPass !== undefined &&
      (typeof body.maxItemsPerPass !== 'number' ||
        !Number.isSafeInteger(body.maxItemsPerPass) ||
        body.maxItemsPerPass < 1)
    ) {
      return c.json(
        { error: 'maxItemsPerPass must be a positive integer', code: 'INVALID_REQUEST' },
        400
      );
    }
    let fileIds: string[] = [];
    if (body.fileIds !== undefined) {
      if (!Array.isArray(body.fileIds)) {
        return c.json(
          { error: 'fileIds must be an array of non-empty strings', code: 'INVALID_REQUEST' },
          400
        );
      }
      for (const entry of body.fileIds) {
        if (typeof entry !== 'string' || entry.trim().length === 0) {
          return c.json(
            { error: 'fileIds must contain only non-empty strings', code: 'INVALID_REQUEST' },
            400
          );
        }
        fileIds.push(entry.trim());
      }
    }
    if (fileIds.length > 500) {
      return c.json(
        { error: 'fileIds cannot exceed 500 entries per request', code: 'INVALID_REQUEST' },
        400
      );
    }
    try {
      const res = await executeBulkOrFolderPurge(
        db,
        c.get('authUser'),
        {
          operationId: body.operationId.trim(),
          jobKind: 'bulk_purge',
          fileIds,
          dryRun: body.dryRun === true,
          maxItemsPerPass:
            typeof body.maxItemsPerPass === 'number' ? body.maxItemsPerPass : undefined,
          actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (syncObjectStore && !res.dryRun && res.purgedCount > 0) {
        await drainStorageBlobDeletions(db, syncObjectStore, c.get('authUser').tenantId, {
          limit: Math.max(20, res.purgedCount),
        }).catch(() => undefined);
      }
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.get('/v1/oltp/trash/purge-jobs/:jobId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await getPurgeJob(db, c.get('authUser'), c.req.param('jobId'));
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.delete('/v1/oltp/folders/:folderId/purge', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const body = parsedBody.body as {
      operationId?: unknown;
      dryRun?: unknown;
      maxItemsPerPass?: unknown;
    };
    if (
      body.operationId !== undefined &&
      (typeof body.operationId !== 'string' || body.operationId.trim().length === 0)
    ) {
      return c.json(
        { error: 'operationId must be a non-empty string', code: 'INVALID_REQUEST' },
        400
      );
    }
    if (body.dryRun !== undefined && typeof body.dryRun !== 'boolean') {
      return c.json({ error: 'dryRun must be a boolean', code: 'INVALID_REQUEST' }, 400);
    }
    const rawQueryDryRun = c.req.query('dryRun');
    if (
      rawQueryDryRun !== undefined &&
      rawQueryDryRun !== 'true' &&
      rawQueryDryRun !== 'false'
    ) {
      return c.json(
        { error: 'dryRun query parameter must be "true" or "false"', code: 'INVALID_REQUEST' },
        400
      );
    }
    const queryDryRun = rawQueryDryRun !== undefined ? rawQueryDryRun === 'true' : undefined;
    if (body.dryRun !== undefined && queryDryRun !== undefined && body.dryRun !== queryDryRun) {
      return c.json(
        { error: 'Conflicting dryRun values in body and query', code: 'INVALID_REQUEST' },
        400
      );
    }
    const dryRun = body.dryRun ?? queryDryRun ?? false;
    if (
      body.maxItemsPerPass !== undefined &&
      (typeof body.maxItemsPerPass !== 'number' ||
        !Number.isSafeInteger(body.maxItemsPerPass) ||
        body.maxItemsPerPass < 1)
    ) {
      return c.json(
        { error: 'maxItemsPerPass must be a positive integer', code: 'INVALID_REQUEST' },
        400
      );
    }
    const rawQueryMax = c.req.query('maxItemsPerPass');
    let parsedQueryMax: number | undefined;
    if (rawQueryMax !== undefined) {
      if (!/^[1-9][0-9]*$/.test(rawQueryMax) || !Number.isSafeInteger(Number(rawQueryMax))) {
        return c.json(
          { error: 'maxItemsPerPass query parameter must be a positive integer', code: 'INVALID_REQUEST' },
          400
        );
      }
      parsedQueryMax = Number.parseInt(rawQueryMax, 10);
    }
    const operationId =
      typeof body.operationId === 'string'
        ? body.operationId.trim()
        : c.req.query('operationId')?.trim() || `folder-purge-${crypto.randomUUID()}`;
    try {
      const res = await executeBulkOrFolderPurge(
        db,
        c.get('authUser'),
        {
          operationId,
          jobKind: 'folder_purge',
          targetFolderId: c.req.param('folderId'),
          dryRun,
          maxItemsPerPass:
            typeof body.maxItemsPerPass === 'number' ? body.maxItemsPerPass : parsedQueryMax,
          actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (syncObjectStore && !res.dryRun && res.purgedCount > 0) {
        await drainStorageBlobDeletions(db, syncObjectStore, c.get('authUser').tenantId, {
          limit: Math.max(20, res.purgedCount),
        }).catch(() => undefined);
      }
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/governance/trash-purge/run', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const body = parsedBody.body as { maxItems?: unknown };
    if (
      body.maxItems !== undefined &&
      (typeof body.maxItems !== 'number' ||
        !Number.isSafeInteger(body.maxItems) ||
        body.maxItems < 1)
    ) {
      return c.json(
        { error: 'maxItems must be a positive integer', code: 'INVALID_REQUEST' },
        400
      );
    }
    try {
      const res = await runScheduledTrashPurgeCycle(db, c.get('authUser'), {
        boss,
        auditCapacityPolicy,
        maxItems: typeof body.maxItems === 'number' ? body.maxItems : undefined,
      });
      if (syncObjectStore && res.purgedCount > 0) {
        await drainStorageBlobDeletions(db, syncObjectStore, c.get('authUser').tenantId, {
          limit: Math.max(20, res.purgedCount),
        }).catch(() => undefined);
      }
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.get('/v1/oltp/upload-operations/:operationId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await getUploadOperation(db, c.get('authUser'), c.req.param('operationId'));
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/admin/scim-tokens', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await listScimTokens(db, c.get('authUser'));
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/admin/scim-tokens', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const body = (await c.req.json().catch(() => null)) as {
      name?: unknown;
      idpIssuer?: unknown;
      idempotencyKey?: unknown;
    } | null;
    const parsedIdem = parseOptionalIdempotencyKeyFromHeaderOrBody(
      c.req.header('idempotency-key'),
      body?.idempotencyKey
    );
    if (!parsedIdem.ok) {
      return c.json({ error: parsedIdem.message, code: parsedIdem.code }, 400);
    }
    try {
      const res = await createScimTokenIdempotent(
        db,
        c.get('authUser'),
        {
          name: body?.name,
          idpIssuer: body?.idpIssuer,
          idempotencyKey: parsedIdem.value,
          requireIdempotencyKey: true,
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (res.replayed) {
        c.header('Idempotency-Replayed', 'true');
        return c.json(res, 200);
      }
      return c.json({ token: res.token, scimToken: res.scimToken }, 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/v1/oltp/admin/scim-tokens/:tokenId/rotate', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await rotateScimToken(
        db,
        c.get('authUser'),
        {
          tokenId: c.req.param('tokenId'),
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.delete('/v1/oltp/admin/scim-tokens/:tokenId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    try {
      const res = await revokeScimToken(
        db,
        c.get('authUser'),
        {
          tokenId: c.req.param('tokenId'),
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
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
        : isActiveResource && access.accessMode !== null && (!user.apiToken || effectiveCapabilities.length > 0);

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
            const replayNow = await readDbClockTimestampInTx(tx);
            const replayAccess = await resolveTargetAccess(
              tx,
              user,
              'folder',
              replayed.replay.folderId,
              { asOf: replayNow }
            );
            if (!replayAccess || !replayAccess.exists || replayAccess.deletedAt !== null) {
              throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
            }
            if (replayAccess.accessMode !== 'full') {
              return {
                denied: {
                  action: 'folder.create.denied',
                  targetType: 'folder',
                  targetId: replayed.replay.folderId,
                  reason: 'access revoked before idempotent replay',
                  message: 'Forbidden: access to folder has been revoked',
                },
              } as const;
            }
            return { created: { ...replayed.replay, replayed: true } } as const;
          }
        }
        await lockTenantFolderHierarchy(tx, user.tenantId);
        if (parentId !== null) {
          await tx
            .selectFrom('folders')
            .select('id')
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', parentId)
            .forUpdate()
            .executeTakeFirst();
        }
        const postLockNow = await readDbClockTimestampInTx(tx);

        if (parentId !== null) {
          const access = await resolveTargetAccess(tx, user, 'folder', parentId, {
            asOf: postLockNow,
          });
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
        const folderTargetIds = [
          ...new Set([denied.targetId, ...(c.get('requestTargetIds') ?? [])].filter(Boolean)),
        ];
        try {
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
              metadata: { reason: denied.reason, targetIds: folderTargetIds },
            })
          );
        } catch {
          emitSecurityOperationalLog(
            {
              event: 'security.denial_audit_failed',
              routeTemplate: c.get('matchedRouteTemplate') ?? '/v1/oltp/folders',
              method: c.req.method,
              reasonCode: denied.reason,
              correlationId: c.get('correlationId'),
            },
            options.onSecurityOperationalLog
          );
        }
        c.set('denialAuditRecorded', true);
        return c.json({ error: denied.message, code: 'FORBIDDEN' }, 403);
      }

      return c.json(outcome.created, outcome.created.replayed ? 200 : 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 423);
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
    const parsedExpectedVersion = parseOptionalExpectedVersion(body.expectedVersion);
    if (!parsedExpectedVersion.ok) {
      return c.json(
        { error: parsedExpectedVersion.message, code: parsedExpectedVersion.code },
        400
      );
    }
    const expectedVersion = parsedExpectedVersion.value;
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
            const replayNow = await readDbClockTimestampInTx(tx);
            const replayAccess = await resolveTargetAccess(
              tx,
              user,
              'folder',
              replayed.replay.folderId,
              { asOf: replayNow }
            );
            if (!replayAccess || !replayAccess.exists || replayAccess.deletedAt !== null) {
              throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Folder not found');
            }
            if (replayAccess.accessMode !== 'full') {
              return {
                denied: {
                  action: 'folder.move.denied',
                  targetType: 'folder',
                  targetId: replayed.replay.folderId,
                  reason: 'access revoked before idempotent replay',
                  message: 'Forbidden: access to folder has been revoked',
                },
              } as const;
            }
            return { moved: { ...replayed.replay, replayed: true } } as const;
          }
        }
        await lockTenantFolderHierarchy(tx, user.tenantId);
        await lockMoveFoldersInTx(tx, user.tenantId, folderId, targetParentId);
        const postLockNow = await readDbClockTimestampInTx(tx);

        const srcAccess = await resolveTargetAccess(tx, user, 'folder', folderId, {
          asOf: postLockNow,
        });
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
          const dstAccess = await resolveTargetAccess(tx, user, 'folder', targetParentId, {
            asOf: postLockNow,
          });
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
            requireExpectedVersion: true,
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
        const folderTargetIds = [
          ...new Set([denied.targetId, ...(c.get('requestTargetIds') ?? [])].filter(Boolean)),
        ];
        try {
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
              metadata: { reason: denied.reason, targetIds: folderTargetIds },
            })
          );
        } catch {
          emitSecurityOperationalLog(
            {
              event: 'security.denial_audit_failed',
              routeTemplate: c.get('matchedRouteTemplate') ?? '/v1/oltp/folders',
              method: c.req.method,
              reasonCode: denied.reason,
              correlationId: c.get('correlationId'),
            },
            options.onSecurityOperationalLog
          );
        }
        c.set('denialAuditRecorded', true);
        return c.json({ error: denied.message, code: 'FORBIDDEN' }, 403);
      }

      return c.json(outcome.moved);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 423
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/files/search', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const rawFolderId = c.req.query('folderId');
    const folderId =
      rawFolderId === undefined
        ? undefined
        : rawFolderId === '' || rawFolderId === 'null'
          ? null
          : rawFolderId;
    const rawSubtreeAncestorId = c.req.query('subtreeAncestorId')?.trim();
    const subtreeAncestorId = rawSubtreeAncestorId || undefined;
    const rawClass = c.req.query('classification');
    let classification: ClassificationLabel | undefined;
    if (rawClass) {
      if (!VALID_CLASSIFICATIONS.has(rawClass as ClassificationLabel)) {
        return c.json({ error: 'Invalid classification filter', code: 'INVALID_REQUEST' }, 400);
      }
      classification = rawClass as ClassificationLabel;
    }

    const updatedFromRaw = c.req.query('updatedFrom');
    let updatedFrom: string | undefined;
    if (updatedFromRaw !== undefined) {
      const normalized = parseStrictRfc3339(updatedFromRaw.trim());
      if (normalized === null) {
        return c.json({ error: 'Invalid updatedFrom timestamp', code: 'INVALID_REQUEST' }, 400);
      }
      updatedFrom = normalized;
    }

    const updatedToRaw = c.req.query('updatedTo');
    let updatedTo: string | undefined;
    if (updatedToRaw !== undefined) {
      const normalized = parseStrictRfc3339(updatedToRaw.trim());
      if (normalized === null) {
        return c.json({ error: 'Invalid updatedTo timestamp', code: 'INVALID_REQUEST' }, 400);
      }
      updatedTo = normalized;
    }

    const sortByRaw = c.req.query('sortBy');
    let sortBy: DirectorySortBy | undefined;
    if (sortByRaw !== undefined) {
      if (sortByRaw !== 'name' && sortByRaw !== 'updated_at') {
        return c.json({ error: 'Invalid sortBy (name|updated_at)', code: 'INVALID_REQUEST' }, 400);
      }
      sortBy = sortByRaw;
    }
    const sortDirRaw = c.req.query('sortDir');
    let sortDir: DirectorySortDir | undefined;
    if (sortDirRaw !== undefined) {
      if (sortDirRaw !== 'asc' && sortDirRaw !== 'desc') {
        return c.json({ error: 'Invalid sortDir (asc|desc)', code: 'INVALID_REQUEST' }, 400);
      }
      sortDir = sortDirRaw;
    }

    const includeTotalCountRaw = c.req.query('includeTotalCount');
    const includeTotalCount = includeTotalCountRaw === 'false' ? false : true;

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
      const result = await withTenantTransaction(db, user.tenantId, async (tx) => {
        if (user.apiToken) {
          // Always lock token FOR SHARE and check liveness/active/non-guest/search:read
          // BEFORE any masked empty return (including folderId === null and out-of-scope folders).
          await sql`
            SELECT 1
              FROM api_tokens
             WHERE tenant_id = ${user.tenantId}
               AND id = ${user.apiToken.id}
               AND user_id = ${user.id}
               FOR SHARE
          `.execute(tx);
          const liveRow = await tx
            .selectFrom('api_tokens as t')
            .innerJoin('users as u', (join) =>
              join.onRef('u.tenant_id', '=', 't.tenant_id').onRef('u.id', '=', 't.user_id')
            )
            .select(['t.revoked_at', 't.expires_at', 't.scopes', 'u.status as user_status', 'u.user_type'])
            .where('t.tenant_id', '=', user.tenantId)
            .where('t.id', '=', user.apiToken.id)
            .where('t.user_id', '=', user.id)
            .executeTakeFirst();
          if (!liveRow || liveRow.revoked_at !== null || liveRow.expires_at.getTime() <= Date.now()) {
            throw new OltpDomainError(
              'TOKEN_EXPIRED_OR_REVOKED',
              401,
              'API token has been revoked or expired'
            );
          }
          if (liveRow.user_status !== 'active') {
            throw new OltpDomainError('ACCOUNT_SUSPENDED', 403, 'Token owner account is suspended');
          }
          if (liveRow.user_type === 'guest') {
            throw new OltpDomainError('GUEST_FORBIDDEN', 403, 'Guest accounts cannot use API tokens');
          }
          const storedScopes = parseStoredApiTokenScopes(liveRow.scopes);
          if (!tokenHasAnyScope(storedScopes, ['search:read'])) {
            throw new OltpDomainError(
              'TOKEN_SCOPE_INSUFFICIENT',
              403,
              'API token lacks required scope (search:read)'
            );
          }
          if (folderId === null) {
            return {
              items: [],
              totalCount: includeTotalCount ? 0 : null,
              nextCursor: null,
              accessEpoch: await resolveAuthzEpoch(tx, user.tenantId, user.id),
            };
          }
          const checkFolderId = subtreeAncestorId ?? (typeof folderId === 'string' ? folderId : undefined);
          if (checkFolderId !== undefined) {
            const liveToken = await verifyApiTokenLiveInTx(tx, {
              tenantId: user.tenantId,
              tokenId: user.apiToken.id,
              userId: user.id,
              requiredScope: 'search:read',
              folderId: checkFolderId,
              lockMode: 'none',
            });
            if (!liveToken.ok) {
              if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
                return {
                  items: [],
                  totalCount: includeTotalCount ? 0 : null,
                  nextCursor: null,
                  accessEpoch: await resolveAuthzEpoch(tx, user.tenantId, user.id),
                };
              }
              throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
            }
          }
        }
        return includeTotalCount
          ? listAndSearchAuthorizedFiles(tx, user, {
              folderId,
              subtreeAncestorId,
              classification,
              query: c.req.query('q'),
              updatedFrom,
              updatedTo,
              sortBy,
              sortDir,
              limit,
              cursor,
              includeTotalCount: true,
            })
          : listAndSearchAuthorizedFiles(tx, user, {
              folderId,
              subtreeAncestorId,
              classification,
              query: c.req.query('q'),
              updatedFrom,
              updatedTo,
              sortBy,
              sortDir,
              limit,
              cursor,
              includeTotalCount: false,
            });
      }, { isolationLevel: 'repeatable read' });
      return c.json(result);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 500
        );
      }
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
      if (!TIMELINE_COMMENT_CREATE_OLTP_KEYS.has(key)) {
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
    const rawBody = (await c.req.json().catch(() => null)) as {
      body?: unknown;
      expectedVersion?: unknown;
    } | null;
    if (!rawBody || typeof rawBody.body !== 'string') {
      return c.json({ error: 'body string is required', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedVersion = parseOptionalExpectedVersion(rawBody.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }

    try {
      const updated = await withTenantTransaction(db, user.tenantId, (tx) =>
        editTimelineComment(
          tx,
          user,
          {
            entryId,
            bodyText: rawBody.body,
            expectedVersion: parsedVersion.value,
            requireExpectedVersion: true,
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
          { error: err.message, code: err.code, ...(err.details ?? {}) },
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
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedVersion = parseOptionalExpectedVersionFromQueryOrBody(
      c.req.query('expectedVersion'),
      parsedBody.body.expectedVersion
    );
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }

    try {
      const deleted = await withTenantTransaction(db, user.tenantId, (tx) =>
        deleteTimelineComment(
          tx,
          user,
          {
            entryId,
            expectedVersion: parsedVersion.value,
            requireExpectedVersion: true,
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
          { error: err.message, code: err.code, ...(err.details ?? {}) },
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
    const { expectedVersion: rawExpectedVersion, ...sanitizedInput } =
      rawBody as Record<string, unknown>;
    let expectedVersion: string | undefined;
    if (
      rawExpectedVersion !== undefined &&
      rawExpectedVersion !== null &&
      rawExpectedVersion !== ''
    ) {
      const parsedVer = parseOptionalExpectedVersionString(rawExpectedVersion);
      if (!parsedVer.ok) {
        return c.json({ error: parsedVer.message, code: parsedVer.code }, 400);
      }
      expectedVersion = parsedVer.value;
    }
    let denialAuditHandled = false;
    try {
      const result = await enforceTenantPolicyUpdate(db, {
        user,
        input: sanitizedInput,
        expectedVersion,
        requireExpectedVersion: true,
        callerExpectedEpoch,
        boss,
        signal: c.req.raw.signal,
        correlationId: c.get('correlationId'),
        auditCapacityPolicy,
        onAuditHandled: () => {
          denialAuditHandled = true;
        },
        onAuditFailure: () => {
          emitSecurityOperationalLog(
            {
              event: 'security.denial_audit_failed',
              routeTemplate: '/v1/oltp/governance/tenant-policy',
              method: 'PATCH',
              reasonCode: 'GOVERNANCE_FIELD_WRITE_AUDIT_FAILED',
              correlationId: c.get('correlationId'),
            },
            options.onSecurityOperationalLog
          );
        },
      });
      const res = sendWriteEnforcementResult(result);
      if (res.status === 403 && denialAuditHandled) c.set('denialAuditRecorded', true);
      return res;
    } catch (err) {
      if (err instanceof GovernanceExpectedVersionRequiredError) {
        return c.json({ error: err.message, code: err.code }, 400);
      }
      if (err instanceof GovernanceVersionConflictError) {
        return c.json(
          { error: err.message, code: err.code, currentVersion: err.currentVersion },
          409
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/governance/tenant-policy/external-share-expiry', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    try {
      const policy = await getExternalShareExpiryPolicy(db, {
        user,
        callerExpectedEpoch,
      });
      return c.json(policy, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/governance/tenant-policy/external-share-expiry/preview', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    const rawBody = await c.req.json().catch(() => null);
    if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
      return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
    }
    const body = rawBody as { mode?: unknown; maxDays?: unknown; limit?: unknown; cursor?: unknown };
    if (!isExternalShareExpiryMode(body.mode)) {
      return c.json(
        { error: 'mode must be one of required, optional, disabled', code: 'INVALID_REQUEST' },
        400
      );
    }
    const parsedMaxDays =
      body.maxDays === undefined
        ? { ok: true as const, value: null }
        : parseExternalShareMaxExpiryDays(body.maxDays);
    if (!parsedMaxDays.ok) {
      return c.json({ error: parsedMaxDays.message, code: parsedMaxDays.code }, 400);
    }
    let limit: number | undefined;
    if (body.limit !== undefined) {
      if (typeof body.limit !== 'number' || !Number.isSafeInteger(body.limit)) {
        return c.json({ error: 'limit must be an integer between 1 and 200', code: 'INVALID_REQUEST' }, 400);
      }
      limit = body.limit;
    }
    let cursor: string | undefined;
    if (body.cursor !== undefined && body.cursor !== null && body.cursor !== '') {
      if (typeof body.cursor !== 'string') {
        return c.json({ error: 'cursor must be a string', code: 'INVALID_REQUEST' }, 400);
      }
      cursor = body.cursor;
    }
    try {
      const preview = await previewExternalShareExpiryPolicyChange(db, {
        user,
        callerExpectedEpoch,
        mode: body.mode,
        maxDays: parsedMaxDays.value,
        limit,
        cursor,
      });
      return c.json(preview, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.patch('/v1/oltp/governance/tenant-policy/external-share-expiry', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const callerExpectedEpoch =
      c.req.header('x-accesskit-expected-epoch')?.trim() || undefined;
    const rawBody = await c.req.json().catch(() => null);
    if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
      return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
    }
    const body = rawBody as {
      mode?: unknown;
      maxDays?: unknown;
      reason?: unknown;
      backfillExpiresAt?: unknown;
      expectedVersion?: unknown;
      expectedImpactDigest?: unknown;
    };
    if (!isExternalShareExpiryMode(body.mode)) {
      return c.json(
        { error: 'mode must be one of required, optional, disabled', code: 'INVALID_REQUEST' },
        400
      );
    }
    const parsedMaxDays =
      body.maxDays === undefined
        ? { ok: true as const, value: null }
        : parseExternalShareMaxExpiryDays(body.maxDays);
    if (!parsedMaxDays.ok) {
      return c.json({ error: parsedMaxDays.message, code: parsedMaxDays.code }, 400);
    }
    const parsedBackfill = parseOptionalShareExpiresAt(body.backfillExpiresAt);
    if (!parsedBackfill.ok) {
      return c.json({ error: parsedBackfill.message, code: parsedBackfill.code }, 400);
    }
    if (
      body.reason !== undefined &&
      body.reason !== null &&
      typeof body.reason !== 'string'
    ) {
      return c.json(
        { error: 'reason must be a string or null', code: 'INVALID_REQUEST' },
        400
      );
    }
    let expectedVersion: string | undefined;
    if (
      body.expectedVersion !== undefined &&
      body.expectedVersion !== null &&
      body.expectedVersion !== ''
    ) {
      const parsedVer = parseOptionalExpectedVersionString(body.expectedVersion);
      if (!parsedVer.ok) {
        return c.json({ error: parsedVer.message, code: parsedVer.code }, 400);
      }
      expectedVersion = parsedVer.value;
    }
    let expectedImpactDigest: string | undefined;
    if (
      body.expectedImpactDigest !== undefined &&
      body.expectedImpactDigest !== null &&
      body.expectedImpactDigest !== ''
    ) {
      if (typeof body.expectedImpactDigest !== 'string') {
        return c.json(
          { error: 'expectedImpactDigest must be a string', code: 'INVALID_REQUEST' },
          400
        );
      }
      expectedImpactDigest = body.expectedImpactDigest.trim();
    }
    try {
      const updated = await updateExternalShareExpiryPolicy(db, {
        user,
        callerExpectedEpoch,
        expectedVersion,
        expectedImpactDigest,
        mode: body.mode,
        maxDays: parsedMaxDays.value,
        reason: body.reason,
        backfillExpiresAt: parsedBackfill.value,
        boss,
        correlationId: c.get('correlationId'),
        auditCapacityPolicy,
      });
      return c.json(updated, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        return c.json({ error: err.message, code: err.code }, 503);
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/governance/share-grants/:grantId/revoke', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const grantId = validateTargetId(c.req.param('grantId'));
    if (!grantId) {
      return c.json({ error: 'Invalid grantId', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedIdempotencyKey = parseOptionalIdempotencyKeyFromHeader(
      c.req.header('idempotency-key')
    );
    if (!parsedIdempotencyKey.ok) {
      return c.json(
        { error: parsedIdempotencyKey.message, code: parsedIdempotencyKey.code },
        400
      );
    }
    try {
      const revoked = await revokeFileShareGrantById(
        db,
        { boss, auditCapacityPolicy },
        {
          user,
          ipAddress: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() || '127.0.0.1',
          correlationId: c.get('correlationId'),
        },
        { grantId, idempotencyKey: parsedIdempotencyKey.value }
      );
      if (revoked.replayed) {
        c.header('Idempotency-Replayed', 'true');
      }
      const { replayed: _replayed, ...shareGrantDto } = revoked;
      return c.json({ shareGrant: shareGrantDto }, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        return c.json({ error: err.message, code: err.code }, 503);
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 500 | 503
        );
      }
      throw err;
    }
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
    const { expectedVersion: rawExpectedVersion, ...sanitizedInput } =
      rawBody as Record<string, unknown>;
    let expectedVersion: string | undefined;
    if (
      rawExpectedVersion !== undefined &&
      rawExpectedVersion !== null &&
      rawExpectedVersion !== ''
    ) {
      const parsedVer = parseOptionalExpectedVersionString(rawExpectedVersion);
      if (!parsedVer.ok) {
        return c.json({ error: parsedVer.message, code: parsedVer.code }, 400);
      }
      expectedVersion = parsedVer.value;
    }
    let denialAuditHandled = false;
    try {
      const result = await enforceDlpRuleUpdate(db, {
        user,
        ruleId,
        input: sanitizedInput,
        expectedVersion,
        requireExpectedVersion: true,
        callerExpectedEpoch,
        boss,
        signal: c.req.raw.signal,
        correlationId: c.get('correlationId'),
        auditCapacityPolicy,
        onAuditHandled: () => {
          denialAuditHandled = true;
        },
        onAuditFailure: () => {
          emitSecurityOperationalLog(
            {
              event: 'security.denial_audit_failed',
              routeTemplate: '/v1/oltp/governance/dlp-rules/:ruleId',
              method: 'PATCH',
              reasonCode: 'GOVERNANCE_FIELD_WRITE_AUDIT_FAILED',
              correlationId: c.get('correlationId'),
            },
            options.onSecurityOperationalLog
          );
        },
      });
      const res = sendWriteEnforcementResult(result);
      if (res.status === 403 && denialAuditHandled) c.set('denialAuditRecorded', true);
      return res;
    } catch (err) {
      if (err instanceof GovernanceExpectedVersionRequiredError) {
        return c.json({ error: err.message, code: err.code }, 400);
      }
      if (err instanceof GovernanceVersionConflictError) {
        return c.json(
          { error: err.message, code: err.code, currentVersion: err.currentVersion },
          409
        );
      }
      throw err;
    }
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
      correlationId: c.get('correlationId'),
      onAuditFailure: () => {
        emitSecurityOperationalLog(
          {
            event: 'security.denial_audit_failed',
            routeTemplate: '/v1/oltp/files/:fileId/governance',
            method: 'GET',
            reasonCode: 'FILES_CLOSURE_ACL_DENIED',
            correlationId: c.get('correlationId'),
          },
          options.onSecurityOperationalLog
        );
      },
      signal: c.req.raw.signal,
    });
    if (result.status === 'not_found') {
      c.header('Cache-Control', 'private, no-store');
      return c.json({ error: 'File not found', code: 'NOT_FOUND' }, 404);
    }
    if (result.status === 'acl_denied') {
      if (result.auditRecorded) c.set('denialAuditRecorded', true);
      c.header('Cache-Control', 'private, no-store');
      return c.json(
        { error: result.reason, code: 'FILES_ACL_DENIED' },
        403
      );
    }
    return sendReadEnforcementResult(result.enforcement);
  });

  app.delete('/v1/oltp/files/:fileId/purge', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const fileId = c.req.param('fileId');
    try {
      const outcome = await withTenantTransaction(db, user.tenantId, (tx) =>
        purgeTrashedFileInTx(
          tx,
          user,
          {
            fileId,
            actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if (!outcome.purged) {
        return c.json(
          {
            error: outcome.message,
            code: outcome.code,
            protection: outcome.protection,
          },
          outcome.status
        );
      }
      if (
        (outcome.legacyObjectKeysToDelete.length > 0 ||
          outcome.noteAttachmentKeysToDelete.length > 0) &&
        (syncObjectStore || noteAttachmentStore?.deleteObject)
      ) {
        // Immediate best-effort drain using durable fenced tombstones committed inside the purge TX.
        // Any failure or unconfigured store remains queued in `storage_blob_deletions` for CasGcWorker retry.
        await drainStorageBlobDeletions(db, syncObjectStore, user.tenantId, {
          noteAttachmentStore,
        }).catch(() => undefined);
      }
      return c.json(
        {
          purged: true,
          fileId: outcome.fileId,
          dereferencedBlobCount: outcome.dereferencedBlobCount,
          gcScheduledCount: outcome.gcScheduledCount,
        },
        200
      );
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        throw err;
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 422 | 423 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/storage/stats', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    if (!isTenantAdmin(user)) {
      return c.json(
        { error: 'Forbidden: tenant admin role required', code: 'FORBIDDEN' },
        403
      );
    }
    try {
      const stats = await withTenantTransaction(db, user.tenantId, (tx) =>
        getTenantStorageStatsInTx(tx, user.tenantId)
      );
      return c.json(stats, 200);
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

  app.post('/v1/oltp/storage/stats/reconcile', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    if (!isTenantAdmin(user)) {
      return c.json(
        { error: 'Forbidden: tenant admin role required', code: 'FORBIDDEN' },
        403
      );
    }
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        reconcileTenantStorageStatsInTx(tx, user.tenantId, {
          actor: user,
          actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() || undefined,
          correlationId: c.get('correlationId'),
          auditCapacityPolicy,
          boss,
        })
      );
      return c.json(result, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        throw err;
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/storage/duplicates', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const limitRaw = c.req.query('limit');
    if (limitRaw !== undefined && !/^\d+$/.test(limitRaw)) {
      return c.json({ error: 'Invalid limit (1..200)', code: 'INVALID_LIMIT' }, 400);
    }
    const limit = limitRaw !== undefined ? Number.parseInt(limitRaw, 10) : 50;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200) {
      return c.json({ error: 'Invalid limit (1..200)', code: 'INVALID_LIMIT' }, 400);
    }
    try {
      const groups = await withTenantTransaction(db, user.tenantId, (tx) =>
        listAuthorizedDuplicateFilesInTx(tx, user, { limit })
      );
      return c.json({ groups }, 200);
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

  app.post('/v1/oltp/storage/gc/run', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    if (!isTenantAdmin(user)) {
      return c.json(
        { error: 'Forbidden: tenant admin role required', code: 'FORBIDDEN' },
        403
      );
    }
    if (!syncObjectStore) {
      return c.json(
        { error: 'Sync object store is not configured', code: 'SYNC_STORE_UNCONFIGURED' },
        503
      );
    }
    const rawText = await c.req.text();
    let parsedBody: Record<string, unknown> = {};
    if (rawText.trim().length > 0) {
      let decoded: unknown;
      try {
        decoded = JSON.parse(rawText);
      } catch {
        return c.json({ error: 'Invalid JSON payload', code: 'INVALID_REQUEST' }, 400);
      }
      if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) {
        return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
      }
      parsedBody = decoded as Record<string, unknown>;
    }
    let limit: number | undefined;
    if (parsedBody.limit !== undefined) {
      if (
        typeof parsedBody.limit !== 'number' ||
        !Number.isSafeInteger(parsedBody.limit) ||
        parsedBody.limit < 1 ||
        parsedBody.limit > 500
      ) {
        return c.json({ error: 'limit must be an integer between 1 and 500', code: 'INVALID_REQUEST' }, 400);
      }
      limit = parsedBody.limit;
    }
    if (
      parsedBody.ignoreGracePeriod !== undefined &&
      typeof parsedBody.ignoreGracePeriod !== 'boolean'
    ) {
      return c.json({ error: 'ignoreGracePeriod must be a boolean', code: 'INVALID_REQUEST' }, 400);
    }
    const ignoreGracePeriod = parsedBody.ignoreGracePeriod === true;
    try {
      const result = await runTenantCasGcCycle(
        db,
        syncObjectStore,
        user.tenantId,
        {
          limit,
          ignoreGracePeriod,
          actorId: user.id,
          correlationId: c.get('correlationId'),
          auditCapacityPolicy,
          noteAttachmentStore,
        },
        boss
      );
      return c.json(result, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        throw err;
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500 | 503
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/governance/legal-holds', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const statusRaw = c.req.query('status')?.trim();
    if (statusRaw && statusRaw !== 'active' && statusRaw !== 'released') {
      return c.json({ error: 'Invalid status filter', code: 'INVALID_REQUEST' }, 400);
    }
    try {
      const legalHolds = await withTenantTransaction(db, user.tenantId, (tx) =>
        listLegalHoldsInTx(tx, user, statusRaw ? { status: statusRaw as LegalHoldStatus } : undefined)
      );
      return c.json({ legalHolds }, 200);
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

  app.post('/v1/oltp/governance/legal-holds', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const body = (await c.req.json().catch(() => null)) as {
      name?: unknown;
      reason?: unknown;
      targetType?: unknown;
      targetId?: unknown;
      idempotencyKey?: unknown;
    } | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedIdem = parseOptionalIdempotencyKeyFromHeaderOrBody(
      c.req.header('idempotency-key'),
      body.idempotencyKey
    );
    if (!parsedIdem.ok) {
      return c.json({ error: parsedIdem.message, code: parsedIdem.code }, 400);
    }
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        createLegalHoldWithIdempotencyInTx(
          tx,
          user,
          {
            name: body.name,
            reason: body.reason,
            targetType: body.targetType,
            targetId: body.targetId,
            idempotencyKey: parsedIdem.value,
            requireIdempotencyKey: true,
            actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if (result.replayed) {
        c.header('Idempotency-Replayed', 'true');
        return c.json(result, 200);
      }
      return c.json({ legalHold: result.legalHold }, 201);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        throw err;
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/governance/legal-holds/:holdId/release', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const holdId = c.req.param('holdId');
    try {
      const legalHold = await withTenantTransaction(db, user.tenantId, (tx) =>
        releaseLegalHoldInTx(
          tx,
          user,
          {
            holdId,
            actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      return c.json({ legalHold }, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        throw err;
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/governance/retention-policies', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    try {
      const retentionPolicies = await withTenantTransaction(db, user.tenantId, (tx) =>
        listRetentionPoliciesInTx(tx, user)
      );
      return c.json({ retentionPolicies }, 200);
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

  app.post('/v1/oltp/governance/retention-policies', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const body = (await c.req.json().catch(() => null)) as {
      name?: unknown;
      targetType?: unknown;
      targetValue?: unknown;
      retentionDays?: unknown;
      enabled?: unknown;
      idempotencyKey?: unknown;
    } | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedIdem = parseOptionalIdempotencyKeyFromHeaderOrBody(
      c.req.header('idempotency-key'),
      body.idempotencyKey
    );
    if (!parsedIdem.ok) {
      return c.json({ error: parsedIdem.message, code: parsedIdem.code }, 400);
    }
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        createRetentionPolicyWithIdempotencyInTx(
          tx,
          user,
          {
            name: body.name,
            targetType: body.targetType,
            targetValue: body.targetValue,
            retentionDays: body.retentionDays,
            enabled: body.enabled,
            idempotencyKey: parsedIdem.value,
            requireIdempotencyKey: true,
            actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if (result.replayed) {
        c.header('Idempotency-Replayed', 'true');
        return c.json(result, 200);
      }
      return c.json({ retentionPolicy: result.retentionPolicy }, 201);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        throw err;
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.patch('/v1/oltp/governance/retention-policies/:policyId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const policyId = c.req.param('policyId');
    const body = (await c.req.json().catch(() => null)) as {
      name?: unknown;
      retentionDays?: unknown;
      enabled?: unknown;
      expectedVersion?: unknown;
    } | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedVersion = parseOptionalExpectedVersionString(body.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    try {
      const retentionPolicy = await withTenantTransaction(db, user.tenantId, (tx) =>
        updateRetentionPolicyInTx(
          tx,
          user,
          {
            policyId,
            name: body.name,
            retentionDays: body.retentionDays,
            enabled: body.enabled,
            expectedVersion: parsedVersion.value,
            requireExpectedVersion: true,
            actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      return c.json({ retentionPolicy }, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        throw err;
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.delete('/v1/oltp/governance/retention-policies/:policyId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const policyId = c.req.param('policyId');
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedVersion = parseOptionalExpectedVersionStringFromQueryOrBody(
      c.req.query('expectedVersion'),
      parsedBody.body.expectedVersion
    );
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    try {
      const res = await withTenantTransaction(db, user.tenantId, (tx) =>
        deleteRetentionPolicyInTx(
          tx,
          user,
          {
            policyId,
            expectedVersion: parsedVersion.value,
            requireExpectedVersion: true,
            actorIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) {
        throw err;
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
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
          err.status as 400 | 401 | 403 | 404 | 409 | 422 | 500 | 503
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
      req: { header: (name: string) => string | undefined; method: string };
      get: {
        (key: 'correlationId'): string;
        (key: 'requestTargetIds'): string[] | undefined;
        (key: 'matchedRouteTemplate'): string | undefined;
      };
      set: (key: 'denialAuditRecorded', value: boolean) => void;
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
    const noteTargetIds = [
      ...new Set([denied.targetId, ...(c.get('requestTargetIds') ?? [])].filter(Boolean)),
    ];
    try {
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
          metadata: { reason: denied.reason, targetIds: noteTargetIds },
        })
      );
    } catch {
      emitSecurityOperationalLog(
        {
          event: 'security.denial_audit_failed',
          routeTemplate: c.get('matchedRouteTemplate') ?? '/v1/oltp/notes',
          method: c.req.method,
          reasonCode: denied.reason,
          correlationId: c.get('correlationId'),
        },
        options.onSecurityOperationalLog
      );
    }
    c.set('denialAuditRecorded', true);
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
    const parsedVersion = parseOptionalExpectedVersion(body.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    const expectedVersion = parsedVersion.value;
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
            requireExpectedVersion: true,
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
    const parsedVersion = parseOptionalExpectedVersion(rawBody?.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    const expectedVersion = parsedVersion.value;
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
            requireExpectedVersion: true,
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
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedVersion = parseOptionalExpectedVersionFromQueryOrBody(
      c.req.query('expectedVersion'),
      parsedBody.body.expectedVersion
    );
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    try {
      const res = await withTenantTransaction(db, user.tenantId, (tx) =>
        softDeleteFilesNote(
          tx,
          user,
          {
            fileId,
            expectedVersion: parsedVersion.value,
            requireExpectedVersion: true,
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
          { error: err.message, code: err.code, ...(err.details ?? {}) },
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

    const parsedIdem = parseOptionalIdempotencyKeyFromHeader(c.req.header('idempotency-key'));
    if (!parsedIdem.ok) {
      return c.json({ error: parsedIdem.message, code: parsedIdem.code }, 400);
    }

    try {
      const record = await uploadNoteAttachmentWithStore(
        db,
        noteAttachmentStore,
        user,
        {
          fileId,
          fileName,
          declaredMimeType,
          bytes,
          idempotencyKey: parsedIdem.value,
          requireIdempotencyKey: true,
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
          auditCapacityPolicy,
        },
        boss
      );
      if ('denied' in record) {
        return recordNoteDenialAndRespond(c, user, record.denied);
      }
      if (record.replayed) {
        c.header('Idempotency-Replayed', 'true');
        return c.json({ ...record, replayed: true, currentState: 'active' }, 200);
      }
      const { replayed: _replayed, ...dto } = record;
      return c.json(dto, 201);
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
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/v1/oltp/governance/rules',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                options.onSecurityOperationalLog
              );
            },
          },
          boss
        )
      );
      if ('denied' in result) {
        if (result.auditRecorded) c.set('denialAuditRecorded', true);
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
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/v1/oltp/governance/workflows',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                options.onSecurityOperationalLog
              );
            },
          },
          boss
        )
      );
      if ('denied' in result) {
        if (result.auditRecorded) c.set('denialAuditRecorded', true);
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
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/v1/oltp/governance/events',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                options.onSecurityOperationalLog
              );
            },
          },
          boss
        )
      );
      if ('denied' in result) {
        if (result.auditRecorded) c.set('denialAuditRecorded', true);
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
        if (result.auditRecorded) c.set('denialAuditRecorded', true);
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
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/v1/oltp/governance/operations/:operationId/cancel',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                options.onSecurityOperationalLog
              );
            },
          },
          boss
        )
      );
      if ('denied' in result) {
        if (result.auditRecorded) c.set('denialAuditRecorded', true);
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
        if (result.auditRecorded) c.set('denialAuditRecorded', true);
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
      expectedTargetVersion?: unknown;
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
    const parsedTargetVersion = parseOptionalExpectedTargetVersion(body.expectedTargetVersion);
    if (!parsedTargetVersion.ok) {
      return c.json(
        { error: parsedTargetVersion.message, code: parsedTargetVersion.code },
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
            expectedTargetVersion: parsedTargetVersion.value,
            requireExpectedVersion: true,
            reason,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/v1/oltp/governance/approvals/:requestId/decide',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                options.onSecurityOperationalLog
              );
            },
          },
          boss
        )
      );
      if ('denied' in result) {
        if (result.auditRecorded) c.set('denialAuditRecorded', true);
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
          { error: err.message, code: err.code, ...(err.details ?? {}) },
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
      versionId?: unknown;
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
    if (
      body.versionId !== undefined &&
      (typeof body.versionId !== 'string' || body.versionId.trim().length === 0)
    ) {
      return c.json(
        { error: 'versionId must be a non-empty string when provided', code: 'INVALID_REQUEST' },
        400
      );
    }
    const versionId =
      typeof body.versionId === 'string' ? body.versionId.trim() : undefined;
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
            versionId,
            ttlSeconds,
            gatewayBaseUrl: dataPlane.gatewayBaseUrl,
            ticketSecret: dataPlane.ticketSecret,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/v1/oltp/files/:fileId/delivery-ticket',
                  method: 'POST',
                  reasonCode: 'delivery_ticket_denied',
                  correlationId: c.get('correlationId'),
                },
                options.onSecurityOperationalLog
              );
            },
          },
          boss
        )
      );
      if ('denied' in outcome) {
        if (outcome.auditRecorded) c.set('denialAuditRecorded', true);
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
          err.status as 400 | 401 | 403 | 404 | 409 | 422 | 500 | 503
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
          err.status as 400 | 401 | 403 | 404 | 409 | 422 | 500 | 503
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
      classification?: unknown;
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
    const parsedClassification = normalizeRequestedClassification(body.classification);
    if (!parsedClassification.ok) {
      return c.json(
        { error: parsedClassification.message, code: parsedClassification.code },
        400
      );
    }
    try {
      await withTenantTransaction(db, user.tenantId, (tx) =>
        cleanupExpiredUploadOperations(tx, user.tenantId)
      ).catch(() => undefined);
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
              classification: parsedClassification.value,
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
      if (err instanceof UploadClassificationRejectedError) {
        await withTenantTransaction(db, user.tenantId, async (tx) => {
          const rejectOpId = `upcls-reject-${crypto.randomUUID()}`;
          const clsScope: AuditScopeSnapshot = {
            tenantId: user.tenantId,
            targetType: 'folder',
            targetId: err.folderId,
            actorId: user.id,
            capturedAt: new Date().toISOString(),
          };
          await recordAuditLog(tx, {
            tenantId: user.tenantId,
            operationId: rejectOpId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: c.req.header('x-forwarded-for') ?? undefined,
            action: 'upload.classification_rejected',
            targetType: 'folder',
            targetId: err.folderId,
            status: 'blocked',
            scopeSnapshot: clsScope,
            correlationId: c.get('correlationId'),
            metadata: {
              folderId: err.folderId,
              policyVersion: err.policyVersion,
              decisionReason: err.decisionReason,
              errorCode: err.code,
            },
          });
          await enqueueOutboxEvent(
            tx,
            {
              tenantId: user.tenantId,
              operationId: rejectOpId,
              eventType: 'upload.classification_rejected',
              sink: 'retraced',
              scopeSnapshot: clsScope,
              payload: {
                actorId: user.id,
                folderId: err.folderId,
                policyVersion: err.policyVersion,
                decisionReason: err.decisionReason,
                errorCode: err.code,
                status: 'blocked',
              },
            },
            boss,
            { capacityPolicy: auditCapacityPolicy }
          );
        }).catch(() => undefined);
        return c.json(
          {
            error: err.message,
            code: err.code,
            policyVersion: err.policyVersion,
            decisionReason: err.decisionReason,
          },
          err.status as 400 | 422
        );
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 422 | 500 | 503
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
          const reclaimed = await withTenantTransaction(db, user.tenantId, async (tx) => {
            const keys = await cleanupExpiredSyncUploadSessions(tx, user.tenantId);
            await cleanupExpiredUploadOperations(tx, user.tenantId);
            return keys;
          }).catch(() => [] as string[]);
          for (const key of reclaimed) {
            await syncObjectStore.deleteSessionChunks(key).catch(() => undefined);
          }
        } else if (
          err.code === 'TOKEN_EXPIRED_OR_REVOKED' ||
          err.code === 'TOKEN_SCOPE_INSUFFICIENT' ||
          err.code === 'TOKEN_FOLDER_OUT_OF_SCOPE' ||
          err.code === 'TOKEN_INVALID_SCOPE' ||
          err.code === 'AUTHZ_EPOCH_STALE' ||
          err.code === 'FORBIDDEN'
        ) {
          const abortedKey = await withTenantTransaction(db, user.tenantId, async (tx) => {
            let abortQuery = tx
              .updateTable('sync_upload_sessions')
              .set({ status: 'aborted', updated_at: new Date() })
              .where('tenant_id', '=', user.tenantId)
              .where('id', '=', sessionId)
              .where('actor_id', '=', user.id)
              .where('status', '=', 'open');
            abortQuery = user.apiToken
              ? abortQuery.where('api_token_id', '=', user.apiToken.id)
              : abortQuery.where('api_token_id', 'is', null);
            const aborted = await abortQuery.returning('id').executeTakeFirst();
            return aborted ? `${user.tenantId}/${sessionId}` : null;
          }).catch(() => null);
          if (abortedKey) {
            await syncObjectStore.deleteSessionChunks(abortedKey).catch(() => undefined);
          }
        }
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 422 | 500 | 503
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
    let orphanObjectKey: string | undefined;
    let aiJobToSchedule: AiClassifyQueuePayload | null = null;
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
          orphanObjectKey = out.orphanObjectKey;
          aiJobToSchedule = out.aiJobToSchedule ?? null;
          return out;
        });
      void savedKey;
      if (cleanupSessionKey) {
        await syncObjectStore.deleteSessionChunks(cleanupSessionKey).catch(() => undefined);
      }
      if (orphanObjectKey) {
        await syncObjectStore.deleteObject(orphanObjectKey).catch(() => undefined);
      }
      if (result.status === 'conflict') {
        return c.json(result, 409);
      }
      if (aiJobToSchedule) {
        await dispatchAiClassificationJobQueue(boss, aiJobToSchedule);
      }
      return c.json(result, 200);
    } catch (err) {
      if (writtenObjectKey) {
        // Guard against ambiguous COMMIT errors: only delete if DB confirms the blob row is NOT committed (`C-3`).
        const stillCommitted = await isCasBlobCommittedInDb(
          db,
          user.tenantId,
          writtenObjectKey
        ).catch(() => true);
        if (!stillCommitted) {
          await syncObjectStore.deleteObject(writtenObjectKey).catch(() => undefined);
        }
      }
      if (orphanObjectKey) {
        await syncObjectStore.deleteObject(orphanObjectKey).catch(() => undefined);
      }
      if (err instanceof OltpDomainError) {
        if (err.code === 'UPLOAD_SESSION_EXPIRED') {
          const reclaimed = await withTenantTransaction(db, user.tenantId, async (tx) => {
            const keys = await cleanupExpiredSyncUploadSessions(tx, user.tenantId);
            await cleanupExpiredUploadOperations(tx, user.tenantId);
            return keys;
          }).catch(() => [] as string[]);
          for (const key of reclaimed) {
            await syncObjectStore.deleteSessionChunks(key).catch(() => undefined);
          }
        } else if (
          err.code === 'CLASSIFICATION_REQUIRED' ||
          err.code === 'CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION' ||
          err.code === 'TOKEN_EXPIRED_OR_REVOKED' ||
          err.code === 'TOKEN_SCOPE_INSUFFICIENT' ||
          err.code === 'TOKEN_FOLDER_OUT_OF_SCOPE' ||
          err.code === 'TOKEN_INVALID_SCOPE' ||
          err.code === 'AUTHZ_EPOCH_STALE' ||
          err.code === 'FORBIDDEN'
        ) {
          const abortedKey = await withTenantTransaction(db, user.tenantId, async (tx) => {
            if (err instanceof UploadClassificationRejectedError) {
              const rejectOpId = `upcls-reject-${crypto.randomUUID()}`;
              const clsScope: AuditScopeSnapshot = {
                tenantId: user.tenantId,
                targetType: 'folder',
                targetId: err.folderId,
                actorId: user.id,
                capturedAt: new Date().toISOString(),
              };
              await recordAuditLog(tx, {
                tenantId: user.tenantId,
                operationId: rejectOpId,
                actorId: user.id,
                actorEmail: user.email,
                actorIp: c.req.header('x-forwarded-for') ?? undefined,
                action: 'upload.classification_rejected',
                targetType: 'folder',
                targetId: err.folderId,
                status: 'blocked',
                scopeSnapshot: clsScope,
                correlationId: c.get('correlationId'),
                metadata: {
                  folderId: err.folderId,
                  policyVersion: err.policyVersion,
                  decisionReason: err.decisionReason,
                  errorCode: err.code,
                },
              });
              await enqueueOutboxEvent(
                tx,
                {
                  tenantId: user.tenantId,
                  operationId: rejectOpId,
                  eventType: 'upload.classification_rejected',
                  sink: 'retraced',
                  scopeSnapshot: clsScope,
                  payload: {
                    actorId: user.id,
                    folderId: err.folderId,
                    policyVersion: err.policyVersion,
                    decisionReason: err.decisionReason,
                    errorCode: err.code,
                    status: 'blocked',
                  },
                },
                boss,
                { capacityPolicy: auditCapacityPolicy }
              );
            }
            let abortQuery = tx
              .updateTable('sync_upload_sessions')
              .set({ status: 'aborted', updated_at: new Date() })
              .where('tenant_id', '=', user.tenantId)
              .where('id', '=', sessionId)
              .where('actor_id', '=', user.id)
              .where('status', '=', 'open');
            abortQuery = user.apiToken
              ? abortQuery.where('api_token_id', '=', user.apiToken.id)
              : abortQuery.where('api_token_id', 'is', null);
            const aborted = await abortQuery.returning('id').executeTakeFirst();
            return aborted ? `${user.tenantId}/${sessionId}` : null;
          }).catch(() => null);
          if (abortedKey) {
            await syncObjectStore.deleteSessionChunks(abortedKey).catch(() => undefined);
          }
        }
        if (err instanceof UploadClassificationRejectedError) {
          return c.json(
            {
              error: err.message,
              code: err.code,
              policyVersion: err.policyVersion,
              decisionReason: err.decisionReason,
            },
            err.status as 400 | 422
          );
        }
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 422 | 500 | 503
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
          err.status as 400 | 401 | 403 | 404 | 409 | 422 | 500 | 503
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
          excerptSource: 'caller_supplied',
          preferredRouteId:
            typeof body.preferredRouteId === 'string' ? body.preferredRouteId : undefined,
          allowExternalPreferredRoute: isTenantAdmin(user),
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, aiRuntime, auditCapacityPolicy }
      );
      return c.json(suggestion, suggestion.replayed ? 200 : 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        if (err.auditRecorded) c.set('denialAuditRecorded', true);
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
    const body = (await c.req.json().catch(() => null)) as {
      decision?: unknown;
      expectedVersion?: unknown;
    } | null;
    if (!body || (body.decision !== 'accept' && body.decision !== 'reject')) {
      return c.json(
        { error: 'decision must be "accept" or "reject"', code: 'INVALID_REQUEST' },
        400
      );
    }
    const parsedVersion = parseOptionalExpectedVersionString(body.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    try {
      const result = await decideAiClassificationSuggestion(
        db,
        user,
        {
          suggestionId,
          decision: body.decision,
          expectedVersion: parsedVersion.value,
          requireExpectedVersion: true,
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(result, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 423 | 500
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
    const parsedVersion = parseOptionalExpectedVersionString(body.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    try {
      const updated = await manualClassifyFile(
        db,
        user,
        {
          fileId,
          classification: body.classification as ClassificationLabel,
          expectedVersion: parsedVersion.value,
          requireExpectedVersion: true,
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(updated, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 423 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/files/:fileId/classification-status', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    try {
      const res = await getFileClassificationStatus(db, user, c.req.param('fileId'));
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/governance/folder-ai-policies', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    try {
      const res = await listFolderAiPolicies(db, user, {
        boss,
        aiRuntime,
        auditCapacityPolicy,
      });
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.get('/v1/oltp/governance/folder-ai-policies/:folderId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    try {
      const res = await getFolderAiPolicyView(db, user, c.req.param('folderId'), {
        boss,
        aiRuntime,
        auditCapacityPolicy,
      });
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.put('/v1/oltp/governance/folder-ai-policies/:folderId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'Invalid JSON body', code: 'INVALID_REQUEST' }, 400);
    }
    const { expectedVersion: rawExpectedVersion, ...policyBody } = body;
    let expectedVersion: number | undefined;
    if (
      rawExpectedVersion !== undefined &&
      rawExpectedVersion !== null &&
      rawExpectedVersion !== ''
    ) {
      const parsedVer = parseOptionalNonNegativeExpectedVersion(rawExpectedVersion);
      if (!parsedVer.ok) {
        return c.json({ error: parsedVer.message, code: parsedVer.code }, 400);
      }
      expectedVersion = parsedVer.value;
    }
    try {
      const res = await upsertFolderAiPolicy(
        db,
        user,
        {
          folderId: c.req.param('folderId'),
          rawBody: policyBody,
          expectedVersion,
          requireExpectedVersion: true,
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, aiRuntime, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        if (err.status === 403) c.set('denialAuditRecorded', true);
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 401 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.delete('/v1/oltp/governance/folder-ai-policies/:folderId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const rawQueryVer = c.req.query('expectedVersion');
    const rawBodyVer = parsedBody.body.expectedVersion;
    const hasVer =
      (rawQueryVer !== undefined && rawQueryVer !== '') ||
      (rawBodyVer !== undefined && rawBodyVer !== null && rawBodyVer !== '');
    let expectedVersion: number | undefined;
    if (hasVer) {
      const parsedVer = parseOptionalExpectedVersionFromQueryOrBody(rawQueryVer, rawBodyVer);
      if (!parsedVer.ok) {
        return c.json({ error: parsedVer.message, code: parsedVer.code }, 400);
      }
      expectedVersion = parsedVer.value;
    }
    try {
      const res = await deleteFolderAiPolicy(
        db,
        user,
        {
          folderId: c.req.param('folderId'),
          expectedVersion,
          requireExpectedVersion: true,
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, aiRuntime, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 401 | 403 | 404 | 409 | 500
        );
      }
      throw err;
    }
  });

  app.post('/v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = c.get('authUser');
    try {
      const res = await cancelQueuedAiJobsForFolder(
        db,
        user,
        {
          folderId: c.req.param('folderId'),
          actorIp: c.req.header('x-forwarded-for') ?? undefined,
          correlationId: c.get('correlationId'),
        },
        { boss, aiRuntime, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 500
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
