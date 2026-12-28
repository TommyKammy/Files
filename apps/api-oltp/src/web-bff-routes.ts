import crypto from 'node:crypto';
import type { Context, Hono } from 'hono';
import { sql, type Kysely, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import { withTenantTransaction } from './db/connection.js';
import type { GovernanceApprovalStatus, OltpDatabase } from './db/types.js';
import {
  MAX_GOVERNANCE_RULE_BYTES,
  MAX_GOVERNANCE_WORKFLOW_BYTES,
} from './domain/draflow-governance.js';
import {
  can,
  capabilitiesForRole,
  isAdvancedResourceRole,
  isResourceRole,
  isTenantAdmin,
  type Capability,
  type ClassificationLabel,
  type ResourceRole,
  type UserRole,
} from './domain/capabilities.js';
import {
  LOCAL_DEV_SESSION_COOKIE,
  SESSION_COOKIE,
  getSessionCookieName,
  shouldUseSecureHostCookie,
  verifyCsrfOrigin,
  type OidcConfig,
} from './domain/oidc.js';
import {
  extractApiTokenFromAuthHeader,
  isApiTokenBearerAttempt,
  resolveApiTokenRouteRequirement,
  tokenHasAnyScope,
  tokenHasScope,
} from './domain/api-tokens.js';
import {
  parseOptionalExpectedTargetVersion,
  parseOptionalExpectedVersion,
  parseOptionalExpectedVersionFromQueryOrBody,
  parseOptionalNonNegativeExpectedVersion,
} from './security/concurrency-contracts.js';
import {
  authenticateApiToken,
  createApiToken,
  getApiToken,
  listApiTokens,
  listFileVersions,
  recordApiTokenAccessDenied,
  revokeApiToken,
  rotateApiToken,
  verifyApiTokenLiveInTx,
} from './repositories/api-token-repository.js';
import { AuditCapacityExceededError } from './observability/audit-types.js';
import { normalizeHttpRoute } from './observability/telemetry-sanitizer.js';
import {
  assertAuditCapacityAvailable,
  enqueueOutboxEvent,
  FieldWriteDeniedError,
  recordAuditLog,
  recordAuthorizationDeniedAudit,
  recordFieldWriteDeniedAudit,
  type AuditScopeSnapshot,
  type OutboxCapacityPolicy,
} from './outbox/outbox-service.js';
import {
  emitSecurityOperationalLog,
  extractValidatedTargetIds,
  resolveRouteDenialOperation,
  validateTargetId,
  type RequestTargetContext,
  type SecurityOperationalLogSink,
} from './security/denial-audit.js';
import {
  readBoundedJsonForDenialAudit,
  resolveMatchedRoutePath,
  TIMELINE_COMMENT_CREATE_WEB_KEYS,
  TIMELINE_COMMENT_EDIT_KEYS,
  TIMELINE_PLAIN_BODY_KEYS,
  validateRequestAgainstContract,
} from './security/request-contracts.js';
import {
  authenticateSessionToken,
  createDevAuthSession,
  listDevAuthAccounts,
  recordOidcFailureAudit,
} from './repositories/auth-session-repository.js';
import {
  countEffectiveOwners,
  decodeKeysetCursor,
  deletePermissionRowOptimisticallyInTx,
  insertPermissionRowInTx,
  listAndSearchAuthorizedFiles,
  listAuthorizedFolders,
  resolveAuthzEpoch,
  resolveTargetAccess,
  StaleCursorError,
  updatePermissionRoleOptimisticallyInTx,
  type AuthorizedFileItem,
  type AuthorizedFolderItem,
  type DirectorySortBy,
  type DirectorySortDir,
  type KeysetCursor,
  type OltpAuthUser,
} from './repositories/authorization-repository.js';
import { issueDeliveryTicket } from './repositories/delivery-repository.js';
import {
  cancelGovernanceOperation,
  carryForwardFileObjectMappingInTx,
  decideGovernanceApproval,
  getGovernanceOperation,
  listGovernanceApprovals,
  listGovernanceRules,
  listGovernanceWorkflows,
  publishGovernanceRule,
  publishGovernanceWorkflow,
  recordFileUpdatedSyncChangeInTx,
  triggerGovernanceEvent,
} from './repositories/draflow-governance-repository.js';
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
  drainStorageBlobDeletions,
  isCasBlobCommittedInDb,
} from './repositories/cas-repository.js';
import {
  checkDetachedClassificationRetentionInTx,
  checkDetachedSubtreeClassificationRetentionInTx,
  formatPurgeProtectionMessage,
} from './repositories/legal-hold-repository.js';
import {
  createScimToken,
  listScimTokens,
  revokeScimToken,
  rotateScimToken,
} from './repositories/scim-repository.js';
import {
  FILES_NOTE_MIME_TYPE,
  MAX_ATTACHMENT_BYTES,
  MAX_NOTE_DOC_BYTES,
  normalizeNoteFileName,
  NoteValidationError,
} from './domain/nobita-note.js';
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
  type FilesNoteSnapshot,
} from './repositories/note-repository.js';
import type { NoteAttachmentStore, SyncObjectStore } from './repositories/sync-object-store.js';
import {
  cleanupExpiredSyncUploadSessions,
  commitSyncUpload,
  lockTenantSyncFeed,
  MAX_SYNC_CHUNK_BYTES,
  UploadClassificationRejectedError,
  type SyncContentInspector,
} from './repositories/sync-repository.js';
import {
  buildConflictRenamedFileName,
  computeUploadOperationFingerprint,
  normalizeExpectedBaseVersionId,
  normalizeExpectedSha256,
  normalizeRequestedClassification,
  normalizeUploadOperationId,
} from './domain/upload-operations.js';
import {
  cleanupExpiredUploadOperations,
  createUploadOperationInTx,
  getUploadOperation,
  loadLiveUserAndEpochInTx,
  lockUploadOperationInTx,
  markUploadOperationFailedInTx,
  markUploadOperationVerifyingInTx,
  projectUploadOperationDto,
  type UploadOperationRow,
} from './repositories/upload-operation-repository.js';
import type { AiModelRuntime } from './domain/ai-egress-guard.js';
import {
  evaluateUploadClassificationPolicy,
  type UploadClassificationDecision,
} from './domain/folder-ai-policy.js';
import {
  cancelQueuedAiJobsForFolder,
  deleteFolderAiPolicy,
  dispatchAiClassificationJobQueue,
  getFileClassificationStatus,
  getFolderAiPolicyView,
  listFolderAiPolicies,
  resolveEffectiveFolderAiPolicyInTx,
  upsertFolderAiPolicy,
  type AiClassifyQueuePayload,
} from './repositories/folder-ai-policy-repository.js';
import {
  backfillVersionRetentions,
  executeBulkOrFolderPurge,
  getPurgeJob,
  getRetentionGuarantees,
  listFileVersionsWithRetention,
  previewFileVersionRestore,
  previewTrashRestore,
  pruneOldFileVersions,
  restoreFileVersion,
  restoreFromTrash,
} from './repositories/version-retention-repository.js';
import {
  deleteTimelineComment,
  editTimelineComment,
  getTimelineSubmissionStatus,
  ingestSourceActivityEvent,
  listTimelinePage,
  submitTimelineComment,
  type TimelineItemType,
} from './repositories/timeline-repository.js';

const MAX_SINGLE_UPLOAD_BYTES = 100 * 1024 * 1024; // 100 MiB
const DEFAULT_SINGLE_UPLOAD_CHUNK_BYTES = 4 * 1024 * 1024; // 4 MiB
const SINGLE_UPLOAD_SESSION_TTL_MS = 15 * 60 * 1000; // 15 min
const DIR_CURSOR_PREFIX = 'dir1:';
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const VALID_CLASSIFICATIONS = new Set<ClassificationLabel>([
  'unset',
  'confidential',
  'internal',
  'public',
]);
const FILE_FORBIDDEN_ROLES = new Set<ResourceRole>([
  'uploader',
  'viewer_uploader',
  'previewer_uploader',
]);
const CLASSIFICATION_RANK: Record<ClassificationLabel, number> = {
  unset: 0,
  public: 1,
  internal: 2,
  confidential: 3,
};

const SYS_ADMIN_CAPABILITIES = [
  'admin.insights.read',
  'admin.users.read',
  'admin.users.suspend',
  'admin.users.manage',
  'admin.guests.manage',
  'admin.groups.manage',
  'admin.content.unlock',
  'admin.root_folders.read',
  'admin.permissions.audit',
  'admin.trash.manage',
  'admin.links.revoke',
  'admin.reports.run',
  'admin.audit.read',
  'admin.policies.read',
  'admin.policies.edit',
] as const;

const SEC_ADMIN_CAPABILITIES = [
  'admin.insights.read',
  'admin.users.read',
  'admin.users.suspend',
  'admin.root_folders.read',
  'admin.permissions.audit',
  'admin.links.revoke',
  'admin.reports.run',
  'admin.audit.read',
  'admin.policies.read',
] as const;

export interface WebBffDeps {
  db: Kysely<OltpDatabase>;
  boss?: PgBoss;
  oidc?: OidcConfig;
  allowDevAuth?: boolean;
  devAuthTenantId?: string;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  syncObjectStore?: SyncObjectStore;
  syncContentInspector?: SyncContentInspector;
  noteAttachmentStore?: NoteAttachmentStore;
  aiRuntime?: AiModelRuntime;
  dataPlane?: {
    gatewayBaseUrl: string;
    ticketSecret: string;
    internalToken: string;
    ticketTtlSeconds?: number;
  };
  readSessionCookie: (c: {
    req: { header: (k: string) => string | undefined; url: string };
  }) => string | undefined;
  formatCookie: (
    name: string,
    value: string,
    opts: { maxAge: number; secure: boolean }
  ) => string;
  onSecurityOperationalLog?: SecurityOperationalLogSink;
}

export interface WebAuthUserDto {
  id: string;
  tenantId: string;
  email: string;
  displayName: string;
  role: UserRole;
  ipAddress: string;
  userType: 'member' | 'guest';
  externalOrg: null;
  expiresAt: null;
  sessionId: string | null;
  adminCapabilities?: string[];
  adminScope: null;
}

interface WebSessionContext {
  user: OltpAuthUser;
  displayName: string;
  sessionId: string;
  ipAddress: string;
}

const VALID_DIRECTORY_SORT_BY = new Set<DirectorySortBy>([
  'name',
  'updated_at',
  'size_bytes',
  'classification',
]);
const VALID_DIRECTORY_SORT_DIR = new Set<DirectorySortDir>(['asc', 'desc']);

function parseDirectorySort(
  rawBy: string | undefined,
  rawDir: string | undefined
): { sortBy: DirectorySortBy; sortDir: DirectorySortDir } {
  const sortBy =
    rawBy && VALID_DIRECTORY_SORT_BY.has(rawBy as DirectorySortBy)
      ? (rawBy as DirectorySortBy)
      : 'name';
  const sortDir =
    rawDir && VALID_DIRECTORY_SORT_DIR.has(rawDir as DirectorySortDir)
      ? (rawDir as DirectorySortDir)
      : 'asc';
  return { sortBy, sortDir };
}

interface DirPaginationCursor {
  phase: 'folders' | 'files';
  cursor: string | null;
  sortBy?: DirectorySortBy;
  sortDir?: DirectorySortDir;
}

function encodeDirCursor(value: DirPaginationCursor): string {
  return `${DIR_CURSOR_PREFIX}${Buffer.from(JSON.stringify(value), 'utf8').toString('base64url')}`;
}

function decodeDirCursor(raw: string | undefined): {
  ok: true;
  phase: 'folders' | 'files';
  innerCursor: KeysetCursor | null;
  sortBy?: DirectorySortBy;
  sortDir?: DirectorySortDir;
} | {
  ok: false;
} {
  if (!raw) {
    return { ok: true, phase: 'folders', innerCursor: null };
  }
  if (raw.startsWith(DIR_CURSOR_PREFIX)) {
    try {
      const parsed = JSON.parse(
        Buffer.from(raw.slice(DIR_CURSOR_PREFIX.length), 'base64url').toString('utf8')
      ) as { phase?: unknown; cursor?: unknown; sortBy?: unknown; sortDir?: unknown };
      if (parsed.phase !== 'folders' && parsed.phase !== 'files') {
        return { ok: false };
      }
      if (
        parsed.sortBy !== undefined &&
        (typeof parsed.sortBy !== 'string' ||
          !VALID_DIRECTORY_SORT_BY.has(parsed.sortBy as DirectorySortBy))
      ) {
        return { ok: false };
      }
      if (
        parsed.sortDir !== undefined &&
        (typeof parsed.sortDir !== 'string' ||
          !VALID_DIRECTORY_SORT_DIR.has(parsed.sortDir as DirectorySortDir))
      ) {
        return { ok: false };
      }
      const sortBy = parsed.sortBy as DirectorySortBy | undefined;
      const sortDir = parsed.sortDir as DirectorySortDir | undefined;
      if (parsed.cursor === null || parsed.cursor === undefined) {
        return { ok: true, phase: parsed.phase, innerCursor: null, sortBy, sortDir };
      }
      if (typeof parsed.cursor !== 'string') {
        return { ok: false };
      }
      const inner = decodeKeysetCursor(parsed.cursor);
      if (!inner) return { ok: false };
      return {
        ok: true,
        phase: parsed.phase,
        innerCursor: inner,
        sortBy: sortBy ?? inner.sortBy,
        sortDir: sortDir ?? inner.sortDir,
      };
    } catch {
      return { ok: false };
    }
  }
  const legacy = decodeKeysetCursor(raw);
  if (!legacy) return { ok: false };
  return {
    ok: true,
    phase: 'folders',
    innerCursor: legacy,
    sortBy: legacy.sortBy,
    sortDir: legacy.sortDir,
  };
}

export function resolveAdminCapabilities(user: OltpAuthUser): string[] | undefined {
  if (!isTenantAdmin(user)) return undefined;
  return user.role === 'sys_admin'
    ? [...SYS_ADMIN_CAPABILITIES]
    : [...SEC_ADMIN_CAPABILITIES];
}

export function toWebAuthUser(
  user: OltpAuthUser,
  meta: { displayName: string; sessionId: string | null; ipAddress: string }
): WebAuthUserDto {
  const adminCapabilities = resolveAdminCapabilities(user);
  return {
    id: user.id,
    tenantId: user.tenantId,
    email: user.email,
    displayName: meta.displayName,
    role: user.role,
    ipAddress: meta.ipAddress,
    userType: user.userType,
    externalOrg: null,
    expiresAt: null,
    sessionId: meta.sessionId,
    ...(adminCapabilities ? { adminCapabilities } : {}),
    adminScope: null,
  };
}

function getClientIp(req: { header: (k: string) => string | undefined }): string {
  return req.header('x-forwarded-for')?.split(',')[0]?.trim() || '127.0.0.1';
}

function isLoopbackRequestUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

function validateSafeItemName(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 255 ||
    trimmed === '.' ||
    trimmed === '..' ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    CONTROL_CHAR_RE.test(trimmed)
  ) {
    return null;
  }
  return trimmed;
}

function extractExtension(fileName: string): string | null {
  const dot = fileName.lastIndexOf('.');
  if (dot <= 0 || dot === fileName.length - 1) return null;
  return fileName.slice(dot + 1).toLowerCase().slice(0, 32);
}

function formatContentDisposition(
  disposition: 'inline' | 'attachment',
  fileName: string
): string {
  const asciiFallback = fileName
    .replace(/[\r\n"]/g, '_')
    .replace(/[^\x20-\x7e]/g, '_');
  const utf8Encoded = encodeURIComponent(fileName).replace(
    /['()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
  return `${disposition}; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
}

function toFolderSummary(
  row: AuthorizedFolderItem,
  updatedAtIso: string
): Record<string, unknown> {
  return {
    id: row.id,
    parent_id: row.parentId,
    name: row.name,
    classification: row.classification,
    is_pinned: row.isPinned ? 1 : 0,
    version: Number(row.version),
    updated_at: updatedAtIso,
    effectiveRole: row.effectiveRole ?? undefined,
    capabilities: row.capabilities,
    accessMode: row.accessMode,
  };
}

function toFileItem(
  row: {
    id: string;
    folder_id: string | null;
    name: string;
    extension: string | null;
    mime_type: string;
    size_bytes: string;
    version: string;
    current_version_id?: string | null;
    classification: ClassificationLabel;
    updated_at: Date;
    upload_state?: 'pending' | 'active' | 'failed';
  },
  access?: { effectiveRole: ResourceRole | null; capabilities: Capability[] }
): Record<string, unknown> {
  return {
    id: row.id,
    folder_id: row.folder_id,
    name: row.name,
    extension: row.extension,
    mime_type: row.mime_type,
    size_bytes: Number(row.size_bytes),
    current_version_num: Number(row.version),
    ...(row.current_version_id ? { current_version_id: row.current_version_id } : {}),
    meta_version: Number(row.version),
    classification: row.classification,
    ai_suggested_label: null,
    ai_confidence: null,
    ai_reason: null,
    updated_at: row.updated_at.toISOString(),
    ...(row.upload_state ? { upload_state: row.upload_state } : {}),
    ...(access?.effectiveRole ? { effectiveRole: access.effectiveRole } : {}),
    ...(access?.capabilities ? { capabilities: access.capabilities } : {}),
  };
}

function authorizedFileToItem(row: AuthorizedFileItem): Record<string, unknown> {
  const versionNum = Number(row.version ?? '1');
  return {
    id: row.id,
    folder_id: row.folderId,
    name: row.name,
    extension: row.extension,
    mime_type: row.mimeType,
    size_bytes: Number(row.sizeBytes),
    current_version_num: versionNum,
    ...(row.currentVersionId ? { current_version_id: row.currentVersionId } : {}),
    meta_version: versionNum,
    classification: row.classification,
    ai_suggested_label: null,
    ai_confidence: null,
    ai_reason: null,
    updated_at: row.updatedAt,
    effectiveRole: row.effectiveRole,
    capabilities: row.capabilities,
  };
}

function toTenantPolicyDto(
  row: {
    tenant_id: string;
    advanced_roles_enabled: boolean;
    enforce_company_only_links: boolean;
    require_watermark_confidential: boolean;
    max_link_expiration_days: number;
    trash_retention_days: number;
    version: string;
    updated_by: string | null;
    updated_at: Date;
    sso_require_login: boolean;
    sso_allowed_domains: string[];
    ai_classification_mode: 'disabled' | 'metadata_only' | 'content_excerpt';
  } | null
): Record<string, unknown> | null {
  if (!row) return null;
  return {
    tenant_id: row.tenant_id,
    advanced_roles_enabled: row.advanced_roles_enabled ? 1 : 0,
    enforce_company_only_links: row.enforce_company_only_links ? 1 : 0,
    require_watermark_confidential: row.require_watermark_confidential ? 1 : 0,
    max_link_expiration_days: row.max_link_expiration_days,
    trash_retention_days: row.trash_retention_days,
    sso_require_login: row.sso_require_login ? 1 : 0,
    sso_allowed_domains: row.sso_allowed_domains,
    ai_classification_mode: row.ai_classification_mode,
    version: Number(row.version),
    updated_by: row.updated_by,
    updated_at: row.updated_at.toISOString(),
  };
}

async function isFileQuarantinedInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  fileId: string
): Promise<boolean> {
  const row = await tx
    .selectFrom('file_tags')
    .select('tag')
    .where('tenant_id', '=', tenantId)
    .where('file_id', '=', fileId)
    .where('tag', '=', 'quarantined')
    .executeTakeFirst();
  return Boolean(row);
}

async function recordWebBffAuditAndOutboxInTx(
  tx: Transaction<OltpDatabase>,
  deps: WebBffDeps,
  input: {
    tenantId: string;
    actorId: string;
    actorEmail: string;
    actorIp: string;
    correlationId: string;
    action: string;
    targetType: 'folder' | 'file';
    targetId: string;
    classification?: ClassificationLabel;
    status: 'allowed' | 'blocked' | 'failed';
    metadata: Record<string, unknown>;
  }
): Promise<void> {
  const operationId = `web-${crypto.randomUUID()}`;
  const scope: AuditScopeSnapshot = {
    tenantId: input.tenantId,
    targetType: input.targetType,
    targetId: input.targetId,
    actorId: input.actorId,
    ...(input.classification ? { classification: input.classification } : {}),
    capturedAt: new Date().toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: input.tenantId,
    operationId,
    actorId: input.actorId,
    actorEmail: input.actorEmail,
    actorIp: input.actorIp,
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

async function loadFolderUpdatedAtMap(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderIds: string[]
): Promise<Map<string, string>> {
  const map = new Map<string, string>();
  if (folderIds.length === 0) return map;
  const rows = await tx
    .selectFrom('folders')
    .select(['id', 'updated_at'])
    .where('tenant_id', '=', tenantId)
    .where('id', 'in', folderIds)
    .execute();
  for (const r of rows) {
    map.set(r.id, r.updated_at.toISOString());
  }
  return map;
}

async function loadFileItemsForAuthorizedList(
  _tx: Transaction<OltpDatabase>,
  _tenantId: string,
  items: AuthorizedFileItem[]
): Promise<Array<Record<string, unknown>>> {
  return items.map((f) => authorizedFileToItem(f));
}

async function loadFolderBreadcrumbs(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  folderId: string
): Promise<Array<Record<string, unknown>>> {
  const ancestorRows = await tx
    .selectFrom('folder_closures as fc')
    .innerJoin('folders as f', (join) =>
      join
        .onRef('f.tenant_id', '=', 'fc.tenant_id')
        .onRef('f.id', '=', 'fc.ancestor_id')
    )
    .select(['f.id', 'f.name', 'f.classification', 'f.depth'])
    .where('fc.tenant_id', '=', user.tenantId)
    .where('fc.descendant_id', '=', folderId)
    .where('f.deleted_at', 'is', null)
    .orderBy('f.depth', 'asc')
    .execute();

  const breadcrumbs: Array<Record<string, unknown>> = [];
  for (const row of ancestorRows) {
    const access = await resolveTargetAccess(tx, user, 'folder', row.id);
    if (!access || !access.exists || access.deletedAt !== null || !access.accessMode) {
      continue;
    }
    breadcrumbs.push({
      id: row.id,
      name: row.name,
      classification: row.classification,
      depth: row.depth,
      accessMode: access.accessMode,
      effectiveRole: access.effectiveRole,
      capabilities: access.capabilities,
    });
  }
  return breadcrumbs;
}

async function projectSyncDeltaEventForWeb(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  row: {
    seq: string;
    entity_type: 'folder' | 'file' | 'permission' | 'user';
    entity_id: string;
    folder_id: string | null;
    action: string;
    payload_json: Record<string, unknown> | null;
    created_at: Date;
  }
): Promise<Record<string, unknown> | null> {
  const p = row.payload_json ?? {};
  const createdAtIso = row.created_at.toISOString();
  let action = row.action;
  let payload: Record<string, unknown> = { ...p };

  if (row.entity_type === 'folder') {
    if (row.action === 'folder.created' || row.action === 'folder.create') {
      action = 'folder.create';
      const folderRow = await tx
        .selectFrom('folders')
        .select([
          'id',
          'parent_id',
          'name',
          'classification',
          'is_pinned',
          'version',
          'updated_at',
          'deleted_at',
        ])
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', row.entity_id)
        .executeTakeFirst();
      if (folderRow && folderRow.deleted_at === null) {
        const access = await resolveTargetAccess(tx, user, 'folder', folderRow.id);
        if (access && access.exists && access.deletedAt === null && access.accessMode) {
          payload = {
            folder: {
              id: folderRow.id,
              parent_id: folderRow.parent_id,
              name: folderRow.name,
              classification: folderRow.classification,
              is_pinned: folderRow.is_pinned ? 1 : 0,
              version: Number(folderRow.version),
              updated_at: folderRow.updated_at.toISOString(),
              effectiveRole: access.effectiveRole ?? undefined,
              capabilities: access.capabilities,
              accessMode: access.accessMode,
            },
          };
        } else {
          return null;
        }
      } else {
        return null;
      }
    } else if (row.action === 'folder.updated' || row.action === 'folder.update') {
      action = 'folder.update';
      payload = {
        ...p,
        ...(typeof p.isPinned === 'boolean' ? { isPinned: p.isPinned ? 1 : 0 } : {}),
        ...(p.version !== undefined ? { version: Number(p.version) } : {}),
        updatedAt: typeof p.updatedAt === 'string' ? p.updatedAt : createdAtIso,
      };
    } else if (row.action === 'folder.moved' || row.action === 'folder.move') {
      action = 'folder.move';
      payload = {
        fromParentId: p.fromParentId ?? null,
        toParentId: p.toParentId ?? p.targetParentId ?? row.folder_id,
        ...(typeof p.name === 'string' ? { name: p.name } : {}),
        ...(typeof p.classification === 'string' ? { classification: p.classification } : {}),
        ...(p.version !== undefined ? { version: Number(p.version) } : {}),
        updatedAt: typeof p.updatedAt === 'string' ? p.updatedAt : createdAtIso,
      };
    } else if (row.action === 'folder.deleted' || row.action === 'folder.soft_delete') {
      action = 'folder.soft_delete';
      payload = {};
    }
  } else if (row.entity_type === 'file') {
    if (row.action === 'file.synced') {
      const fileRow = await tx
        .selectFrom('files')
        .select([
          'id',
          'folder_id',
          'name',
          'extension',
          'mime_type',
          'size_bytes',
          'version',
          'current_version_id',
          'classification',
          'upload_state',
          'deleted_at',
          'updated_at',
        ])
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', row.entity_id)
        .executeTakeFirst();
      if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
        return null;
      }
      const versionNum = Number(fileRow.version ?? p.version ?? 1);
      if (versionNum <= 1) {
        action = 'file.upload_complete';
        payload = {
          folderId: fileRow?.folder_id ?? row.folder_id,
          name: fileRow?.name ?? p.name ?? 'untitled',
          extension: fileRow?.extension ?? null,
          mimeType: fileRow?.mime_type ?? null,
          sizeBytes: Number(fileRow?.size_bytes ?? p.sizeBytes ?? 0),
          currentVersionNum: versionNum,
          ...(fileRow.current_version_id
            ? { currentVersionId: fileRow.current_version_id }
            : {}),
          metaVersion: versionNum,
          classification: fileRow?.classification ?? p.classification ?? 'unset',
          updatedAt: fileRow ? fileRow.updated_at.toISOString() : createdAtIso,
        };
      } else {
        action = 'file.version_finalized';
        payload = {
          folderId: fileRow?.folder_id ?? row.folder_id,
          sizeBytes: Number(fileRow?.size_bytes ?? p.sizeBytes ?? 0),
          mimeType: fileRow?.mime_type ?? null,
          currentVersionNum: versionNum,
          ...(fileRow.current_version_id
            ? { currentVersionId: fileRow.current_version_id }
            : {}),
          metaVersion: versionNum,
          updatedAt: fileRow ? fileRow.updated_at.toISOString() : createdAtIso,
        };
      }
    } else if (
      row.action === 'file.version_finalized' ||
      row.action === 'file.version_restored' ||
      row.action === 'note.update'
    ) {
      action = row.action;
      const rawMetaVersion = p.metaVersion ?? p.version;
      const rawCurrentVersionNum = p.currentVersionNum;
      const rawCurrentVersionId =
        typeof p.currentVersionId === 'string'
          ? p.currentVersionId
          : typeof p.restoredVersionId === 'string'
            ? p.restoredVersionId
            : undefined;
      payload = {
        folderId: p.folderId !== undefined ? p.folderId : row.folder_id,
        ...(typeof p.sizeBytes === 'number' && Number.isFinite(p.sizeBytes)
          ? { sizeBytes: p.sizeBytes }
          : {}),
        ...(typeof p.mimeType === 'string' || p.mimeType === null
          ? { mimeType: p.mimeType }
          : {}),
        ...(rawCurrentVersionNum !== undefined &&
        rawCurrentVersionNum !== null &&
        Number.isFinite(Number(rawCurrentVersionNum))
          ? { currentVersionNum: Number(rawCurrentVersionNum) }
          : {}),
        ...(rawCurrentVersionId ? { currentVersionId: rawCurrentVersionId } : {}),
        ...(rawMetaVersion !== undefined &&
        rawMetaVersion !== null &&
        Number.isFinite(Number(rawMetaVersion))
          ? { metaVersion: Number(rawMetaVersion) }
          : {}),
        updatedAt: typeof p.updatedAt === 'string' ? p.updatedAt : createdAtIso,
      };
    } else if (row.action === 'file.updated' || row.action === 'file.update') {
      action = 'file.update';
      const rawMetaVersion = p.metaVersion ?? p.version;
      const rawCurrentVersionNum = p.currentVersionNum ?? rawMetaVersion;
      payload = {
        folderId: p.folderId !== undefined ? p.folderId : row.folder_id,
        ...(typeof p.name === 'string' ? { name: p.name } : {}),
        ...(p.extension !== undefined ? { extension: p.extension } : {}),
        ...(typeof p.classification === 'string' ? { classification: p.classification } : {}),
        ...(rawCurrentVersionNum !== undefined &&
        rawCurrentVersionNum !== null &&
        Number.isFinite(Number(rawCurrentVersionNum))
          ? { currentVersionNum: Number(rawCurrentVersionNum) }
          : {}),
        ...(typeof p.currentVersionId === 'string'
          ? { currentVersionId: p.currentVersionId }
          : {}),
        ...(rawMetaVersion !== undefined &&
        rawMetaVersion !== null &&
        Number.isFinite(Number(rawMetaVersion))
          ? { metaVersion: Number(rawMetaVersion) }
          : {}),
        updatedAt: typeof p.updatedAt === 'string' ? p.updatedAt : createdAtIso,
      };
    } else if (row.action === 'file.deleted' || row.action === 'file.soft_delete') {
      action = 'file.soft_delete';
      payload = {};
    }
  }

  return {
    seq: Number(row.seq),
    entityType: row.entity_type,
    entityId: row.entity_id,
    folderId: row.folder_id,
    targetUserId: row.entity_type === 'user' ? row.entity_id : null,
    action,
    payload,
    createdAt: createdAtIso,
  };
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function hexEqualConstantTime(a: string, b: string): boolean {
  const ba = Buffer.from(a.toLowerCase(), 'utf8');
  const bb = Buffer.from(b.toLowerCase(), 'utf8');
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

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

/**
 * Mounts same-origin `apps/web` BFF routes backed directly by PostgreSQL (`FORCE RLS`),
 * Closure Table authorization, server sessions, and atomic audit/outbox writes.
 */
function hasCompleteUploadedChunks(
  chunks: Record<string, { chunkKey: string; sha256: string; sizeBytes: number }> | null | undefined,
  chunkCount: number,
  totalSizeBytes: number
): boolean {
  if (!chunks || typeof chunks !== 'object') return false;
  if (Object.keys(chunks).length !== chunkCount) return false;
  let total = 0;
  for (let idx = 0; idx < chunkCount; idx += 1) {
    const entry = chunks[String(idx)];
    if (
      !entry ||
      typeof entry.chunkKey !== 'string' ||
      typeof entry.sha256 !== 'string' ||
      !Number.isSafeInteger(entry.sizeBytes) ||
      entry.sizeBytes < 0
    ) {
      return false;
    }
    total += entry.sizeBytes;
  }
  return total === totalSizeBytes;
}

export function registerWebBffRoutes(
  app: Hono<{
    Variables: {
      authUser: OltpAuthUser;
      correlationId: string;
      denialAuditRecorded?: boolean;
      matchedRouteTemplate?: string;
      requestTargetIds?: string[];
      requestTargetContext?: RequestTargetContext;
    };
  }>,
  deps: WebBffDeps
): void {
  const {
    db,
    boss,
    oidc,
    auditCapacityPolicy,
    syncObjectStore,
    syncContentInspector,
    noteAttachmentStore,
    aiRuntime,
    dataPlane,
  } = deps;

  const isDevAuthAllowed = (reqUrl: string): boolean =>
    Boolean(
      deps.allowDevAuth &&
        oidc?.allowInsecureLocalCookies &&
        deps.devAuthTenantId &&
        isLoopbackRequestUrl(oidc.appOrigin) &&
        isLoopbackRequestUrl(reqUrl)
    );

  const readBoundedUtf8Body = async (
    rawReq: Request,
    maxBytes: number
  ): Promise<{ ok: true; text: string } | { ok: false }> => {
    const contentLen = Number.parseInt(rawReq.headers.get('content-length') ?? '', 10);
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      await rawReq.body?.cancel().catch(() => undefined);
      return { ok: false };
    }
    const reader = rawReq.body?.getReader();
    if (!reader) return { ok: true, text: '' };
    const parts: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return { ok: false };
        }
        parts.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    return { ok: true, text: Buffer.concat(parts.map((p) => Buffer.from(p))).toString('utf8') };
  };

  const readBoundedBinaryBody = async (
    rawReq: Request,
    maxBytes: number
  ): Promise<{ ok: true; bytes: Uint8Array } | { ok: false }> => {
    const contentLen = Number.parseInt(rawReq.headers.get('content-length') ?? '', 10);
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      await rawReq.body?.cancel().catch(() => undefined);
      return { ok: false };
    }
    const reader = rawReq.body?.getReader();
    if (!reader) return { ok: true, bytes: new Uint8Array(0) };
    const parts: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return { ok: false };
        }
        parts.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const out = new Uint8Array(total);
    let pos = 0;
    for (const p of parts) {
      out.set(p, pos);
      pos += p.byteLength;
    }
    return { ok: true, bytes: out };
  };

  const requireWebSession = async (
    c: Context<{
      Variables: {
        authUser: OltpAuthUser;
        correlationId: string;
        denialAuditRecorded?: boolean;
        matchedRouteTemplate?: string;
        requestTargetIds?: string[];
      };
    }>
  ): Promise<
    { ok: true; session: WebSessionContext } | { ok: false; response: Response }
  > => {
    c.header('Cache-Control', 'private, no-store');
    const authHeader = c.req.header('authorization');
    const routeTemplate =
      c.get('matchedRouteTemplate') ??
      resolveMatchedRoutePath(c) ??
      normalizeHttpRoute(c.req.method, c.req.path);
    const correlationId = c.get('correlationId');
    if (isApiTokenBearerAttempt(authHeader)) {
      const rawApiToken = extractApiTokenFromAuthHeader(authHeader);
      if (!rawApiToken) {
        emitSecurityOperationalLog(
          {
            event: 'security.auth_credential_rejected',
            routeTemplate,
            method: c.req.method,
            credentialKind: 'api_token',
            reasonCode: 'INVALID_API_TOKEN',
            correlationId,
          },
          deps.onSecurityOperationalLog
        );
        return {
          ok: false,
          response: c.json({ error: 'Invalid API token format', code: 'INVALID_API_TOKEN' }, 401),
        };
      }
      const apiAuth = await authenticateApiToken(db, rawApiToken);
      if (!apiAuth.ok) {
        emitSecurityOperationalLog(
          {
            event: 'security.auth_credential_rejected',
            routeTemplate,
            method: c.req.method,
            credentialKind: 'api_token',
            reasonCode: apiAuth.code,
            correlationId,
          },
          deps.onSecurityOperationalLog
        );
        return {
          ok: false,
          response: c.json({ error: apiAuth.message, code: apiAuth.code }, apiAuth.status),
        };
      }
      const reqRule = resolveApiTokenRouteRequirement(c.req.method, c.req.path);
      if (!reqRule) {
        const denyBody = await readBoundedJsonForDenialAudit(c.req.raw);
        const targetIds = extractValidatedTargetIds({
          params: c.req.param(),
          url: c.req.url,
          routeTemplate,
          body: denyBody,
        });
        const denialOp = resolveRouteDenialOperation(c.req.method, routeTemplate);
        await recordApiTokenAccessDenied(db, {
          user: apiAuth.user,
          routeTemplate,
          reasonCode: 'TOKEN_OPERATION_NOT_ALLOWED',
          correlationId,
          actorIp: getClientIp(c.req),
          targetIds,
          targetType: denialOp.targetType,
          operationKind: denialOp.operationKind,
          onSecurityOperationalLog: deps.onSecurityOperationalLog,
        });
        c.set('denialAuditRecorded', true);
        return {
          ok: false,
          response: c.json(
            {
              error: 'Operation is not permitted for API tokens',
              code: 'TOKEN_OPERATION_NOT_ALLOWED',
            },
            403
          ),
        };
      }
      if (!tokenHasAnyScope(apiAuth.user.apiToken!.scopes, reqRule.anyOf)) {
        const denyBody = await readBoundedJsonForDenialAudit(c.req.raw);
        const targetIds = extractValidatedTargetIds({
          params: c.req.param(),
          url: c.req.url,
          routeTemplate,
          body: denyBody,
        });
        const denialOp = resolveRouteDenialOperation(c.req.method, routeTemplate);
        await recordApiTokenAccessDenied(db, {
          user: apiAuth.user,
          routeTemplate: reqRule.routeTemplate,
          requiredScope: reqRule.anyOf.join('|'),
          reasonCode: 'TOKEN_SCOPE_INSUFFICIENT',
          correlationId,
          actorIp: getClientIp(c.req),
          targetIds,
          targetType: denialOp.targetType,
          operationKind: denialOp.operationKind,
          onSecurityOperationalLog: deps.onSecurityOperationalLog,
        });
        c.set('denialAuditRecorded', true);
        return {
          ok: false,
          response: c.json(
            {
              error: `API token lacks required scope (${reqRule.anyOf.join(' or ')})`,
              code: 'TOKEN_SCOPE_INSUFFICIENT',
            },
            403
          ),
        };
      }
      c.set('authUser', apiAuth.user);
      const invalidContract = await validateRequestAgainstContract(c);
      if (invalidContract) {
        return { ok: false, response: invalidContract };
      }
      return {
        ok: true,
        session: {
          user: apiAuth.user,
          displayName: apiAuth.user.email,
          sessionId: `api-token:${apiAuth.user.apiToken!.id}`,
          ipAddress: getClientIp(c.req),
        },
      };
    }

    if (authHeader && /^Bearer\s+/i.test(authHeader.trim())) {
      emitSecurityOperationalLog(
        {
          event: 'security.auth_credential_rejected',
          routeTemplate,
          method: c.req.method,
          credentialKind: 'bearer',
          reasonCode: 'INVALID_API_TOKEN',
          correlationId,
        },
        deps.onSecurityOperationalLog
      );
      return {
        ok: false,
        response: c.json({ error: 'Invalid API token format', code: 'INVALID_API_TOKEN' }, 401),
      };
    }

    const rawToken = deps.readSessionCookie(c);
    const csrf = verifyCsrfOrigin({
      method: c.req.method,
      origin: c.req.header('origin'),
      expectedOrigin: oidc?.appOrigin,
      allowLoopbackAliases: Boolean(oidc?.allowInsecureLocalCookies),
    });
    if (!csrf.ok) {
      if (rawToken) {
        const csrfUser = await authenticateSessionToken(db, rawToken).catch(() => null);
        if (csrfUser?.ok) {
          const denyBody = await readBoundedJsonForDenialAudit(c.req.raw);
          const targetIds = extractValidatedTargetIds({
            params: c.req.param(),
            url: c.req.url,
            routeTemplate,
            body: denyBody,
          });
          const denialOp = resolveRouteDenialOperation(c.req.method, routeTemplate);
          await recordAuthorizationDeniedAudit(db, {
            tenantId: csrfUser.user.tenantId,
            actorId: csrfUser.user.id,
            actorEmail: csrfUser.user.email,
            actorIp: getClientIp(c.req),
            action: denialOp.action,
            operationKind: denialOp.operationKind,
            targetType: denialOp.targetType,
            targetIds,
            reason: csrf.code,
            routeTemplate,
            correlationId,
          }).catch(() => {
            emitSecurityOperationalLog(
              {
                event: 'security.denial_audit_failed',
                routeTemplate,
                method: c.req.method,
                reasonCode: csrf.code,
                correlationId,
              },
              deps.onSecurityOperationalLog
            );
          });
          c.set('denialAuditRecorded', true);
          return {
            ok: false,
            response: c.json({ error: csrf.error, code: csrf.code }, csrf.status),
          };
        }
      }
      emitSecurityOperationalLog(
        {
          event: 'security.csrf_rejected',
          routeTemplate,
          method: c.req.method,
          reasonCode: csrf.code,
          correlationId,
        },
        deps.onSecurityOperationalLog
      );
      return {
        ok: false,
        response: c.json({ error: csrf.error, code: csrf.code }, csrf.status),
      };
    }

    if (!rawToken) {
      return {
        ok: false,
        response: c.json({ error: 'Authentication required', code: 'UNAUTHORIZED' }, 401),
      };
    }
    const authRes = await authenticateSessionToken(db, rawToken);
    if (!authRes.ok) {
      emitSecurityOperationalLog(
        {
          event: 'security.auth_credential_rejected',
          routeTemplate,
          method: c.req.method,
          credentialKind: 'session_cookie',
          reasonCode: authRes.code,
          correlationId,
        },
        deps.onSecurityOperationalLog
      );
      return {
        ok: false,
        response: c.json({ error: authRes.message, code: authRes.code }, authRes.status),
      };
    }
    c.set('authUser', authRes.user);
    const invalidContract = await validateRequestAgainstContract(c);
    if (invalidContract) {
      return { ok: false, response: invalidContract };
    }
    return {
      ok: true,
      session: {
        user: authRes.user,
        displayName: authRes.displayName,
        sessionId: authRes.sessionId,
        ipAddress: getClientIp(c.req),
      },
    };
  };

  // -------------------------------------------------------------------------
  // Health & Local-Dev-Only Auth (fail-closed outside loopback dev opt-in)
  // -------------------------------------------------------------------------
  app.get('/api/health', async (c) => {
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

  app.get('/auth/dev-accounts', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!isDevAuthAllowed(c.req.url) || !deps.devAuthTenantId) {
      return c.json({ enabled: false, accounts: [] }, 200);
    }
    const accounts = await listDevAuthAccounts(db, deps.devAuthTenantId);
    return c.json({
      enabled: accounts.length > 0,
      tenantId: deps.devAuthTenantId,
      accounts,
    });
  });

  app.post('/auth/dev-login', async (c) => {
    const headers = new Headers({
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'private, no-store',
    });
    if (!isDevAuthAllowed(c.req.url) || !deps.devAuthTenantId) {
      return new Response(
        JSON.stringify({ error: 'Dev auth is disabled', code: 'DEV_AUTH_DISABLED' }),
        { status: 403, headers }
      );
    }
    const csrf = verifyCsrfOrigin({
      method: c.req.method,
      origin: c.req.header('origin'),
      expectedOrigin: oidc?.appOrigin,
      allowLoopbackAliases: Boolean(oidc?.allowInsecureLocalCookies),
    });
    if (!csrf.ok) {
      return new Response(JSON.stringify({ error: csrf.error, code: csrf.code }), {
        status: csrf.status,
        headers,
      });
    }

    const body = (await c.req.json().catch(() => null)) as {
      userId?: unknown;
      role?: unknown;
    } | null;
    const userId =
      typeof body?.userId === 'string' && body.userId.trim().length > 0
        ? body.userId.trim()
        : undefined;
    const role =
      body?.role === 'sys_admin' || body?.role === 'sec_admin' || body?.role === 'member'
        ? body.role
        : undefined;
    if (!userId && !role) {
      return new Response(
        JSON.stringify({ error: 'userId or role is required', code: 'INVALID_REQUEST' }),
        { status: 400, headers }
      );
    }

    const ipAddress = getClientIp(c.req);
    const issued = await createDevAuthSession(
      db,
      {
        tenantId: deps.devAuthTenantId,
        userId,
        role,
        ipAddress,
        userAgent: c.req.header('user-agent') ?? null,
        correlationId: c.get('correlationId'),
        sessionTtlSeconds: oidc?.sessionTtlSeconds,
      },
      { boss, auditCapacityPolicy }
    );
    if (!issued) {
      try {
        await recordOidcFailureAudit(
          db,
          {
            tenantId: deps.devAuthTenantId,
            action: 'auth.dev_login_failed',
            targetId: validateTargetId(userId) ?? role ?? 'unknown',
            ipAddress,
            correlationId: c.get('correlationId'),
            metadata: { reason: 'DEV_ACCOUNT_NOT_FOUND' },
          },
          { boss, auditCapacityPolicy }
        );
      } catch (err) {
        if (err instanceof AuditCapacityExceededError) {
          throw err;
        }
        emitSecurityOperationalLog(
          {
            event: 'security.auth_login_failed',
            routeTemplate: '/auth/dev-login',
            method: 'POST',
            credentialKind: 'dev_login',
            reasonCode: 'DEV_ACCOUNT_NOT_FOUND',
            correlationId: c.get('correlationId'),
          },
          deps.onSecurityOperationalLog
        );
      }
      return new Response(
        JSON.stringify({ error: 'Dev account not found', code: 'NOT_FOUND' }),
        { status: 404, headers }
      );
    }

    const secure = shouldUseSecureHostCookie(c.req.url, oidc?.allowInsecureLocalCookies);
    const cookieName = getSessionCookieName(c.req.url, oidc?.allowInsecureLocalCookies);
    const otherCookie =
      cookieName === SESSION_COOKIE ? LOCAL_DEV_SESSION_COOKIE : SESSION_COOKIE;
    headers.append(
      'Set-Cookie',
      deps.formatCookie(cookieName, issued.rawSessionToken, {
        maxAge: Math.max(0, Math.floor((issued.expiresAt.getTime() - Date.now()) / 1000)),
        secure,
      })
    );
    headers.append(
      'Set-Cookie',
      deps.formatCookie(otherCookie, '', {
        maxAge: 0,
        secure: otherCookie.startsWith('__Host-') || secure,
      })
    );

    return new Response(
      JSON.stringify({
        ok: true,
        user: toWebAuthUser(issued.user, {
          displayName: issued.displayName,
          sessionId: issued.sessionId,
          ipAddress,
        }),
      }),
      { status: 200, headers }
    );
  });

  app.get('/api/auth/tos', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    return c.json({
      policy: {
        version: 0,
        title: '',
        bodyMarkdown: '',
        requireAcceptance: false,
        updatedAt: null,
      },
      acceptedVersion: 0,
      requiresAcceptance: false,
    });
  });

  // -------------------------------------------------------------------------
  // Sync Bootstrap / Delta / WS Ticket (polling fallback via 501)
  // -------------------------------------------------------------------------
  app.get('/api/sync/bootstrap', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, displayName, sessionId, ipAddress } = auth.session;

    const payload = await withTenantTransaction(
      db,
      user.tenantId,
      async (tx) => {
        const policyRow = await tx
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
          'updated_at',
          'sso_require_login',
          'sso_allowed_domains',
          'ai_classification_mode',
        ])
        .where('tenant_id', '=', user.tenantId)
        .executeTakeFirst();

      const allRootItems: AuthorizedFolderItem[] = [];
      let rootCursor: KeysetCursor | null = null;
      let rootNextCursor: string | null = null;
      const maxRootPages = 50;
      for (let pageIdx = 0; pageIdx < maxRootPages; pageIdx += 1) {
        const rootsPage = await listAuthorizedFolders(tx, user, {
          parentId: null,
          limit: 200,
          cursor: rootCursor,
          includeTotalCount: false,
        });
        allRootItems.push(...rootsPage.items);
        rootNextCursor = rootsPage.nextCursor;
        if (rootsPage.nextCursor === null || rootsPage.items.length === 0) {
          rootNextCursor = null;
          break;
        }
        const decodedNext = decodeKeysetCursor(rootsPage.nextCursor);
        if (!decodedNext) {
          rootNextCursor = null;
          break;
        }
        rootCursor = decodedNext;
      }
      const allPinnedRows = await tx
        .selectFrom('folders')
        .select([
          'id',
          'parent_id',
          'name',
          'classification',
          'is_pinned',
          'version',
          'updated_at',
        ])
        .where('tenant_id', '=', user.tenantId)
        .where('is_pinned', '=', true)
        .where('deleted_at', 'is', null)
        .orderBy('name', 'asc')
        .orderBy('id', 'asc')
        .execute();
      const updatedMap = new Map<string, string>();
      const rootIds = allRootItems.map((f) => f.id);
      for (let i = 0; i < rootIds.length; i += 500) {
        const chunkMap = await loadFolderUpdatedAtMap(
          tx,
          user.tenantId,
          rootIds.slice(i, i + 500)
        );
        for (const [k, v] of chunkMap) updatedMap.set(k, v);
      }
      const rootFolders = allRootItems.map((f) =>
        toFolderSummary(f, updatedMap.get(f.id) ?? new Date().toISOString())
      );
      const pinnedFolders: Array<Record<string, unknown>> = [];
      for (const r of allPinnedRows) {
        const access = await resolveTargetAccess(tx, user, 'folder', r.id);
        if (
          !access ||
          !access.exists ||
          access.deletedAt !== null ||
          access.accessMode !== 'full'
        ) {
          continue;
        }
        pinnedFolders.push({
          id: r.id,
          parent_id: r.parent_id,
          name: r.name,
          classification: r.classification,
          is_pinned: r.is_pinned ? 1 : 0,
          version: Number(r.version),
          updated_at: r.updated_at.toISOString(),
          effectiveRole: access.effectiveRole ?? undefined,
          capabilities: access.capabilities,
          accessMode: access.accessMode,
        });
      }

      const seqRow = await sql<{ max_seq: string }>`
        SELECT COALESCE(MAX(seq), 0)::text AS max_seq
          FROM sync_changes
         WHERE tenant_id = ${user.tenantId}
      `.execute(tx);
      const horizonRow = await tx
        .selectFrom('tenant_sync_horizons')
        .select('purged_before_seq')
        .where('tenant_id', '=', user.tenantId)
        .executeTakeFirst();
      const authzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id);

      return {
        user: toWebAuthUser(user, { displayName, sessionId, ipAddress }),
        policy: toTenantPolicyDto(policyRow ?? null),
        folderStructureMode: 'open',
        permissionInheritanceMode: 'additive',
        invitePolicy: 'editors',
        rootFolders,
        pinnedFolders,
        rootNextCursor,
        currentSeq: Number(seqRow.rows[0]?.max_seq ?? '0'),
        purgedBeforeSeq: Number(horizonRow?.purged_before_seq ?? '0'),
        authzEpoch,
        tosStatus: null,
      };
    },
    { isolationLevel: 'repeatable read' }
    );

    return c.json(payload, 200);
  });

  app.get('/api/sync/delta', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;

    const sinceRaw = c.req.query('sinceSeq') ?? '0';
    const sinceSeq = Number.parseInt(sinceRaw, 10);
    if (!Number.isSafeInteger(sinceSeq) || sinceSeq < 0) {
      return c.json({ error: 'Invalid sinceSeq', code: 'INVALID_REQUEST' }, 400);
    }
    const limitRaw = c.req.query('limit') ?? '200';
    const limit = Math.min(Math.max(Number.parseInt(limitRaw, 10) || 200, 1), 200);
    const clientAuthzEpoch = c.req.query('authzEpoch')?.trim() || undefined;

    const delta = await withTenantTransaction(
      db,
      user.tenantId,
      async (tx) => {
        const seqRow = await sql<{ max_seq: string }>`
          SELECT COALESCE(MAX(seq), 0)::text AS max_seq
            FROM sync_changes
           WHERE tenant_id = ${user.tenantId}
        `.execute(tx);
        const currentSeq = Number(seqRow.rows[0]?.max_seq ?? '0');

        const horizonRow = await tx
          .selectFrom('tenant_sync_horizons')
          .select('purged_before_seq')
          .where('tenant_id', '=', user.tenantId)
          .executeTakeFirst();
        const purgedBeforeSeq = Number(horizonRow?.purged_before_seq ?? '0');
        const currentAuthzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id);

        if (
          (clientAuthzEpoch !== undefined && clientAuthzEpoch !== currentAuthzEpoch) ||
          (sinceSeq > 0 && clientAuthzEpoch === undefined) ||
          (sinceSeq > 0 && sinceSeq < purgedBeforeSeq)
        ) {
          return {
            resetRequired: true,
            currentSeq,
            purgedBeforeSeq,
            nextSeq: currentSeq,
            hasMore: false,
            changes: [],
            authzEpoch: currentAuthzEpoch,
          };
        }

      const rawRows = await tx
        .selectFrom('sync_changes')
        .select([
          'seq',
          'entity_type',
          'entity_id',
          'folder_id',
          'action',
          'payload_json',
          'created_at',
        ])
        .where('tenant_id', '=', user.tenantId)
        .where(sql<boolean>`seq > ${String(sinceSeq)}::bigint`)
        .orderBy('seq', 'asc')
        .limit(limit + 1)
        .execute();

      const hasMore = rawRows.length > limit;
      const page = hasMore ? rawRows.slice(0, limit) : rawRows;
      const nextSeq = page.length > 0 ? Number(page[page.length - 1]!.seq) : sinceSeq;
      const changes: Array<Record<string, unknown>> = [];

      for (const row of page) {
        const isSelfUserEvent = row.entity_type === 'user' && row.entity_id === user.id;
        let visible = isSelfUserEvent;
        if (!visible && (row.entity_type === 'folder' || row.entity_type === 'file')) {
          if (
            row.entity_type === 'folder' &&
            (row.action === 'folder.moved' || row.action === 'folder.move')
          ) {
            const p = row.payload_json ?? {};
            const fromParentId =
              typeof p.fromParentId === 'string' && p.fromParentId.length > 0
                ? p.fromParentId
                : null;
            const movedAccess = await resolveTargetAccess(tx, user, 'folder', row.entity_id);
            const canAccessMoved = Boolean(
              movedAccess &&
                movedAccess.exists &&
                movedAccess.deletedAt === null &&
                movedAccess.accessMode !== null
            );
            let canAccessOldParent = false;
            if (fromParentId !== null) {
              const oldParentAccess = await resolveTargetAccess(tx, user, 'folder', fromParentId);
              canAccessOldParent = Boolean(oldParentAccess && oldParentAccess.accessMode === 'full');
            } else {
              canAccessOldParent = isTenantAdmin(user);
            }
            if (canAccessMoved) {
              const projected = await projectSyncDeltaEventForWeb(tx, user, row);
              if (projected) changes.push(projected);
            } else if (canAccessOldParent) {
              changes.push({
                seq: Number(row.seq),
                entityType: 'folder',
                entityId: row.entity_id,
                folderId: fromParentId,
                targetUserId: null,
                action: 'folder.soft_delete',
                payload: {},
                createdAt: row.created_at.toISOString(),
              });
            }
            continue;
          }
          if (
            row.action.endsWith('.deleted') ||
            row.action.endsWith('.soft_delete') ||
            row.action.endsWith('.moved') ||
            row.action.endsWith('.move')
          ) {
            visible = false;
            if (row.entity_type === 'file') {
              if (row.folder_id) {
                const parentAccess = await resolveTargetAccess(tx, user, 'folder', row.folder_id);
                visible = Boolean(
                  parentAccess &&
                    parentAccess.accessMode === 'full' &&
                    (can(parentAccess.capabilities, 'item.preview') ||
                      can(parentAccess.capabilities, 'item.download'))
                );
              }
              if (!visible) {
                const fileAccess = await resolveTargetAccess(tx, user, 'file', row.entity_id);
                visible = Boolean(
                  fileAccess &&
                    fileAccess.exists &&
                    fileAccess.accessMode === 'full' &&
                    (can(fileAccess.capabilities, 'item.preview') ||
                      can(fileAccess.capabilities, 'item.download'))
                );
              }
            } else if (row.folder_id) {
              const parentAccess = await resolveTargetAccess(tx, user, 'folder', row.folder_id);
              visible = Boolean(parentAccess && parentAccess.accessMode === 'full');
            } else if (
              row.entity_type === 'folder' &&
              (row.action === 'folder.deleted' || row.action === 'folder.soft_delete')
            ) {
              // Root folder deletions have folder_id = null; notify admins and former root grantees.
              if (isTenantAdmin(user)) {
                visible = true;
              } else {
                const grantRow = await tx
                  .selectFrom('permissions as p')
                  .innerJoin('folder_closures as fc', (join) =>
                    join
                      .onRef('fc.tenant_id', '=', 'p.tenant_id')
                      .onRef('fc.descendant_id', '=', 'p.target_id')
                  )
                  .select('p.id')
                  .where('p.tenant_id', '=', user.tenantId)
                  .where('p.target_type', '=', 'folder')
                  .where('fc.ancestor_id', '=', row.entity_id)
                  .where((eb) =>
                    eb.or([
                      eb.and([
                        eb('p.grantee_type', '=', 'user'),
                        eb('p.grantee_id', '=', user.id),
                      ]),
                      eb.and([
                        eb('p.grantee_type', '=', 'group'),
                        eb.exists(
                          eb
                            .selectFrom('group_members as gm')
                            .select('gm.user_id')
                            .whereRef('gm.tenant_id', '=', 'p.tenant_id')
                            .whereRef('gm.group_id', '=', 'p.grantee_id')
                            .where('gm.user_id', '=', user.id)
                        ),
                      ]),
                    ])
                  )
                  .executeTakeFirst();
                visible = Boolean(grantRow);
              }
            }
          } else {
            const access = await resolveTargetAccess(tx, user, row.entity_type, row.entity_id);
            if (row.entity_type === 'file') {
              visible = Boolean(
                access &&
                  access.exists &&
                  access.deletedAt === null &&
                  access.uploadState === 'active' &&
                  access.accessMode === 'full' &&
                  (can(access.capabilities, 'item.preview') ||
                    can(access.capabilities, 'item.download'))
              );
            } else {
              visible = Boolean(
                access &&
                  access.exists &&
                  access.deletedAt === null &&
                  access.accessMode !== null
              );
            }
          }
        }
        if (!visible) continue;
        const projected = await projectSyncDeltaEventForWeb(tx, user, row);
        if (projected) changes.push(projected);
      }

      return {
        resetRequired: false,
        currentSeq,
        purgedBeforeSeq,
        nextSeq,
        hasMore,
        changes,
        authzEpoch: currentAuthzEpoch,
      };
    },
    { isolationLevel: 'repeatable read' }
    );

    return c.json(delta, 200);
  });

  app.post('/api/sync/ws-ticket', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    return c.json(
      {
        error: 'Realtime WebSocket is not enabled on Enterprise OLTP profile',
        code: 'REALTIME_WS_UNSUPPORTED',
      },
      501
    );
  });

  // -------------------------------------------------------------------------
  // Folders
  // -------------------------------------------------------------------------
  app.get('/api/folders/roots', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;

    const { sortBy, sortDir } = parseDirectorySort(
      c.req.query('sortBy'),
      c.req.query('sortDir')
    );
    const effectiveSortBy: Exclude<DirectorySortBy, 'size_bytes'> =
      sortBy === 'size_bytes' ? 'name' : sortBy;
    const effectiveSortDir: DirectorySortDir = sortBy === 'size_bytes' ? 'asc' : sortDir;

    const rawCursor = c.req.query('cursor');
    const cursor = decodeKeysetCursor(rawCursor);
    if (rawCursor && !cursor) {
      return c.json({ error: 'Invalid cursor', code: 'INVALID_CURSOR' }, 400);
    }
    if (
      cursor &&
      ((cursor.sortBy ?? 'name') !== effectiveSortBy ||
        (cursor.sortDir ?? 'asc') !== effectiveSortDir)
    ) {
      return c.json(
        { error: 'Cursor does not match requested sort order', code: 'INVALID_CURSOR' },
        400
      );
    }

    try {
      const result = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const list = await listAuthorizedFolders(tx, user, {
          parentId: null,
          limit: 100,
          cursor,
          sortBy: effectiveSortBy,
          sortDir: effectiveSortDir,
          includeTotalCount: false,
        });
        const updatedMap = await loadFolderUpdatedAtMap(
          tx,
          user.tenantId,
          list.items.map((f) => f.id)
        );
        return {
          folders: list.items.map((f) =>
            toFolderSummary(f, updatedMap.get(f.id) ?? new Date().toISOString())
          ),
          capabilities: !user.apiToken && isTenantAdmin(user) ? ['folder.create'] : [],
          nextCursor: list.nextCursor,
        };
      });
      return c.json(result, 200);
    } catch (err) {
      if (err instanceof StaleCursorError) {
        return c.json({ error: err.message, code: err.code }, 409);
      }
      throw err;
    }
  });

  app.get('/api/folders/trash', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    return c.json({ items: [], nextCursor: null }, 200);
  });

  app.get('/api/shared-items', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    return c.json({ items: [] }, 200);
  });

  app.get('/api/folders/:folderId/breadcrumbs', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
    const folderId = c.req.param('folderId');

    const res = await withTenantTransaction(db, user.tenantId, async (tx) => {
      const access = await resolveTargetAccess(tx, user, 'folder', folderId);
      if (
        !access ||
        !access.exists ||
        access.deletedAt !== null ||
        !access.accessMode ||
        (!can(access.capabilities, 'folder.list') &&
          !can(access.capabilities, 'folder.traverse'))
      ) {
        return null;
      }
      const breadcrumbs = await loadFolderBreadcrumbs(tx, user, folderId);
      return {
        breadcrumbs,
        accessMode: access.accessMode,
        effectiveRole: access.effectiveRole,
        capabilities: access.capabilities,
      };
    });

    if (!res) {
      return c.json({ error: 'Folder not found', code: 'NOT_FOUND' }, 404);
    }
    return c.json(res, 200);
  });

  app.get('/api/folders/:folderId/children', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
    const folderId = c.req.param('folderId');
    const includeBreadcrumbs = c.req.query('include') === 'breadcrumbs';
    const rawLimit = Number.parseInt(c.req.query('limit') ?? '50', 10);
    const limit = Number.isSafeInteger(rawLimit) ? Math.min(Math.max(rawLimit, 1), 200) : 50;

    const { sortBy, sortDir } = parseDirectorySort(
      c.req.query('sortBy'),
      c.req.query('sortDir')
    );
    const folderSortBy: Exclude<DirectorySortBy, 'size_bytes'> =
      sortBy === 'size_bytes' ? 'name' : sortBy;
    const folderSortDir: DirectorySortDir = sortBy === 'size_bytes' ? 'asc' : sortDir;

    const rawCursor = c.req.query('cursor');
    const decodedCursor = decodeDirCursor(rawCursor);
    if (!decodedCursor.ok) {
      return c.json({ error: 'Invalid cursor', code: 'INVALID_CURSOR' }, 400);
    }
    if (
      rawCursor &&
      ((decodedCursor.sortBy ?? 'name') !== sortBy ||
        (decodedCursor.sortDir ?? 'asc') !== sortDir)
    ) {
      return c.json(
        { error: 'Cursor does not match requested sort order', code: 'INVALID_CURSOR' },
        400
      );
    }

    try {
      const res = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const access = await resolveTargetAccess(tx, user, 'folder', folderId);
        if (
          !access ||
          !access.exists ||
          access.deletedAt !== null ||
          !access.accessMode ||
          (!can(access.capabilities, 'folder.list') &&
            !can(access.capabilities, 'folder.traverse'))
        ) {
          return null;
        }
        const folderDbRow = await tx
          .selectFrom('folders')
          .select([
            'id',
            'parent_id',
            'name',
            'depth',
            'version',
            'is_pinned',
            'classification',
            'updated_at',
          ])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', folderId)
          .where('deleted_at', 'is', null)
          .executeTakeFirst();
        if (!folderDbRow) return null;

        let folders: Array<Record<string, unknown>> = [];
        let files: Array<Record<string, unknown>> = [];
        let nextCursor: string | null = null;

        if (decodedCursor.phase === 'folders') {
          const childFoldersList = await listAuthorizedFolders(tx, user, {
            parentId: folderId,
            limit,
            cursor: decodedCursor.innerCursor,
            sortBy: folderSortBy,
            sortDir: folderSortDir,
            includeTotalCount: false,
          });
          const folderUpdatedMap = await loadFolderUpdatedAtMap(
            tx,
            user.tenantId,
            childFoldersList.items.map((f) => f.id)
          );
          folders = childFoldersList.items.map((f) =>
            toFolderSummary(f, folderUpdatedMap.get(f.id) ?? new Date().toISOString())
          );

          if (childFoldersList.nextCursor !== null) {
            nextCursor = encodeDirCursor({
              phase: 'folders',
              cursor: childFoldersList.nextCursor,
              sortBy,
              sortDir,
            });
          } else if (
            access.accessMode === 'full' &&
            (!user.apiToken || tokenHasScope(user.apiToken.scopes, 'files:metadata:read'))
          ) {
            // Folder phase finished; fill remaining page slots with files (or probe 1 file).
            const remaining = limit - folders.length;
            if (remaining > 0) {
              const filesList = await listAndSearchAuthorizedFiles(tx, user, {
                folderId,
                limit: remaining,
                sortBy,
                sortDir,
                includeTotalCount: false,
              });
              files = await loadFileItemsForAuthorizedList(tx, user.tenantId, filesList.items);
              if (filesList.nextCursor !== null) {
                nextCursor = encodeDirCursor({
                  phase: 'files',
                  cursor: filesList.nextCursor,
                  sortBy,
                  sortDir,
                });
              }
            } else {
              const probe = await listAndSearchAuthorizedFiles(tx, user, {
                folderId,
                limit: 1,
                sortBy,
                sortDir,
                includeTotalCount: false,
              });
              if (probe.items.length > 0) {
                nextCursor = encodeDirCursor({
                  phase: 'files',
                  cursor: null,
                  sortBy,
                  sortDir,
                });
              }
            }
          }
        } else if (
          access.accessMode === 'full' &&
          (!user.apiToken || tokenHasScope(user.apiToken.scopes, 'files:metadata:read'))
        ) {
          // Path-only traversal MUST NEVER leak file listings inside intermediate folders.
          const filesList = await listAndSearchAuthorizedFiles(tx, user, {
            folderId,
            limit,
            cursor: decodedCursor.innerCursor,
            sortBy,
            sortDir,
            includeTotalCount: false,
          });
          files = await loadFileItemsForAuthorizedList(tx, user.tenantId, filesList.items);
          if (filesList.nextCursor !== null) {
            nextCursor = encodeDirCursor({
              phase: 'files',
              cursor: filesList.nextCursor,
              sortBy,
              sortDir,
            });
          }
        }

        const breadcrumbs = includeBreadcrumbs
          ? await loadFolderBreadcrumbs(tx, user, folderId)
          : undefined;

        return {
          folder: {
            id: folderDbRow.id,
            parent_id: folderDbRow.parent_id,
            name: folderDbRow.name,
            classification: folderDbRow.classification,
            is_pinned: folderDbRow.is_pinned ? 1 : 0,
            version: Number(folderDbRow.version),
            updated_at: folderDbRow.updated_at.toISOString(),
            effectiveRole: access.effectiveRole ?? undefined,
            capabilities: access.capabilities,
            accessMode: access.accessMode,
          },
          accessMode: access.accessMode,
          effectiveRole: access.effectiveRole,
          capabilities: access.capabilities,
          folders,
          files,
          nextCursor,
          ...(breadcrumbs ? { breadcrumbs } : {}),
        };
      });

      if (!res) {
        return c.json({ error: 'Folder not found', code: 'NOT_FOUND' }, 404);
      }
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof StaleCursorError) {
        return c.json({ error: err.message, code: err.code }, 409);
      }
      throw err;
    }
  });

  app.post('/api/folders', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, displayName, ipAddress } = auth.session;

    const body = (await c.req.json().catch(() => null)) as {
      parentId?: unknown;
      name?: unknown;
      classification?: unknown;
    } | null;
    const folderName = validateSafeItemName(body?.name);
    if (!folderName) {
      return c.json({ error: 'Invalid folder name', code: 'INVALID_NAME' }, 400);
    }
    const parentId =
      body?.parentId === undefined || body?.parentId === null || body?.parentId === ''
        ? null
        : typeof body.parentId === 'string'
          ? body.parentId.trim()
          : undefined;
    if (parentId === undefined) {
      return c.json({ error: 'Invalid parentId', code: 'INVALID_REQUEST' }, 400);
    }
    let classification: ClassificationLabel | undefined;
    if (body?.classification !== undefined) {
      if (
        typeof body.classification !== 'string' ||
        !VALID_CLASSIFICATIONS.has(body.classification as ClassificationLabel)
      ) {
        return c.json({ error: 'Invalid classification', code: 'INVALID_REQUEST' }, 400);
      }
      classification = body.classification as ClassificationLabel;
    }

    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() || `web-mkdir-${crypto.randomUUID()}`;

    try {
      const created = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const replayed = await lookupIdempotentOperation<CreateFolderResult>(tx, {
          tenantId: user.tenantId,
          actorId: user.id,
          idempotencyKey,
          action: 'folder.create',
          payloadHash: buildCreateFolderPayloadHash({
            parentId,
            name: folderName,
            classification,
          }),
        });
        if (replayed) {
          const access = await resolveTargetAccess(tx, user, 'folder', replayed.replay.folderId);
          if (!access || !access.exists || access.deletedAt !== null) {
            throw new OltpDomainError('NOT_FOUND', 404, 'Folder not found');
          }
          if (access.accessMode !== 'full') {
            throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: access revoked');
          }
          return {
            replayed: true,
            body: {
              folder: {
                id: replayed.replay.folderId,
                parent_id: replayed.replay.parentId,
                name: replayed.replay.name,
                classification: replayed.replay.classification,
                is_pinned: 0,
                version: Number(replayed.replay.version),
                updated_at: new Date().toISOString(),
                effectiveRole: access.effectiveRole ?? undefined,
                capabilities: access.capabilities,
                accessMode: access.accessMode,
              },
            },
          };
        }
        await lockTenantFolderHierarchy(tx, user.tenantId);
        if (parentId === null) {
          if (!isTenantAdmin(user)) {
            throw new OltpDomainError(
              'FORBIDDEN',
              403,
              'Only tenant administrators can create root folders'
            );
          }
        } else {
          const access = await resolveTargetAccess(tx, user, 'folder', parentId);
          if (!access || !access.exists || access.deletedAt !== null) {
            throw new OltpDomainError('PARENT_NOT_FOUND', 404, 'Parent folder not found');
          }
          if (access.accessMode !== 'full' || !can(access.capabilities, 'folder.create')) {
            throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: folder.create required');
          }
        }
        const res = await createFolder(
          tx,
          {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorDisplayName: displayName,
            actorIp: ipAddress,
            parentId,
            name: folderName,
            classification,
            idempotencyKey,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        );
        const nowIso = new Date().toISOString();
        const access = await resolveTargetAccess(tx, user, 'folder', res.folderId);
        return {
          replayed: Boolean(res.replayed),
          body: {
            folder: {
              id: res.folderId,
              parent_id: res.parentId,
              name: res.name,
              classification: res.classification,
              is_pinned: 0,
              version: Number(res.version),
              updated_at: nowIso,
              effectiveRole: access?.effectiveRole ?? 'owner',
              capabilities: access?.capabilities ?? [],
              accessMode: access?.accessMode ?? 'full',
            },
          },
        };
      });
      return c.json(created.body, created.replayed ? 200 : 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409
        );
      }
      throw err;
    }
  });

  app.patch('/api/folders/:folderId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const folderId = c.req.param('folderId');
    const body = (await c.req.json().catch(() => null)) as {
      name?: unknown;
      classification?: unknown;
      isPinned?: unknown;
      expectedVersion?: unknown;
    } | null;
    if (!body || typeof body !== 'object') {
      return c.json({ error: 'Invalid payload', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedVersion = parseOptionalExpectedVersion(body.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    if (body.isPinned !== undefined && typeof body.isPinned !== 'boolean') {
      return c.json({ error: 'Invalid isPinned', code: 'INVALID_REQUEST' }, 400);
    }
    if (
      body.name === undefined &&
      body.classification === undefined &&
      body.isPinned === undefined
    ) {
      return c.json(
        {
          error: 'At least one updatable field (name, classification, isPinned) is required',
          code: 'INVALID_REQUEST',
        },
        400
      );
    }

    try {
      const updated = await withTenantTransaction(db, user.tenantId, async (tx) => {
        await lockTenantFolderHierarchy(tx, user.tenantId);
        const existing = await tx
          .selectFrom('folders')
          .select(['id', 'parent_id', 'name', 'classification', 'version', 'deleted_at', 'created_at'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', folderId)
          .forUpdate()
          .executeTakeFirst();
        if (!existing || existing.deleted_at !== null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'Folder not found');
        }
        const access = await resolveTargetAccess(tx, user, 'folder', folderId);
        if (
          !access ||
          !access.exists ||
          access.deletedAt !== null ||
          access.accessMode === null
        ) {
          throw new OltpDomainError('NOT_FOUND', 404, 'Folder not found');
        }
        const requestedFields: string[] = [];
        if (body.name !== undefined) requestedFields.push('name');
        if (body.classification !== undefined) requestedFields.push('classification');
        if (body.isPinned !== undefined) requestedFields.push('isPinned');

        if (access.accessMode !== 'full') {
          throw new FieldWriteDeniedError({
            action: 'folder.field_write_denied',
            targetType: 'folder',
            targetId: folderId,
            deniedFields: requestedFields,
            requestedFields,
            requiredCapabilities: ['folder.write'],
            reason: 'folder_write_access_required',
            message: 'Forbidden: folder write access required',
          });
        }

        const buildFolderFieldDenial = (message: string): FieldWriteDeniedError => {
          const deniedFields: string[] = [];
          const requiredCapabilities: string[] = [];
          if (body.name !== undefined && !can(access.capabilities, 'folder.rename')) {
            deniedFields.push('name');
            requiredCapabilities.push('folder.rename');
          }
          if (body.classification !== undefined && !can(access.capabilities, 'classification.edit')) {
            deniedFields.push('classification');
            requiredCapabilities.push('classification.edit');
          }
          if (body.isPinned !== undefined && !can(access.capabilities, 'folder.rename')) {
            deniedFields.push('isPinned');
            requiredCapabilities.push('folder.rename');
          }
          return new FieldWriteDeniedError({
            action: 'folder.field_write_denied',
            targetType: 'folder',
            targetId: folderId,
            deniedFields,
            requestedFields,
            requiredCapabilities,
            reason: 'missing_field_capability',
            message,
          });
        };

        // Evaluate each field capability with its own throw site BEFORE mutating
        // `patchValues` so C-12d AST mutation discovery preserves all 3 field
        // authorization targets while still refusing atomically with full audit.
        if (body.name !== undefined) {
          if (!can(access.capabilities, 'folder.rename')) {
            throw buildFolderFieldDenial('Forbidden: folder.rename required');
          }
        }
        if (body.classification !== undefined) {
          if (!can(access.capabilities, 'classification.edit')) {
            throw buildFolderFieldDenial('Forbidden: classification.edit required');
          }
        }
        if (body.isPinned !== undefined) {
          if (!can(access.capabilities, 'folder.rename')) {
            throw buildFolderFieldDenial('Forbidden: folder.rename required');
          }
        }

        const patchValues: Record<string, unknown> = {
          updated_at: new Date(),
          version: sql<string>`version + 1`,
        };
        let shouldBumpAuthzEpoch = false;
        if (body.name !== undefined) {
          const nextName = validateSafeItemName(body.name);
          if (!nextName) {
            throw new OltpDomainError('INVALID_NAME', 400, 'Invalid folder name');
          }
          patchValues.name = nextName;
          if (nextName !== existing.name) {
            shouldBumpAuthzEpoch = true;
          }
        }
        let nextClassification: ClassificationLabel | undefined;
        if (body.classification !== undefined) {
          if (
            typeof body.classification !== 'string' ||
            !VALID_CLASSIFICATIONS.has(body.classification as ClassificationLabel)
          ) {
            throw new OltpDomainError('INVALID_REQUEST', 400, 'Invalid classification');
          }
          nextClassification = body.classification as ClassificationLabel;
        }
        if (body.isPinned !== undefined) {
          patchValues.is_pinned = body.isPinned;
        }

        if (parsedVersion.value === undefined) {
          throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
        }
        if (Number(existing.version) !== parsedVersion.value) {
          throw new OltpDomainError('VERSION_CONFLICT', 409, 'Folder version conflict', {
            details: { currentVersion: Number(existing.version) },
          });
        }

        if (nextClassification !== undefined) {
          if (existing.parent_id !== null) {
            const ancestorRows = await tx
              .selectFrom('folder_closures as fc')
              .innerJoin('folders as anc', (join) =>
                join
                  .onRef('anc.tenant_id', '=', 'fc.tenant_id')
                  .onRef('anc.id', '=', 'fc.ancestor_id')
              )
              .select(['anc.classification'])
              .where('fc.tenant_id', '=', user.tenantId)
              .where('fc.descendant_id', '=', existing.parent_id)
              .where('anc.deleted_at', 'is', null)
              .execute();
            let ancestorFloor: ClassificationLabel = 'unset';
            for (const anc of ancestorRows) {
              if (CLASSIFICATION_RANK[anc.classification] > CLASSIFICATION_RANK[ancestorFloor]) {
                ancestorFloor = anc.classification;
              }
            }
            if (CLASSIFICATION_RANK[nextClassification] < CLASSIFICATION_RANK[ancestorFloor]) {
              throw new OltpDomainError(
                'CLASSIFICATION_FLOOR_VIOLATION',
                409,
                `Cannot lower folder classification below ancestor floor "${ancestorFloor}"`
              );
            }
          }
          if (nextClassification !== existing.classification) {
            const detachedSelf = await checkDetachedClassificationRetentionInTx(tx, user.tenantId, {
              fromClassification: existing.classification,
              toClassification: nextClassification,
              createdAt: existing.created_at,
            });
            if (detachedSelf.blocked) {
              throw new OltpDomainError(
                'RETENTION_POLICY_ACTIVE',
                423,
                formatPurgeProtectionMessage(detachedSelf)
              );
            }
          }
          if (CLASSIFICATION_RANK[nextClassification] > CLASSIFICATION_RANK[existing.classification]) {
            const detachedSubtree = await checkDetachedSubtreeClassificationRetentionInTx(
              tx,
              user.tenantId,
              {
                rootFolderId: folderId,
                targetClassification: nextClassification,
                excludeRootFolder: true,
                onlyActive: true,
              }
            );
            if (detachedSubtree.blocked) {
              throw new OltpDomainError(
                'RETENTION_POLICY_ACTIVE',
                423,
                `Cannot update folder classification to "${nextClassification}" because it would detach active retention policy「${detachedSubtree.policyName ?? ''}」`
              );
            }
          }
          patchValues.classification = nextClassification;
        }

        let row: {
          id: string;
          parent_id: string | null;
          name: string;
          classification: ClassificationLabel;
          is_pinned: boolean;
          version: string;
          updated_at: Date;
        };
        try {
          row = await tx
            .updateTable('folders')
            .set(patchValues)
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', folderId)
            .where('deleted_at', 'is', null)
            .returning([
              'id',
              'parent_id',
              'name',
              'classification',
              'is_pinned',
              'version',
              'updated_at',
            ])
            .executeTakeFirstOrThrow();
        } catch (err) {
          if ((err as { code?: unknown })?.code === '23505') {
            throw new OltpDomainError(
              'NAME_CONFLICT',
              409,
              'A folder with this name already exists'
            );
          }
          throw err;
        }

        if (
          nextClassification !== undefined &&
          CLASSIFICATION_RANK[nextClassification] > CLASSIFICATION_RANK[existing.classification]
        ) {
          const nextRank = CLASSIFICATION_RANK[nextClassification];
          const raisedFolders = await sql<{ id: string }>`
            UPDATE folders f
               SET classification = ${nextClassification},
                   version = f.version + 1,
                   updated_at = now()
             WHERE f.tenant_id = ${user.tenantId}
               AND f.deleted_at IS NULL
               AND f.id IN (
                 SELECT fc.descendant_id
                   FROM folder_closures fc
                  WHERE fc.tenant_id = ${user.tenantId}
                    AND fc.ancestor_id = ${folderId}
                    AND fc.descendant_id <> ${folderId}
               )
               AND (
                 CASE f.classification
                   WHEN 'confidential' THEN 3
                   WHEN 'internal' THEN 2
                   WHEN 'public' THEN 1
                   ELSE 0
                 END
               ) < ${nextRank}
            RETURNING f.id
          `.execute(tx);

          const raisedFiles = await sql<{
            id: string;
            prev_version: string;
            next_version: string;
          }>`
            UPDATE files fl
               SET classification = ${nextClassification},
                   version = fl.version + 1,
                   updated_at = now()
             WHERE fl.tenant_id = ${user.tenantId}
               AND fl.deleted_at IS NULL
               AND fl.folder_id IN (
                 SELECT fc.descendant_id
                   FROM folder_closures fc
                  WHERE fc.tenant_id = ${user.tenantId}
                    AND fc.ancestor_id = ${folderId}
               )
               AND (
                 CASE fl.classification
                   WHEN 'confidential' THEN 3
                   WHEN 'internal' THEN 2
                   WHEN 'public' THEN 1
                   ELSE 0
                 END
               ) < ${nextRank}
            RETURNING fl.id, (fl.version - 1)::text AS prev_version, fl.version::text AS next_version
          `.execute(tx);

          for (const rf of raisedFiles.rows) {
            await carryForwardFileObjectMappingInTx(
              tx,
              user.tenantId,
              rf.id,
              rf.prev_version,
              rf.next_version,
              user.id
            );
          }

          if (raisedFolders.rows.length > 0 || raisedFiles.rows.length > 0) {
            shouldBumpAuthzEpoch = true;
          }
        }

        if (shouldBumpAuthzEpoch) {
          await tx
            .updateTable('tenants')
            .set({
              authz_epoch: sql<string>`authz_epoch + 1`,
              updated_at: new Date(),
            })
            .where('id', '=', user.tenantId)
            .execute();
        }

        await lockTenantSyncFeed(tx, user.tenantId);
        await tx
          .insertInto('sync_changes')
          .values({
            tenant_id: user.tenantId,
            entity_type: 'folder',
            entity_id: row.id,
            folder_id: row.parent_id,
            action: 'folder.updated',
            payload_json: {
              name: row.name,
              classification: row.classification,
              isPinned: row.is_pinned ? 1 : 0,
              version: Number(row.version),
              updatedAt: row.updated_at.toISOString(),
            },
          })
          .execute();
        await recordWebBffAuditAndOutboxInTx(tx, deps, {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: ipAddress,
          correlationId: c.get('correlationId'),
          action: 'folder.updated',
          targetType: 'folder',
          targetId: row.id,
          classification: row.classification,
          status: 'allowed',
          metadata: { changedFields: Object.keys(body).sort() },
        });

        return {
          folder: {
            id: row.id,
            parent_id: row.parent_id,
            name: row.name,
            classification: row.classification,
            is_pinned: row.is_pinned ? 1 : 0,
            version: Number(row.version),
            updated_at: row.updated_at.toISOString(),
            effectiveRole: access.effectiveRole ?? undefined,
            capabilities: access.capabilities,
            accessMode: access.accessMode,
          },
        };
      });
      return c.json(updated, 200);
    } catch (err) {
      if (err instanceof FieldWriteDeniedError) {
        try {
          await recordFieldWriteDeniedAudit(db, {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: ipAddress,
            action: err.action,
            targetType: err.targetType,
            targetId: err.targetId,
            deniedFields: err.deniedFields,
            requestedFields: err.requestedFields,
            requiredCapabilities: err.requiredCapabilities,
            reason: err.reason,
            correlationId: c.get('correlationId'),
          });
        } catch (auditErr) {
          if (auditErr instanceof AuditCapacityExceededError) throw auditErr;
          emitSecurityOperationalLog(
            {
              event: 'security.denial_audit_failed',
              routeTemplate: '/api/folders/:folderId',
              method: 'PATCH',
              reasonCode: 'FIELD_WRITE_DENIAL_AUDIT_FAILED',
              correlationId: c.get('correlationId'),
            },
            deps.onSecurityOperationalLog
          );
        }
        c.set('denialAuditRecorded', true);
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 423
        );
      }
      throw err;
    }
  });

  app.post('/api/folders/:folderId/move', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, displayName, ipAddress } = auth.session;
    const folderId = c.req.param('folderId');
    const body = (await c.req.json().catch(() => null)) as {
      targetParentId?: unknown;
      expectedVersion?: unknown;
    } | null;
    const targetParentId =
      body?.targetParentId === undefined || body?.targetParentId === null
        ? null
        : typeof body.targetParentId === 'string'
          ? body.targetParentId.trim()
          : undefined;
    if (targetParentId === undefined) {
      return c.json({ error: 'Invalid targetParentId', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedVersion = parseOptionalExpectedVersion(body?.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() || `web-mv-${crypto.randomUUID()}`;

    try {
      const moved = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const replayed = await lookupIdempotentOperation<MoveFolderResult>(tx, {
          tenantId: user.tenantId,
          actorId: user.id,
          idempotencyKey,
          action: 'folder.move',
          payloadHash: buildMoveFolderPayloadHash({
            folderId,
            targetParentId,
            expectedVersion: parsedVersion.value,
          }),
        });
        if (replayed) {
          const access = await resolveTargetAccess(tx, user, 'folder', replayed.replay.folderId);
          if (!access || !access.exists || access.deletedAt !== null) {
            throw new OltpDomainError('NOT_FOUND', 404, 'Folder not found');
          }
          if (access.accessMode !== 'full') {
            throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: access revoked');
          }
          const liveRow = await tx
            .selectFrom('folders')
            .select([
              'id',
              'parent_id',
              'name',
              'classification',
              'is_pinned',
              'version',
              'updated_at',
            ])
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', replayed.replay.folderId)
            .executeTakeFirst();
          if (!liveRow) {
            throw new OltpDomainError('NOT_FOUND', 404, 'Folder not found');
          }
          return {
            folder: {
              id: liveRow.id,
              parent_id: liveRow.parent_id,
              name: liveRow.name,
              classification: liveRow.classification,
              is_pinned: liveRow.is_pinned ? 1 : 0,
              version: Number(liveRow.version),
              updated_at: liveRow.updated_at.toISOString(),
            },
          };
        }
        await lockTenantFolderHierarchy(tx, user.tenantId);
        const before = await tx
          .selectFrom('folders')
          .select(['id', 'parent_id'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', folderId)
          .executeTakeFirst();
        const fromParentId = before?.parent_id ?? null;

        const srcAccess = await resolveTargetAccess(tx, user, 'folder', folderId);
        if (
          !srcAccess ||
          !srcAccess.exists ||
          srcAccess.deletedAt !== null ||
          srcAccess.accessMode !== 'full' ||
          !can(srcAccess.capabilities, 'folder.move')
        ) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: folder.move required');
        }
        if (targetParentId !== null) {
          const dstAccess = await resolveTargetAccess(tx, user, 'folder', targetParentId);
          if (
            !dstAccess ||
            !dstAccess.exists ||
            dstAccess.deletedAt !== null ||
            dstAccess.accessMode !== 'full' ||
            !can(dstAccess.capabilities, 'folder.create')
          ) {
            throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: destination folder.create required');
          }
        } else if (fromParentId !== null) {
          if (!isTenantAdmin(user)) {
            throw new OltpDomainError(
              'FORBIDDEN',
              403,
              'Forbidden: promoting a folder to workspace root requires sys_admin or sec_admin'
            );
          }
          if (srcAccess.effectiveRole !== 'owner') {
            throw new OltpDomainError(
              'FORBIDDEN',
              403,
              'Forbidden: promoting a folder to workspace root requires effective owner role'
            );
          }
        }
        const res = await moveFolderSubtree(
          tx,
          {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorDisplayName: displayName,
            actorIp: ipAddress,
            folderId,
            targetParentId,
            expectedVersion: parsedVersion.value,
            requireExpectedVersion: true,
            idempotencyKey,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        );
        const row = await tx
          .selectFrom('folders')
          .select([
            'id',
            'parent_id',
            'name',
            'classification',
            'is_pinned',
            'version',
            'updated_at',
          ])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', res.folderId)
          .executeTakeFirstOrThrow();
        await lockTenantSyncFeed(tx, user.tenantId);
        await tx
          .insertInto('sync_changes')
          .values({
            tenant_id: user.tenantId,
            entity_type: 'folder',
            entity_id: row.id,
            folder_id: row.parent_id,
            action: 'folder.moved',
            payload_json: {
              fromParentId,
              toParentId: row.parent_id,
              name: row.name,
              classification: row.classification,
              version: Number(row.version),
              updatedAt: row.updated_at.toISOString(),
            },
          })
          .execute();
        return {
          folder: {
            id: row.id,
            parent_id: row.parent_id,
            name: row.name,
            classification: row.classification,
            is_pinned: row.is_pinned ? 1 : 0,
            version: Number(row.version),
            updated_at: row.updated_at.toISOString(),
          },
        };
      });
      return c.json(moved, 200);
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

  app.delete('/api/folders/:folderId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const folderId = c.req.param('folderId');
    const body = (await c.req.json().catch(() => null)) as {
      expectedVersion?: unknown;
    } | null;
    const parsedVersion = parseOptionalExpectedVersionFromQueryOrBody(
      c.req.query('expectedVersion'),
      body?.expectedVersion
    );
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }

    try {
      const deleted = await withTenantTransaction(db, user.tenantId, async (tx) => {
        await lockTenantFolderHierarchy(tx, user.tenantId);
        const row = await tx
          .selectFrom('folders')
          .select(['id', 'parent_id', 'classification', 'version', 'deleted_at'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', folderId)
          .forUpdate()
          .executeTakeFirst();
        if (!row || row.deleted_at !== null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'Folder not found');
        }
        const access = await resolveTargetAccess(tx, user, 'folder', folderId);
        if (!access || !access.exists || access.deletedAt !== null || access.accessMode === null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'Folder not found');
        }
        const requiredCap = row.parent_id === null ? 'folder.delete_root' : 'folder.delete';
        if (access.accessMode !== 'full' || !can(access.capabilities, requiredCap)) {
          throw new OltpDomainError('FORBIDDEN', 403, `Forbidden: ${requiredCap} required`);
        }
        if (parsedVersion.value === undefined) {
          throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
        }
        if (Number(row.version) !== parsedVersion.value) {
          throw new OltpDomainError('VERSION_CONFLICT', 409, 'Folder version conflict', {
            details: { currentVersion: Number(row.version) },
          });
        }

        const now = new Date();
        const updated = await tx
          .updateTable('folders')
          .set({ deleted_at: now, updated_at: now, version: sql<string>`version + 1` })
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', folderId)
          .returning('version')
          .executeTakeFirstOrThrow();
        // Bump authz_epoch atomically so native files-sync clients invalidate deleted subtree copies.
        await tx
          .updateTable('tenants')
          .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
          .where('id', '=', user.tenantId)
          .execute();
        await lockTenantSyncFeed(tx, user.tenantId);
        await tx
          .insertInto('sync_changes')
          .values({
            tenant_id: user.tenantId,
            entity_type: 'folder',
            entity_id: row.id,
            folder_id: row.parent_id,
            action: 'folder.deleted',
            payload_json: {},
          })
          .execute();
        await recordWebBffAuditAndOutboxInTx(tx, deps, {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: ipAddress,
          correlationId: c.get('correlationId'),
          action: 'folder.deleted',
          targetType: 'folder',
          targetId: row.id,
          classification: row.classification,
          status: 'allowed',
          metadata: {},
        });
        return { ok: true, id: row.id, deletedAt: now.toISOString(), version: Number(updated.version) };
      });
      return c.json(deleted, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 401 | 403 | 404 | 409
        );
      }
      throw err;
    }
  });

  // -------------------------------------------------------------------------
  // Files: Upload Init -> Single PUT -> Commit, Metadata, Content, Search
  // -------------------------------------------------------------------------
  app.post('/api/files/upload-init', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
    if (!syncObjectStore) {
      return c.json(
        { error: 'Object store is not configured', code: 'OBJECT_STORE_UNCONFIGURED' },
        503
      );
    }

    const body = (await c.req.json().catch(() => null)) as {
      folderId?: unknown;
      fileName?: unknown;
      mimeType?: unknown;
      sizeBytes?: unknown;
      conflictPolicy?: unknown;
      operationId?: unknown;
      expectedSha256?: unknown;
      expectedBaseVersionId?: unknown;
      targetFileId?: unknown;
      classification?: unknown;
    } | null;

    const folderId =
      typeof body?.folderId === 'string' && body.folderId.trim().length > 0
        ? body.folderId.trim()
        : null;
    const fileName = validateSafeItemName(body?.fileName);
    const mimeType =
      typeof body?.mimeType === 'string' && body.mimeType.trim().length > 0
        ? body.mimeType.trim().slice(0, 128)
        : 'application/octet-stream';
    const sizeBytes = Number(body?.sizeBytes);
    let conflictPolicy: 'fail' | 'rename' | 'new_version';
    if (body?.conflictPolicy === undefined || body?.conflictPolicy === null || body?.conflictPolicy === 'fail') {
      conflictPolicy = 'fail';
    } else if (body?.conflictPolicy === 'rename') {
      conflictPolicy = 'rename';
    } else if (body?.conflictPolicy === 'overwrite' || body?.conflictPolicy === 'new_version') {
      conflictPolicy = 'new_version';
    } else {
      return c.json(
        { error: 'Invalid conflictPolicy', code: 'INVALID_REQUEST' },
        400
      );
    }

    if (!folderId || !fileName) {
      return c.json({ error: 'folderId and valid fileName are required', code: 'INVALID_REQUEST' }, 400);
    }
    if (mimeType === FILES_NOTE_MIME_TYPE) {
      return c.json(
        { error: 'Native note MIME type cannot be uploaded via binary upload API', code: 'NOTE_BINARY_SYNC_UNSUPPORTED' },
        409
      );
    }
    if (
      !Number.isSafeInteger(sizeBytes) ||
      sizeBytes < 0 ||
      sizeBytes > MAX_SINGLE_UPLOAD_BYTES
    ) {
      return c.json(
        { error: `sizeBytes must be 0..${MAX_SINGLE_UPLOAD_BYTES}`, code: 'INVALID_FILE_SIZE' },
        400
      );
    }

    let operationId: string | null = null;
    if (body?.operationId !== undefined && body?.operationId !== null) {
      const parsedOpId = normalizeUploadOperationId(body.operationId);
      if (!parsedOpId.ok) {
        return c.json({ error: parsedOpId.message, code: parsedOpId.code }, 400);
      }
      operationId = parsedOpId.value;
    }

    let expectedSha256: string | null = null;
    if (body?.expectedSha256 !== undefined && body?.expectedSha256 !== null && body?.expectedSha256 !== '') {
      const parsedSha = normalizeExpectedSha256(body.expectedSha256);
      if (!parsedSha.ok) {
        return c.json({ error: parsedSha.message, code: parsedSha.code }, 400);
      }
      expectedSha256 = parsedSha.value;
    }

    let expectedBaseVersionId: string | null = null;
    if (
      body?.expectedBaseVersionId !== undefined &&
      body?.expectedBaseVersionId !== null &&
      body?.expectedBaseVersionId !== ''
    ) {
      const parsedBase = normalizeExpectedBaseVersionId(body.expectedBaseVersionId);
      if (!parsedBase.ok) {
        return c.json({ error: parsedBase.message, code: parsedBase.code }, 400);
      }
      expectedBaseVersionId = parsedBase.value;
    }

    const targetFileId =
      typeof body?.targetFileId === 'string' && body.targetFileId.trim().length > 0
        ? body.targetFileId.trim()
        : null;
    if (targetFileId && conflictPolicy !== 'new_version') {
      return c.json(
        { error: 'targetFileId is only allowed when conflictPolicy is new_version', code: 'INVALID_REQUEST' },
        400
      );
    }
    if (expectedBaseVersionId !== null && conflictPolicy !== 'new_version') {
      return c.json(
        { error: 'expectedBaseVersionId is only allowed when conflictPolicy is new_version', code: 'INVALID_REQUEST' },
        400
      );
    }

    const parsedClassification = normalizeRequestedClassification(body?.classification);
    if (!parsedClassification.ok) {
      return c.json(
        { error: parsedClassification.message, code: parsedClassification.code },
        400
      );
    }
    const requestedClassification = parsedClassification.value;

    const requestFingerprint = operationId
      ? computeUploadOperationFingerprint({
          folderId,
          targetFileId,
          fileName,
          sizeBytes,
          mimeType,
          classification: requestedClassification,
          conflictPolicy,
          expectedBaseVersionId,
          expectedSha256,
        })
      : null;

    let conflictAudit: { operationId: string; folderId: string } | null = null;
    const setConflictAudit = (info: { operationId: string; folderId: string }) => {
      conflictAudit = info;
    };
    const getConflictAudit = (): { operationId: string; folderId: string } | null =>
      conflictAudit;
    try {
      // Run retention/expiry maintenance in its own short transaction BEFORE the reservation TX
      // so cleanup row locks never overlap with `lockUploadOperationInTx` advisory locks.
      await withTenantTransaction(db, user.tenantId, (tx) =>
        cleanupExpiredUploadOperations(tx, user.tenantId)
      ).catch(() => undefined);

      const initRes = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const { user: liveUser, epoch: liveEpochFromDb } = await loadLiveUserAndEpochInTx(
          tx,
          user.tenantId,
          user.id
        );
        const effectiveUser: OltpAuthUser = user.apiToken
          ? { ...liveUser, apiToken: user.apiToken }
          : liveUser;
        let existingOp: UploadOperationRow | undefined;
        if (operationId && requestFingerprint) {
          await lockUploadOperationInTx(tx, effectiveUser.tenantId, effectiveUser.id, operationId);
          existingOp = (await tx
            .selectFrom('upload_operations')
            .selectAll()
            .where('tenant_id', '=', effectiveUser.tenantId)
            .where('actor_id', '=', effectiveUser.id)
            .where('operation_id', '=', operationId)
            .forUpdate()
            .executeTakeFirst()) as unknown as UploadOperationRow | undefined;
          if (existingOp && existingOp.retention_until.getTime() <= Date.now()) {
            await tx
              .deleteFrom('upload_operations')
              .where('tenant_id', '=', effectiveUser.tenantId)
              .where('actor_id', '=', effectiveUser.id)
              .where('operation_id', '=', operationId)
              .execute();
            existingOp = undefined;
          }

          if (existingOp) {
            // R5-P1-01: Enforce strict global order `operation -> session -> hierarchy -> token`.
            if (existingOp.session_id) {
              await sql`
                SELECT id
                  FROM sync_upload_sessions
                 WHERE tenant_id = ${effectiveUser.tenantId}
                   AND id = ${existingOp.session_id}
                   FOR UPDATE
              `.execute(tx);
            }
            await lockTenantFolderHierarchy(tx, effectiveUser.tenantId);

            const opRequiredScope = existingOp.target_file_id
              ? 'files:version:create'
              : 'files:create';
            if (effectiveUser.apiToken) {
              const liveToken = await verifyApiTokenLiveInTx(tx, {
                tenantId: effectiveUser.tenantId,
                tokenId: effectiveUser.apiToken.id,
                userId: effectiveUser.id,
                requiredScope: opRequiredScope,
                folderId: existingOp.folder_id,
                lockMode: 'share',
              });
              if (!liveToken.ok) {
                if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
                  throw new OltpDomainError(
                    'UPLOAD_OPERATION_NOT_FOUND',
                    404,
                    'Upload operation not found'
                  );
                }
                throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
              }
            }
            const opFolderAccess = await resolveTargetAccess(
              tx,
              effectiveUser,
              'folder',
              existingOp.folder_id
            );
            const opRequiredCap = existingOp.target_file_id
              ? 'item.upload_version'
              : 'item.upload_new';
            if (
              !opFolderAccess ||
              !opFolderAccess.exists ||
              opFolderAccess.deletedAt !== null ||
              opFolderAccess.accessMode !== 'full' ||
              !can(opFolderAccess.capabilities, opRequiredCap)
            ) {
              throw new OltpDomainError(
                'FORBIDDEN',
                403,
                `Forbidden: ${opRequiredCap} required`
              );
            }
            if (existingOp.target_file_id) {
              const opFileAccess = await resolveTargetAccess(
                tx,
                effectiveUser,
                'file',
                existingOp.target_file_id
              );
              if (
                !opFileAccess ||
                !opFileAccess.exists ||
                opFileAccess.deletedAt !== null ||
                opFileAccess.accessMode !== 'full' ||
                !can(opFileAccess.capabilities, 'item.upload_version')
              ) {
                throw new OltpDomainError(
                  'FORBIDDEN',
                  403,
                  'Forbidden: item.upload_version required on target file'
                );
              }
              if (await isFileQuarantinedInTx(tx, effectiveUser.tenantId, existingOp.target_file_id)) {
                throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined');
              }
            }
            if (existingOp.request_fingerprint !== requestFingerprint) {
              setConflictAudit({ operationId, folderId: existingOp.folder_id });
              throw new OltpDomainError(
                'OPERATION_ID_CONFLICT',
                409,
                'operationId has already been used with different upload parameters'
              );
            }

            const now = new Date();
            const liveEpoch = liveEpochFromDb;

            if (existingOp.status === 'completed') {
              const dto = projectUploadOperationDto(liveUser, liveEpoch, existingOp);
              return {
                status: 200 as const,
                payload: {
                  fileId: existingOp.file_id ?? existingOp.target_file_id ?? '',
                  versionId: existingOp.version_id ?? existingOp.session_id ?? '',
                  uploadUrl: null,
                  requiredHeaders: { 'Content-Type': existingOp.mime_type },
                  operationId,
                  operation: dto,
                  replayed: true,
                },
              };
            }

            if (existingOp.status === 'pending' || existingOp.status === 'verifying') {
              const sessionRow = existingOp.session_id
                ? await tx
                    .selectFrom('sync_upload_sessions')
                    .select(['id', 'status', 'expires_at', 'api_token_id'])
                    .where('tenant_id', '=', effectiveUser.tenantId)
                    .where('id', '=', existingOp.session_id)
                    .forUpdate()
                    .executeTakeFirst()
                : undefined;

              const sessionOpen =
                Boolean(sessionRow) &&
                sessionRow!.status === 'open' &&
                sessionRow!.expires_at.getTime() > now.getTime();

              if (sessionOpen && sessionRow) {
                // Re-evaluate live folder AI policy on replay before returning uploadUrl (H-5).
                const replayPolicyRes = await resolveEffectiveFolderAiPolicyInTx(
                  tx,
                  effectiveUser.tenantId,
                  existingOp.folder_id
                );
                if (!replayPolicyRes.ok) {
                  throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder not found');
                }
                const replayExistingFile =
                  existingOp.conflict_policy === 'new_version' && existingOp.target_file_id
                    ? await tx
                        .selectFrom('files')
                        .select('classification')
                        .where('tenant_id', '=', effectiveUser.tenantId)
                        .where('id', '=', existingOp.target_file_id)
                        .executeTakeFirst()
                    : undefined;
                const replayEval = evaluateUploadClassificationPolicy({
                  effectivePolicy: replayPolicyRes.effectivePolicy,
                  existingFileClassification: replayExistingFile?.classification ?? null,
                  requestedClassification: existingOp.requested_classification ?? null,
                });
                if (!replayEval.ok) {
                  await tx
                    .updateTable('sync_upload_sessions')
                    .set({ status: 'aborted', updated_at: now })
                    .where('tenant_id', '=', effectiveUser.tenantId)
                    .where('id', '=', sessionRow.id)
                    .execute();
                  await markUploadOperationFailedInTx(tx, {
                    tenantId: effectiveUser.tenantId,
                    actorId: effectiveUser.id,
                    operationId,
                    sessionId: sessionRow.id,
                    failureCode: replayEval.code,
                    retryable: false,
                  });
                  const rejectOpId = `upcls-reject-${crypto.randomUUID()}`;
                  const scopeSnapshot: AuditScopeSnapshot = {
                    tenantId: effectiveUser.tenantId,
                    targetType: 'folder',
                    targetId: existingOp.folder_id,
                    actorId: effectiveUser.id,
                    capturedAt: now.toISOString(),
                  };
                  await recordAuditLog(tx, {
                    tenantId: effectiveUser.tenantId,
                    operationId: rejectOpId,
                    actorId: effectiveUser.id,
                    actorEmail: effectiveUser.email,
                    actorIp: auth.session.ipAddress,
                    action: 'upload.classification_rejected',
                    targetType: 'folder',
                    targetId: existingOp.folder_id,
                    status: 'blocked',
                    scopeSnapshot,
                    correlationId: c.get('correlationId'),
                    metadata: {
                      folderId: existingOp.folder_id,
                      uploadOperationId: operationId,
                      policyVersion: replayEval.policyVersion,
                      decisionReason: replayEval.decisionReason,
                      errorCode: replayEval.code,
                    },
                  });
                  await enqueueOutboxEvent(
                    tx,
                    {
                      tenantId: effectiveUser.tenantId,
                      operationId: rejectOpId,
                      eventType: 'upload.classification_rejected',
                      sink: 'retraced',
                      scopeSnapshot,
                      payload: {
                        actorId: effectiveUser.id,
                        folderId: existingOp.folder_id,
                        uploadOperationId: operationId,
                        policyVersion: replayEval.policyVersion,
                        decisionReason: replayEval.decisionReason,
                        errorCode: replayEval.code,
                        status: 'blocked',
                      },
                    },
                    boss,
                    { capacityPolicy: auditCapacityPolicy }
                  );
                  return {
                    status: replayEval.status,
                    payload: {
                      error: replayEval.message,
                      code: replayEval.code,
                      policyVersion: replayEval.policyVersion,
                      decisionReason: replayEval.decisionReason,
                    },
                  };
                }

                // Token rotation survival: the caller owns `(tenant_id, actor_id, operation_id)`,
                // just passed live token/ACL verification and matched the request fingerprint.
                const nextTokenId = effectiveUser.apiToken?.id ?? null;
                if (sessionRow.api_token_id !== nextTokenId) {
                  await tx
                    .updateTable('sync_upload_sessions')
                    .set({
                      api_token_id: nextTokenId,
                      authz_epoch: liveEpoch,
                      updated_at: now,
                    })
                    .where('tenant_id', '=', effectiveUser.tenantId)
                    .where('id', '=', sessionRow.id)
                    .execute();
                }
                const dto = projectUploadOperationDto(liveUser, liveEpoch, existingOp);
                return {
                  status: 200 as const,
                  payload: {
                    fileId: existingOp.target_file_id ?? sessionRow.id,
                    versionId: sessionRow.id,
                    uploadUrl:
                      existingOp.status === 'pending'
                        ? `/api/files/upload-put/${encodeURIComponent(sessionRow.id)}`
                        : null,
                    requiredHeaders: { 'Content-Type': existingOp.mime_type },
                    classificationDecision: replayEval.decision,
                    operationId,
                    operation: dto,
                    replayed: true,
                  },
                };
              }

              // Underlying session expired or closed while operation was open: retry cleanly below.
            } else if (existingOp.status === 'failed' && !existingOp.retryable) {
              throw new OltpDomainError(
                existingOp.failure_code ?? 'UPLOAD_OPERATION_FAILED',
                409,
                `Upload operation previously failed and is not retryable (${existingOp.failure_code ?? 'unknown'})`
              );
            }
          }
        }

        // R4-P1-01: Hold exclusive hierarchy lock BEFORE acquiring API token FOR SHARE
        // (eliminates 3-way upload/token/MCP deadlock cycle; re-entrant with downstream locks).
        await lockTenantFolderHierarchy(tx, effectiveUser.tenantId);

        // H-5: Live API token verification under FOR SHARE BEFORE probing folders/files.
        if (effectiveUser.apiToken) {
          const initialScope =
            targetFileId !== null || expectedBaseVersionId !== null || conflictPolicy === 'new_version'
              ? 'files:version:create'
              : 'files:create';
          const liveToken = await verifyApiTokenLiveInTx(tx, {
            tenantId: effectiveUser.tenantId,
            tokenId: effectiveUser.apiToken.id,
            userId: effectiveUser.id,
            requiredScope: initialScope,
            folderId,
            lockMode: 'share',
          });
          if (!liveToken.ok) {
            // Allow `files:create`-only tokens when conflictPolicy === 'new_version' without targetFileId/baseVersionId
            // only if they are creating a brand-new file (we re-check strictly below without leaking existing files).
            if (
              !(
                liveToken.code === 'TOKEN_SCOPE_INSUFFICIENT' &&
                conflictPolicy === 'new_version' &&
                targetFileId === null &&
                expectedBaseVersionId === null
              )
            ) {
              if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
                throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder not found');
              }
              throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
            }
          }
        }

        const folderAccess = await resolveTargetAccess(tx, effectiveUser, 'folder', folderId);
        if (!folderAccess || !folderAccess.exists || folderAccess.deletedAt !== null) {
          throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder not found');
        }
        // Preserve non-linear 8-role capability model: uploader / previewer_uploader
        // hold item.upload_new (and optionally item.upload_version) WITHOUT item.download.
        if (folderAccess.accessMode !== 'full') {
          throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: full folder access required');
        }

        let resolvedName = fileName;
        let existingFileId: string | null = null;
        let expectedVersion: string | null = null;

        // H-4: Pre-check required scope & capability BEFORE probing `files` so callers
        // cannot enumerate `targetFileId` or filenames via 404/403/409 side channels.
        if (conflictPolicy === 'fail' || conflictPolicy === 'rename') {
          if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:create')) {
            throw new OltpDomainError(
              'TOKEN_SCOPE_INSUFFICIENT',
              403,
              'API token lacks required scope: files:create'
            );
          }
          if (!can(folderAccess.capabilities, 'item.upload_new')) {
            throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_new required');
          }
        } else if (targetFileId !== null || expectedBaseVersionId !== null) {
          if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:version:create')) {
            throw new OltpDomainError(
              'TOKEN_SCOPE_INSUFFICIENT',
              403,
              'API token lacks required scope: files:version:create'
            );
          }
          if (!can(folderAccess.capabilities, 'item.upload_version')) {
            throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_version required');
          }
        } else {
          // `conflictPolicy === 'new_version'` without `targetFileId`/`expectedBaseVersionId`:
          // require `files:version:create` AND `item.upload_version` up front to prevent filename probing.
          if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:version:create')) {
            throw new OltpDomainError(
              'TOKEN_SCOPE_INSUFFICIENT',
              403,
              'API token lacks required scope: files:version:create'
            );
          }
          if (!can(folderAccess.capabilities, 'item.upload_version')) {
            throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_version required');
          }
        }

        const existing = targetFileId
          ? await tx
              .selectFrom('files')
              .select(['id', 'version', 'current_version_id', 'name', 'mime_type', 'classification'])
              .where('tenant_id', '=', effectiveUser.tenantId)
              .where('id', '=', targetFileId)
              .where('folder_id', '=', folderId)
              .where('deleted_at', 'is', null)
              .where('upload_state', '=', 'active')
              .executeTakeFirst()
          : await tx
              .selectFrom('files')
              .select(['id', 'version', 'current_version_id', 'name', 'mime_type', 'classification'])
              .where('tenant_id', '=', effectiveUser.tenantId)
              .where('folder_id', '=', folderId)
              .where('name', '=', fileName)
              .where('deleted_at', 'is', null)
              .where('upload_state', '=', 'active')
              .orderBy('id', 'asc')
              .executeTakeFirst();

        if (targetFileId && !existing) {
          throw new OltpDomainError('FILE_NOT_FOUND', 404, 'Target file not found in folder');
        }

        if (existing) {
          if (conflictPolicy === 'new_version') {
            if (existing.mime_type === FILES_NOTE_MIME_TYPE) {
              throw new OltpDomainError(
                'NOTE_BINARY_SYNC_UNSUPPORTED',
                409,
                'Native note cannot be updated via binary upload API'
              );
            }
            const fileAccess = await resolveTargetAccess(tx, effectiveUser, 'file', existing.id);
            if (
              !fileAccess ||
              !fileAccess.exists ||
              fileAccess.deletedAt !== null ||
              fileAccess.accessMode !== 'full' ||
              !can(fileAccess.capabilities, 'item.upload_version')
            ) {
              throw new OltpDomainError(
                'FORBIDDEN',
                403,
                'Forbidden: item.upload_version required on target file'
              );
            }
            if (await isFileQuarantinedInTx(tx, effectiveUser.tenantId, existing.id)) {
              throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined');
            }
            if (expectedBaseVersionId === null) {
              throw new OltpDomainError(
                'EXPECTED_VERSION_REQUIRED',
                400,
                'expectedBaseVersionId is required when conflictPolicy is new_version or overwrite'
              );
            }
            {
              const currentVersionId =
                existing.current_version_id ??
                (
                  await tx
                    .selectFrom('file_objects')
                    .select('version_id')
                    .where('tenant_id', '=', effectiveUser.tenantId)
                    .where('file_id', '=', existing.id)
                    .where('file_version', '=', existing.version)
                    .executeTakeFirst()
                )?.version_id ??
                null;
              if (currentVersionId !== expectedBaseVersionId) {
                throw new OltpDomainError(
                  'BASE_VERSION_CONFLICT',
                  409,
                  'Base version conflict',
                  { details: { currentVersionId } }
                );
              }
            }
            existingFileId = existing.id;
            expectedVersion = existing.version;
            resolvedName = existing.name;
          } else if (conflictPolicy === 'rename') {
            resolvedName = buildConflictRenamedFileName(fileName);
          } else {
            throw new OltpDomainError('FILE_CONFLICT', 409, 'A file with this name already exists');
          }
        } else {
          if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:create')) {
            throw new OltpDomainError(
              'TOKEN_SCOPE_INSUFFICIENT',
              403,
              'API token lacks required scope: files:create'
            );
          }
          if (!can(folderAccess.capabilities, 'item.upload_new')) {
            throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_new required');
          }
          if (expectedBaseVersionId !== null) {
            throw new OltpDomainError(
              'BASE_VERSION_CONFLICT',
              409,
              'Base version conflict'
            );
          }
        }

        // Hierarchy lock already acquired above (before API token FOR SHARE) to serialize
        // policy checks and avoid the 3-way upload/token/MCP deadlock cycle (M-8, R4-P1-01).

        const folderPolicyRes = await resolveEffectiveFolderAiPolicyInTx(
          tx,
          effectiveUser.tenantId,
          folderId
        );
        if (!folderPolicyRes.ok) {
          throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder not found');
        }
        const existingClassificationForEval: ClassificationLabel | null = existing && conflictPolicy === 'new_version'
          ? existing.classification
          : null;
        const classificationEval = evaluateUploadClassificationPolicy({
          effectivePolicy: folderPolicyRes.effectivePolicy,
          existingFileClassification: existingClassificationForEval,
          requestedClassification,
        });
        if (!classificationEval.ok) {
          if (existingOp && operationId) {
            await markUploadOperationFailedInTx(tx, {
              tenantId: effectiveUser.tenantId,
              actorId: effectiveUser.id,
              operationId,
              failureCode: classificationEval.code,
              retryable: false,
            });
          }
          const rejectOpId = `upcls-reject-${crypto.randomUUID()}`;
          const scopeSnapshot: AuditScopeSnapshot = {
            tenantId: effectiveUser.tenantId,
            targetType: 'folder',
            targetId: folderId,
            actorId: effectiveUser.id,
            capturedAt: new Date().toISOString(),
          };
          await recordAuditLog(tx, {
            tenantId: effectiveUser.tenantId,
            operationId: rejectOpId,
            actorId: effectiveUser.id,
            actorEmail: effectiveUser.email,
            actorIp: auth.session.ipAddress,
            action: 'upload.classification_rejected',
            targetType: 'folder',
            targetId: folderId,
            status: 'blocked',
            scopeSnapshot,
            correlationId: c.get('correlationId'),
            metadata: {
              folderId,
              policyVersion: classificationEval.policyVersion,
              decisionReason: classificationEval.decisionReason,
              errorCode: classificationEval.code,
            },
          });
          await enqueueOutboxEvent(
            tx,
            {
              tenantId: effectiveUser.tenantId,
              operationId: rejectOpId,
              eventType: 'upload.classification_rejected',
              sink: 'retraced',
              scopeSnapshot,
              payload: {
                actorId: effectiveUser.id,
                folderId,
                policyVersion: classificationEval.policyVersion,
                decisionReason: classificationEval.decisionReason,
                errorCode: classificationEval.code,
                status: 'blocked',
              },
            },
            boss,
            { capacityPolicy: auditCapacityPolicy }
          );
          return {
            status: classificationEval.status,
            payload: {
              error: classificationEval.message,
              code: classificationEval.code,
              policyVersion: classificationEval.policyVersion,
              decisionReason: classificationEval.decisionReason,
            },
          };
        }
        const classificationDecision: UploadClassificationDecision = classificationEval.decision;

        // Fail closed on audit capacity BEFORE opening upload sessions (M-8).
        await assertAuditCapacityAvailable(
          tx,
          effectiveUser.tenantId,
          auditCapacityPolicy,
          'retraced'
        );

        const chunkSizeBytes = Math.min(DEFAULT_SINGLE_UPLOAD_CHUNK_BYTES, MAX_SYNC_CHUNK_BYTES);
        const chunkCount = Math.max(1, Math.ceil(sizeBytes / chunkSizeBytes));
        const sessionId = crypto.randomUUID();
        const liveEpoch = liveEpochFromDb;
        const now = new Date();
        const expiresAt = new Date(now.getTime() + SINGLE_UPLOAD_SESSION_TTL_MS);

        await tx
          .insertInto('sync_upload_sessions')
          .values({
            id: sessionId,
            tenant_id: effectiveUser.tenantId,
            actor_id: effectiveUser.id,
            folder_id: folderId,
            file_id: existingFileId,
            file_name: resolvedName,
            relative_path: resolvedName,
            mime_type: mimeType,
            expected_version: expectedVersion,
            expected_sha256: expectedSha256 ?? '0'.repeat(64),
            expected_sha256_required: Boolean(expectedSha256),
            requested_classification: requestedClassification,
            operation_id: operationId,
            total_size_bytes: String(sizeBytes),
            chunk_size_bytes: chunkSizeBytes,
            chunk_count: chunkCount,
            uploaded_chunks_json: {},
            status: 'open',
            authz_epoch: liveEpoch,
            api_token_id: effectiveUser.apiToken?.id ?? null,
            expires_at: expiresAt,
          })
          .execute();

        const basePayload = {
          fileId: existingFileId ?? sessionId,
          versionId: sessionId,
          uploadUrl: `/api/files/upload-put/${encodeURIComponent(sessionId)}`,
          requiredHeaders: {
            'Content-Type': mimeType,
          },
          classificationDecision,
        };

        if (operationId && requestFingerprint) {
          let opRow: UploadOperationRow;
          if (existingOp) {
            opRow = (await tx
              .updateTable('upload_operations')
              .set({
                session_id: sessionId,
                target_file_id: existingFileId ?? targetFileId,
                status: 'pending',
                retryable: true,
                failure_code: null,
                expires_at: expiresAt,
                retention_until: sql`GREATEST(retention_until, ${expiresAt})`,
                updated_at: now,
              })
              .where('tenant_id', '=', effectiveUser.tenantId)
              .where('actor_id', '=', effectiveUser.id)
              .where('operation_id', '=', operationId)
              .returningAll()
              .executeTakeFirstOrThrow()) as unknown as UploadOperationRow;
          } else {
            opRow = await createUploadOperationInTx(tx, {
              tenantId: effectiveUser.tenantId,
              actorId: effectiveUser.id,
              operationId,
              requestFingerprint,
              folderId,
              targetFileId: existingFileId ?? targetFileId,
              fileName,
              mimeType,
              sizeBytes,
              requestedClassification,
              conflictPolicy,
              expectedBaseVersionId,
              expectedSha256,
              sessionId,
              expiresAt,
              now,
            });
          }
          const auditOpId = `upop-${crypto.randomUUID()}`;
          const scopeSnapshot: AuditScopeSnapshot = {
            tenantId: effectiveUser.tenantId,
            targetType: 'upload_operation',
            targetId: opRow.id,
            actorId: effectiveUser.id,
            capturedAt: now.toISOString(),
          };
          await recordAuditLog(tx, {
            tenantId: effectiveUser.tenantId,
            operationId: auditOpId,
            actorId: effectiveUser.id,
            actorEmail: effectiveUser.email,
            actorIp: auth.session.ipAddress,
            action: 'upload_operation.created',
            targetType: 'upload_operation',
            targetId: opRow.id,
            status: 'allowed',
            scopeSnapshot,
            correlationId: c.get('correlationId'),
            metadata: {
              uploadOperationId: operationId,
              folderId,
              conflictPolicy,
              retried: Boolean(existingOp),
            },
          });
          await enqueueOutboxEvent(
            tx,
            {
              tenantId: effectiveUser.tenantId,
              operationId: auditOpId,
              eventType: 'upload_operation.created',
              sink: 'retraced',
              scopeSnapshot,
              payload: {
                actorId: effectiveUser.id,
                uploadOperationId: operationId,
                folderId,
                conflictPolicy,
                retried: Boolean(existingOp),
                status: 'allowed',
              },
            },
            boss,
            { capacityPolicy: auditCapacityPolicy }
          );
          const dto = projectUploadOperationDto(liveUser, liveEpoch, opRow);
          return {
            status: 200 as const,
            payload: {
              ...basePayload,
              operationId,
              operation: dto,
              replayed: false,
            },
          };
        }

        return {
          status: 200 as const,
          payload: basePayload,
        };
      });
      return c.json(initRes.payload, initRes.status);
    } catch (err) {
      const auditInfo = getConflictAudit();
      if (auditInfo) {
        await withTenantTransaction(db, user.tenantId, async (tx) => {
          const auditOpId = `upop-${crypto.randomUUID()}`;
          const scopeSnapshot: AuditScopeSnapshot = {
            tenantId: user.tenantId,
            targetType: 'upload_operation',
            targetId: auditInfo.operationId,
            actorId: user.id,
            capturedAt: new Date().toISOString(),
          };
          await recordAuditLog(tx, {
            tenantId: user.tenantId,
            operationId: auditOpId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: auth.session.ipAddress,
            action: 'upload_operation.failed',
            targetType: 'upload_operation',
            targetId: auditInfo.operationId,
            status: 'blocked',
            scopeSnapshot,
            correlationId: c.get('correlationId'),
            metadata: {
              uploadOperationId: auditInfo.operationId,
              folderId: auditInfo.folderId,
              failureCode: 'OPERATION_ID_CONFLICT',
            },
          });
          await enqueueOutboxEvent(
            tx,
            {
              tenantId: user.tenantId,
              operationId: auditOpId,
              eventType: 'upload_operation.failed',
              sink: 'retraced',
              scopeSnapshot,
              payload: {
                actorId: user.id,
                uploadOperationId: auditInfo.operationId,
                folderId: auditInfo.folderId,
                failureCode: 'OPERATION_ID_CONFLICT',
                status: 'blocked',
              },
            },
            boss,
            { capacityPolicy: auditCapacityPolicy }
          );
        }).catch(() => undefined);
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 401 | 403 | 404 | 409 | 422
        );
      }
      throw err;
    }
  });

  app.put('/api/files/upload-put/:sessionId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
    if (!syncObjectStore) {
      return c.json(
        { error: 'Object store is not configured', code: 'OBJECT_STORE_UNCONFIGURED' },
        503
      );
    }
    const sessionId = c.req.param('sessionId');
    const contentLengthRaw = c.req.header('content-length');
    let parsedContentLength: number | undefined;
    if (contentLengthRaw !== undefined) {
      const n = Number.parseInt(contentLengthRaw, 10);
      if (Number.isFinite(n) && n >= 0) {
        parsedContentLength = n;
        if (n > MAX_SINGLE_UPLOAD_BYTES) {
          return c.json({ error: 'Payload too large', code: 'PAYLOAD_TOO_LARGE' }, 413);
        }
      }
    }

    let expectedSize: number;
    try {
      expectedSize = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const session = await tx
          .selectFrom('sync_upload_sessions')
          .select(['id', 'actor_id', 'api_token_id', 'status', 'expires_at', 'total_size_bytes'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', sessionId)
          .executeTakeFirst();
        if (!session) {
          throw new OltpDomainError('UPLOAD_SESSION_NOT_FOUND', 404, 'Upload session not found');
        }
        if (session.actor_id !== user.id) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another user');
        }
        if (user.apiToken && session.api_token_id !== user.apiToken.id) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another credential');
        }
        if (session.status !== 'open') {
          throw new OltpDomainError('UPLOAD_SESSION_CLOSED', 409, 'Upload session is not open');
        }
        if (session.expires_at.getTime() <= Date.now()) {
          throw new OltpDomainError('UPLOAD_SESSION_EXPIRED', 409, 'Upload session expired');
        }
        const totalSize = Number(session.total_size_bytes);
        if (totalSize > MAX_SINGLE_UPLOAD_BYTES) {
          throw new OltpDomainError('PAYLOAD_TOO_LARGE', 413, 'Payload too large');
        }
        if (parsedContentLength !== undefined && parsedContentLength > totalSize) {
          throw new OltpDomainError(
            'SIZE_MISMATCH',
            422,
            `Expected ${totalSize} bytes, got ${parsedContentLength}`
          );
        }
        return totalSize;
      });
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 413 | 422
        );
      }
      throw err;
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
          if (total > MAX_SINGLE_UPLOAD_BYTES) {
            await reader.cancel().catch(() => undefined);
            return c.json({ error: 'Payload too large', code: 'PAYLOAD_TOO_LARGE' }, 413);
          }
          if (total > expectedSize) {
            await reader.cancel().catch(() => undefined);
            return c.json(
              {
                error: `Expected ${expectedSize} bytes, received more than ${expectedSize}`,
                code: 'SIZE_MISMATCH',
              },
              422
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

    let sessionKeyForCleanup: string | null = null;
    try {
      // Phase 1: short validation read WITHOUT holding lockTenantFolderHierarchy during S3 I/O (`H-12`).
      const prep = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const session = await tx
          .selectFrom('sync_upload_sessions')
          .selectAll()
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', sessionId)
          .executeTakeFirst();
        if (!session) {
          throw new OltpDomainError('UPLOAD_SESSION_NOT_FOUND', 404, 'Upload session not found');
        }
        if (session.actor_id !== user.id) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another user');
        }
        if (user.apiToken && session.api_token_id !== user.apiToken.id) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another credential');
        }
        if (session.status !== 'open') {
          throw new OltpDomainError('UPLOAD_SESSION_CLOSED', 409, 'Upload session is not open');
        }
        if (session.expires_at.getTime() <= Date.now()) {
          throw new OltpDomainError('UPLOAD_SESSION_EXPIRED', 409, 'Upload session expired');
        }
        if (user.apiToken) {
          const requiredScope = session.file_id ? 'files:version:create' : 'files:create';
          const liveToken = await verifyApiTokenLiveInTx(tx, {
            tenantId: user.tenantId,
            tokenId: user.apiToken.id,
            userId: user.id,
            requiredScope,
            folderId: session.folder_id,
            lockMode: 'share',
          });
          if (!liveToken.ok) {
            throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
          }
        }
        const liveEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id);
        if (liveEpoch !== session.authz_epoch) {
          throw new OltpDomainError('AUTHZ_EPOCH_STALE', 409, 'Authorization generation changed');
        }
        const folderAccess = await resolveTargetAccess(tx, user, 'folder', session.folder_id);
        const requiredCap = session.file_id ? 'item.upload_version' : 'item.upload_new';
        if (
          !folderAccess ||
          !folderAccess.exists ||
          folderAccess.deletedAt !== null ||
          folderAccess.accessMode !== 'full' ||
          !can(folderAccess.capabilities, requiredCap)
        ) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Upload permission revoked');
        }
        const expectedSize = Number(session.total_size_bytes);
        if (bytes.byteLength !== expectedSize) {
          throw new OltpDomainError(
            'SIZE_MISMATCH',
            422,
            `Expected ${expectedSize} bytes, got ${bytes.byteLength}`
          );
        }
        return {
          sessionId: session.id,
          folderId: session.folder_id,
          fileId: session.file_id,
          authzEpoch: session.authz_epoch,
          chunkCount: session.chunk_count,
          chunkSizeBytes: session.chunk_size_bytes,
          expectedSha256: session.expected_sha256,
          expectedSha256Required: Boolean(session.expected_sha256_required),
          operationId: session.operation_id,
        };
      });

      // Phase 2: write object chunks under an attempt-specific prefix OUTSIDE PostgreSQL transaction & lock.
      const fullSha256 = sha256Hex(bytes);
      if (prep.expectedSha256Required && !hexEqualConstantTime(fullSha256, prep.expectedSha256)) {
        const callerTokenId = user.apiToken?.id ?? null;
        const mismatchOutcome = await withTenantTransaction(db, user.tenantId, async (tx) => {
          // Global lock order (C-1): lock `upload_operations` BEFORE `sync_upload_sessions`.
          if (prep.operationId) {
            await lockUploadOperationInTx(tx, user.tenantId, user.id, prep.operationId);
          }
          // Fence against concurrent credential rebinding (Codex P2 5046635012):
          // only abort session / fail operation if this caller still owns the session credential.
          const currentSession = await tx
            .selectFrom('sync_upload_sessions')
            .select(['id', 'api_token_id', 'status', 'uploaded_chunks_json'])
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', prep.sessionId)
            .where('actor_id', '=', user.id)
            .forUpdate()
            .executeTakeFirst();
          if (
            !currentSession ||
            currentSession.status !== 'open' ||
            currentSession.api_token_id !== callerTokenId
          ) {
            return { conflict: false as const, cleanedSessionKey: null };
          }
          // Preserve already-adopted content: mismatched retry returns 409 instead of aborting!
          if (
            currentSession.uploaded_chunks_json &&
            typeof currentSession.uploaded_chunks_json === 'object' &&
            Object.keys(currentSession.uploaded_chunks_json).length > 0
          ) {
            return { conflict: true as const, cleanedSessionKey: null };
          }
          if (prep.operationId) {
            const markedFailed = await markUploadOperationFailedInTx(tx, {
              tenantId: user.tenantId,
              actorId: user.id,
              operationId: prep.operationId,
              sessionId: prep.sessionId,
              failureCode: 'FILE_HASH_MISMATCH',
              retryable: true,
            });
            if (markedFailed) {
              const auditOpId = `upop-${crypto.randomUUID()}`;
              const scopeSnapshot: AuditScopeSnapshot = {
                tenantId: user.tenantId,
                targetType: 'upload_operation',
                targetId: prep.operationId,
                actorId: user.id,
                capturedAt: new Date().toISOString(),
              };
              await recordAuditLog(tx, {
                tenantId: user.tenantId,
                operationId: auditOpId,
                actorId: user.id,
                actorEmail: user.email,
                actorIp: auth.session.ipAddress,
                action: 'upload_operation.failed',
                targetType: 'upload_operation',
                targetId: prep.operationId,
                status: 'failed',
                scopeSnapshot,
                correlationId: c.get('correlationId'),
                metadata: {
                  uploadOperationId: prep.operationId,
                  failureCode: 'FILE_HASH_MISMATCH',
                  retryable: true,
                },
              });
              await enqueueOutboxEvent(
                tx,
                {
                  tenantId: user.tenantId,
                  operationId: auditOpId,
                  eventType: 'upload_operation.failed',
                  sink: 'retraced',
                  scopeSnapshot,
                  payload: {
                    actorId: user.id,
                    uploadOperationId: prep.operationId,
                    failureCode: 'FILE_HASH_MISMATCH',
                    retryable: true,
                    status: 'failed',
                  },
                },
                boss,
                { capacityPolicy: auditCapacityPolicy }
              );
            }
          }
          await tx
            .updateTable('sync_upload_sessions')
            .set({ status: 'aborted', updated_at: new Date() })
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', prep.sessionId)
            .where('actor_id', '=', user.id)
            .where('status', '=', 'open')
            .execute();
          return { conflict: false as const, cleanedSessionKey: `${user.tenantId}/${prep.sessionId}` };
        }).catch(() => ({ conflict: false as const, cleanedSessionKey: null }));
        if (mismatchOutcome.conflict) {
          throw new OltpDomainError(
            'UPLOAD_CONTENT_CONFLICT',
            409,
            'Upload session already received different content'
          );
        }
        const cleanedSessionKey = mismatchOutcome.cleanedSessionKey;
        // Only delete session chunks if this caller still owned and aborted the session.
        if (cleanedSessionKey) {
          await syncObjectStore.deleteSessionChunks(cleanedSessionKey).catch(() => undefined);
        }
        throw new OltpDomainError(
          'FILE_HASH_MISMATCH',
          422,
          'Uploaded bytes SHA-256 does not match expectedSha256'
        );
      }
      const attemptId = crypto.randomUUID();
      const attemptSessionKey = `${user.tenantId}/${prep.sessionId}/${attemptId}`;
      sessionKeyForCleanup = attemptSessionKey;
      const uploadedChunks: Record<string, { chunkKey: string; sha256: string; sizeBytes: number }> = {};

      for (let idx = 0; idx < prep.chunkCount; idx += 1) {
        const start = idx * prep.chunkSizeBytes;
        const end = Math.min(start + prep.chunkSizeBytes, bytes.byteLength);
        const slice = bytes.byteLength === 0 ? new Uint8Array(0) : bytes.subarray(start, end);
        const chunkKey = await syncObjectStore.putChunk(attemptSessionKey, idx, slice);
        uploadedChunks[String(idx)] = {
          chunkKey,
          sha256: sha256Hex(slice),
          sizeBytes: slice.byteLength,
        };
      }

      // Phase 3: short commit TX re-validating session, authz epoch, and live permissions.
      // Global lock order (C-1): lock `upload_operations` BEFORE `sync_upload_sessions`.
      const result = await withTenantTransaction(db, user.tenantId, async (tx) => {
        if (prep.operationId) {
          await lockUploadOperationInTx(tx, user.tenantId, user.id, prep.operationId);
          await tx
            .selectFrom('upload_operations')
            .select('id')
            .where('tenant_id', '=', user.tenantId)
            .where('actor_id', '=', user.id)
            .where('operation_id', '=', prep.operationId)
            .forUpdate()
            .executeTakeFirst();
        }
        const session = await tx
          .selectFrom('sync_upload_sessions')
          .select([
            'id',
            'actor_id',
            'api_token_id',
            'status',
            'expires_at',
            'folder_id',
            'file_id',
            'authz_epoch',
            'chunk_count',
            'total_size_bytes',
            'uploaded_chunks_json',
            'expected_sha256',
            'expected_sha256_required',
            'operation_id',
          ])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', sessionId)
          .forUpdate()
          .executeTakeFirst();
        if (!session) {
          throw new OltpDomainError('UPLOAD_SESSION_NOT_FOUND', 404, 'Upload session not found');
        }
        if (session.actor_id !== user.id) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another user');
        }
        if (user.apiToken && session.api_token_id !== user.apiToken.id) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another credential');
        }
        if (session.status !== 'open') {
          throw new OltpDomainError('UPLOAD_SESSION_CLOSED', 409, 'Upload session is not open');
        }
        if (session.expires_at.getTime() <= Date.now()) {
          throw new OltpDomainError('UPLOAD_SESSION_EXPIRED', 409, 'Upload session expired');
        }
        if (user.apiToken) {
          const requiredScope = session.file_id ? 'files:version:create' : 'files:create';
          const liveToken = await verifyApiTokenLiveInTx(tx, {
            tenantId: user.tenantId,
            tokenId: user.apiToken.id,
            userId: user.id,
            requiredScope,
            folderId: session.folder_id,
            lockMode: 'share',
          });
          if (!liveToken.ok) {
            throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
          }
        }
        const liveEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id);
        if (liveEpoch !== session.authz_epoch) {
          throw new OltpDomainError('AUTHZ_EPOCH_STALE', 409, 'Authorization generation changed');
        }
        const folderAccess = await resolveTargetAccess(tx, user, 'folder', session.folder_id);
        const requiredCap = session.file_id ? 'item.upload_version' : 'item.upload_new';
        if (
          !folderAccess ||
          !folderAccess.exists ||
          folderAccess.deletedAt !== null ||
          folderAccess.accessMode !== 'full' ||
          !can(folderAccess.capabilities, requiredCap)
        ) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Upload permission revoked');
        }

        let previousAttemptKey: string | null = null;
        const attemptPrefix = `_chunks/${user.tenantId}/${session.id}/`;
        const prevChunks = session.uploaded_chunks_json;
        if (prevChunks && typeof prevChunks === 'object') {
          for (const entry of Object.values(prevChunks)) {
            const key = entry?.chunkKey;
            if (typeof key !== 'string' || !key.startsWith(attemptPrefix)) continue;
            const rest = key.slice(attemptPrefix.length);
            const slashIdx = rest.indexOf('/');
            if (slashIdx > 0) {
              previousAttemptKey = `${user.tenantId}/${session.id}/${rest.slice(0, slashIdx)}`;
              break;
            }
          }
        }

        if (prevChunks && typeof prevChunks === 'object' && Object.keys(prevChunks).length > 0) {
          const isComplete = hasCompleteUploadedChunks(
            prevChunks,
            session.chunk_count,
            Number(session.total_size_bytes)
          );
          const allChunksMatch =
            isComplete &&
            hexEqualConstantTime(fullSha256, session.expected_sha256) &&
            Object.entries(uploadedChunks).every(([idx, entry]) => {
              const prev = prevChunks[idx];
              return (
                Boolean(prev) &&
                prev.sizeBytes === entry.sizeBytes &&
                hexEqualConstantTime(prev.sha256, entry.sha256)
              );
            });
          if (allChunksMatch) {
            return {
              etag: fullSha256,
              previousAttemptKey: attemptSessionKey,
              cleanupCurrentAttempt: true,
            };
          }
          throw new OltpDomainError(
            'UPLOAD_CONTENT_CONFLICT',
            409,
            'Upload session already received different or partial chunk content'
          );
        }

        if (
          session.expected_sha256_required &&
          !hexEqualConstantTime(fullSha256, session.expected_sha256)
        ) {
          throw new OltpDomainError(
            'FILE_HASH_MISMATCH',
            422,
            'Uploaded bytes SHA-256 does not match expectedSha256'
          );
        }

        await tx
          .updateTable('sync_upload_sessions')
          .set({
            ...(session.expected_sha256_required ? {} : { expected_sha256: fullSha256 }),
            uploaded_chunks_json: uploadedChunks,
            updated_at: new Date(),
          })
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', session.id)
          .execute();

        if (session.operation_id) {
          await markUploadOperationVerifyingInTx(tx, {
            tenantId: user.tenantId,
            actorId: user.id,
            operationId: session.operation_id,
          });
        }

        return { etag: fullSha256, previousAttemptKey, cleanupCurrentAttempt: false };
      });
      sessionKeyForCleanup = null;
      if (
        result.previousAttemptKey &&
        (result.cleanupCurrentAttempt || result.previousAttemptKey !== attemptSessionKey)
      ) {
        await syncObjectStore.deleteSessionChunks(result.previousAttemptKey).catch(() => undefined);
      }
      return c.json({ etag: result.etag }, 200);
    } catch (err) {
      if (sessionKeyForCleanup) {
        await syncObjectStore.deleteSessionChunks(sessionKeyForCleanup).catch(() => undefined);
      }
      if (err instanceof OltpDomainError) {
        if (
          err.code === 'TOKEN_EXPIRED_OR_REVOKED' ||
          err.code === 'TOKEN_SCOPE_INSUFFICIENT' ||
          err.code === 'TOKEN_FOLDER_OUT_OF_SCOPE' ||
          err.code === 'TOKEN_INVALID_SCOPE' ||
          err.code === 'AUTHZ_EPOCH_STALE' ||
          err.code === 'FORBIDDEN'
        ) {
          const callerTokenId = user.apiToken?.id ?? null;
          const abortedKey = await withTenantTransaction(db, user.tenantId, async (tx) => {
            const peek = await tx
              .selectFrom('sync_upload_sessions')
              .select(['actor_id', 'operation_id'])
              .where('tenant_id', '=', user.tenantId)
              .where('id', '=', sessionId)
              .where('actor_id', '=', user.id)
              .executeTakeFirst();
            // Global lock order (C-1): lock `upload_operations` BEFORE `sync_upload_sessions`.
            if (peek?.operation_id) {
              await lockUploadOperationInTx(tx, user.tenantId, user.id, peek.operation_id);
            }
            // Fence against concurrent credential rebinding (Codex P2 5046635012).
            const currentSession = await tx
              .selectFrom('sync_upload_sessions')
              .select(['id', 'api_token_id', 'status', 'operation_id'])
              .where('tenant_id', '=', user.tenantId)
              .where('id', '=', sessionId)
              .where('actor_id', '=', user.id)
              .forUpdate()
              .executeTakeFirst();
            if (
              !currentSession ||
              currentSession.status !== 'open' ||
              currentSession.api_token_id !== callerTokenId
            ) {
              return null;
            }
            if (currentSession.operation_id) {
              const markedFailed = await markUploadOperationFailedInTx(tx, {
                tenantId: user.tenantId,
                actorId: user.id,
                operationId: currentSession.operation_id,
                sessionId,
                failureCode: err.code,
                retryable: false,
              });
              if (markedFailed) {
                const auditOpId = `upop-${crypto.randomUUID()}`;
                const scopeSnapshot: AuditScopeSnapshot = {
                  tenantId: user.tenantId,
                  targetType: 'upload_operation',
                  targetId: currentSession.operation_id,
                  actorId: user.id,
                  capturedAt: new Date().toISOString(),
                };
                await recordAuditLog(tx, {
                  tenantId: user.tenantId,
                  operationId: auditOpId,
                  actorId: user.id,
                  actorEmail: user.email,
                  actorIp: auth.session.ipAddress,
                  action: 'upload_operation.failed',
                  targetType: 'upload_operation',
                  targetId: currentSession.operation_id,
                  status: 'blocked',
                  scopeSnapshot,
                  correlationId: c.get('correlationId'),
                  metadata: {
                    uploadOperationId: currentSession.operation_id,
                    failureCode: err.code,
                    retryable: false,
                  },
                });
                await enqueueOutboxEvent(
                  tx,
                  {
                    tenantId: user.tenantId,
                    operationId: auditOpId,
                    eventType: 'upload_operation.failed',
                    sink: 'retraced',
                    scopeSnapshot,
                    payload: {
                      actorId: user.id,
                      uploadOperationId: currentSession.operation_id,
                      failureCode: err.code,
                      retryable: false,
                      status: 'blocked',
                    },
                  },
                  boss,
                  { capacityPolicy: auditCapacityPolicy }
                );
              }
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
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 422
        );
      }
      throw err;
    }
  });

  app.post('/api/files/upload-complete', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    if (!syncObjectStore) {
      return c.json(
        { error: 'Object store is not configured', code: 'OBJECT_STORE_UNCONFIGURED' },
        503
      );
    }

    const body = (await c.req.json().catch(() => null)) as {
      fileId?: unknown;
      versionId?: unknown;
      operationId?: unknown;
    } | null;
    const sessionId = typeof body?.versionId === 'string' ? body.versionId.trim() : '';
    let operationId: string | null = null;
    if (body?.operationId !== undefined && body?.operationId !== null) {
      const parsedOpId = normalizeUploadOperationId(body.operationId);
      if (!parsedOpId.ok) {
        return c.json({ error: parsedOpId.message, code: parsedOpId.code }, 400);
      }
      operationId = parsedOpId.value;
    }
    if (!sessionId && !operationId) {
      return c.json({ error: 'versionId or operationId is required', code: 'INVALID_REQUEST' }, 400);
    }

    let writtenObjectKey: string | undefined;
    let orphanObjectKey: string | undefined;
    let aiJobToSchedule: AiClassifyQueuePayload | null = null;
    let reboundFromTokenId: string | null = null;
    let resolvedOperationId: string | null = operationId;
    let resolvedSessionId: string = sessionId;
    try {
      const committed = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const { user: liveUser, epoch: liveEpoch } = await loadLiveUserAndEpochInTx(
          tx,
          user.tenantId,
          user.id
        );
        const effectiveUser: OltpAuthUser = user.apiToken
          ? { ...liveUser, apiToken: user.apiToken }
          : liveUser;
        let opRow: UploadOperationRow | undefined;
        if (operationId) {
          await lockUploadOperationInTx(tx, effectiveUser.tenantId, effectiveUser.id, operationId);
          opRow = (await tx
            .selectFrom('upload_operations')
            .selectAll()
            .where('tenant_id', '=', effectiveUser.tenantId)
            .where('actor_id', '=', effectiveUser.id)
            .where('operation_id', '=', operationId)
            .forUpdate()
            .executeTakeFirst()) as unknown as UploadOperationRow | undefined;
          if (!opRow) {
            throw new OltpDomainError(
              'UPLOAD_OPERATION_NOT_FOUND',
              404,
              'Upload operation not found'
            );
          }
        } else if (sessionId) {
          const linkedSession = await tx
            .selectFrom('sync_upload_sessions')
            .select(['operation_id'])
            .where('tenant_id', '=', effectiveUser.tenantId)
            .where('id', '=', sessionId)
            .where('actor_id', '=', effectiveUser.id)
            .executeTakeFirst();
          if (linkedSession?.operation_id) {
            resolvedOperationId = linkedSession.operation_id;
            await lockUploadOperationInTx(
              tx,
              effectiveUser.tenantId,
              effectiveUser.id,
              linkedSession.operation_id
            );
            opRow = (await tx
              .selectFrom('upload_operations')
              .selectAll()
              .where('tenant_id', '=', effectiveUser.tenantId)
              .where('actor_id', '=', effectiveUser.id)
              .where('operation_id', '=', linkedSession.operation_id)
              .forUpdate()
              .executeTakeFirst()) as unknown as UploadOperationRow | undefined;
          }
        }

        if (opRow && opRow.status === 'completed' && opRow.file_id) {
          const requiredScope = opRow.target_file_id ? 'files:version:create' : 'files:create';
          if (effectiveUser.apiToken) {
            const liveToken = await verifyApiTokenLiveInTx(tx, {
              tenantId: effectiveUser.tenantId,
              tokenId: effectiveUser.apiToken.id,
              userId: effectiveUser.id,
              requiredScope,
              folderId: opRow.folder_id,
              lockMode: 'share',
            });
            if (!liveToken.ok) {
              if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
                throw new OltpDomainError(
                  'UPLOAD_OPERATION_NOT_FOUND',
                  404,
                  'Upload operation not found'
                );
              }
              throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
            }
          }
          const folderAccess = await resolveTargetAccess(tx, effectiveUser, 'folder', opRow.folder_id);
          const requiredCap = opRow.target_file_id ? 'item.upload_version' : 'item.upload_new';
          if (
            !folderAccess ||
            !folderAccess.exists ||
            folderAccess.deletedAt !== null ||
            folderAccess.accessMode !== 'full' ||
            !can(folderAccess.capabilities, requiredCap)
          ) {
            throw new OltpDomainError('FORBIDDEN', 403, `Forbidden: ${requiredCap} required`);
          }
          if (
            sessionId &&
            opRow.session_id &&
            opRow.session_id !== sessionId &&
            opRow.version_id !== sessionId
          ) {
            throw new OltpDomainError(
              'OPERATION_ID_CONFLICT',
              409,
              'operationId is bound to a different upload session'
            );
          }
          // H-3: Do NOT crash 500 on purged files, and do NOT leak post-move live metadata
          // outside the caller's live folder/token scope.
          const fileRow = await tx
            .selectFrom('files')
            .select([
              'id',
              'folder_id',
              'name',
              'extension',
              'mime_type',
              'size_bytes',
              'version',
              'current_version_id',
              'classification',
              'upload_state',
              'updated_at',
              'deleted_at',
            ])
            .where('tenant_id', '=', effectiveUser.tenantId)
            .where('id', '=', opRow.file_id)
            .executeTakeFirst();
          let filePayload: ReturnType<typeof toFileItem> | null = null;
          if (
            fileRow &&
            fileRow.deleted_at === null &&
            fileRow.folder_id === opRow.folder_id
          ) {
            const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileRow.id);
            if (access && access.exists && access.deletedAt === null && access.accessMode === 'full') {
              filePayload = toFileItem(fileRow, {
                effectiveRole: access.effectiveRole,
                capabilities: access.capabilities,
              });
            }
          }
          const dto = projectUploadOperationDto(liveUser, liveEpoch, opRow);
          let replayJobId: string | null = null;
          if (opRow.file_id && opRow.version_num) {
            const jobRow = await tx
              .selectFrom('ai_classification_jobs')
              .select('id')
              .where('tenant_id', '=', effectiveUser.tenantId)
              .where('file_id', '=', opRow.file_id)
              .where('file_version', '=', opRow.version_num)
              .executeTakeFirst();
            replayJobId = jobRow?.id ?? null;
          }
          const replayClassification = opRow.classification ?? fileRow?.classification ?? 'unset';
          const replayStatus =
            replayJobId !== null
              ? 'queued_for_ai'
              : replayClassification !== 'unset'
                ? 'classified'
                : 'unclassified';
          return {
            status: 'replayed' as const,
            cleanupSessionKey: undefined,
            payload: {
              file: filePayload,
              classificationStatus: replayStatus,
              classificationJobId: replayJobId,
              operation: dto,
              replayed: true,
            },
          };
        }

        const effectiveSessionId = sessionId || opRow?.session_id || '';
        if (opRow && sessionId && opRow.session_id && opRow.session_id !== sessionId) {
          throw new OltpDomainError(
            'OPERATION_ID_CONFLICT',
            409,
            'operationId is bound to a different upload session'
          );
        }
        if (!effectiveSessionId) {
          throw new OltpDomainError('UPLOAD_SESSION_NOT_FOUND', 404, 'Upload session not found');
        }
        resolvedSessionId = effectiveSessionId;

        // C-2 / R5-P2-01: Only lock hierarchy here for operation-linked API-token calls,
        // strictly in `operation -> session -> hierarchy -> token` order. Unlinked sessions
        // delegate session -> hierarchy -> token locking to `commitSyncUpload`.
        if (resolvedOperationId && opRow && effectiveUser.apiToken) {
          await sql`
            SELECT id
              FROM sync_upload_sessions
             WHERE tenant_id = ${effectiveUser.tenantId}
               AND id = ${effectiveSessionId}
               FOR UPDATE
          `.execute(tx);
          await lockTenantFolderHierarchy(tx, effectiveUser.tenantId);

          const requiredScope = opRow.target_file_id ? 'files:version:create' : 'files:create';
          const liveToken = await verifyApiTokenLiveInTx(tx, {
            tenantId: effectiveUser.tenantId,
            tokenId: effectiveUser.apiToken.id,
            userId: effectiveUser.id,
            requiredScope,
            folderId: opRow.folder_id,
            lockMode: 'share',
          });
          if (!liveToken.ok) {
            if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
              throw new OltpDomainError(
                'UPLOAD_OPERATION_NOT_FOUND',
                404,
                'Upload operation not found'
              );
            }
            throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
          }
          const folderAccess = await resolveTargetAccess(tx, effectiveUser, 'folder', opRow.folder_id);
          const requiredCap = opRow.target_file_id ? 'item.upload_version' : 'item.upload_new';
          if (
            !folderAccess ||
            !folderAccess.exists ||
            folderAccess.deletedAt !== null ||
            folderAccess.accessMode !== 'full' ||
            !can(folderAccess.capabilities, requiredCap)
          ) {
            throw new OltpDomainError('FORBIDDEN', 403, `Forbidden: ${requiredCap} required`);
          }
          if (opRow.target_file_id) {
            const fileAccess = await resolveTargetAccess(tx, effectiveUser, 'file', opRow.target_file_id);
            if (
              !fileAccess ||
              !fileAccess.exists ||
              fileAccess.deletedAt !== null ||
              fileAccess.accessMode !== 'full' ||
              !can(fileAccess.capabilities, 'item.upload_version')
            ) {
              throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_version required on target file');
            }
            if (await isFileQuarantinedInTx(tx, effectiveUser.tenantId, opRow.target_file_id)) {
              throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined');
            }
          }
          const previousSessionTokenRow = await tx
            .selectFrom('sync_upload_sessions')
            .select('api_token_id')
            .where('tenant_id', '=', effectiveUser.tenantId)
            .where('id', '=', effectiveSessionId)
            .where('actor_id', '=', effectiveUser.id)
            .where('operation_id', '=', opRow.operation_id)
            .where('status', '=', 'open')
            .executeTakeFirst();
          if (
            previousSessionTokenRow &&
            previousSessionTokenRow.api_token_id !== effectiveUser.apiToken.id
          ) {
            reboundFromTokenId = previousSessionTokenRow.api_token_id;
          }
          await tx
            .updateTable('sync_upload_sessions')
            .set({
              api_token_id: effectiveUser.apiToken.id,
              authz_epoch: liveEpoch,
              updated_at: new Date(),
            })
            .where('tenant_id', '=', effectiveUser.tenantId)
            .where('id', '=', effectiveSessionId)
            .where('actor_id', '=', effectiveUser.id)
            .where('operation_id', '=', opRow.operation_id)
            .where('status', '=', 'open')
            .where(sql<boolean>`api_token_id IS DISTINCT FROM ${effectiveUser.apiToken.id}`)
            .execute();
        }

        const outcome = await commitSyncUpload(tx, effectiveUser, syncObjectStore, boss, {
          sessionId: effectiveSessionId,
          actorDisplayName: auth.session.displayName,
          correlationId: c.get('correlationId'),
          actorIp: ipAddress,
          auditCapacityPolicy,
          requireDownloadCapability: false,
        });
        writtenObjectKey = outcome.writtenObjectKey;
        orphanObjectKey = outcome.orphanObjectKey;
        aiJobToSchedule = outcome.aiJobToSchedule ?? null;
        if (outcome.result.status !== 'committed') {
          return {
            status: 'conflict' as const,
            cleanupSessionKey: outcome.cleanupSessionKey,
          };
        }
        const fileRow = await tx
          .selectFrom('files')
          .select([
            'id',
            'folder_id',
            'name',
            'extension',
            'mime_type',
            'size_bytes',
            'version',
            'current_version_id',
            'classification',
            'upload_state',
            'updated_at',
          ])
          .where('tenant_id', '=', effectiveUser.tenantId)
          .where('id', '=', outcome.result.fileId)
          .executeTakeFirstOrThrow();
        const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileRow.id);
        let operationDto = undefined;
        if (opRow) {
          const updatedOp = (await tx
            .selectFrom('upload_operations')
            .selectAll()
            .where('tenant_id', '=', effectiveUser.tenantId)
            .where('actor_id', '=', effectiveUser.id)
            .where('operation_id', '=', opRow.operation_id)
            .executeTakeFirst()) as unknown as UploadOperationRow | undefined;
          if (updatedOp) {
            operationDto = projectUploadOperationDto(liveUser, liveEpoch, updatedOp);
          }
        }
        return {
          status: 'committed' as const,
          cleanupSessionKey: outcome.cleanupSessionKey,
          payload: {
            file: toFileItem(
              fileRow,
              access
                ? { effectiveRole: access.effectiveRole, capabilities: access.capabilities }
                : undefined
            ),
            classificationStatus: outcome.result.classificationStatus,
            classificationDecision: outcome.result.classificationDecision,
            classificationJobId: outcome.result.classificationJobId,
            ...(operationDto ? { operation: operationDto, replayed: false } : {}),
          },
        };
      });
      if (committed.cleanupSessionKey) {
        await syncObjectStore.deleteSessionChunks(committed.cleanupSessionKey).catch(() => undefined);
      }
      if (orphanObjectKey) {
        await syncObjectStore.deleteObject(orphanObjectKey).catch(() => undefined);
      }
      if (committed.status === 'committed' && aiJobToSchedule) {
        await dispatchAiClassificationJobQueue(boss, aiJobToSchedule);
      }
      if (committed.status === 'replayed') {
        return c.json(committed.payload, 200);
      }
      if (committed.status !== 'committed') {
        return c.json(
          { error: 'File upload conflicted with an existing version', code: 'FILE_CONFLICT' },
          409
        );
      }
      return c.json(committed.payload, 201);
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
          if (resolvedOperationId && resolvedSessionId) {
            await withTenantTransaction(db, user.tenantId, async (tx) => {
              const now = new Date();
              await lockUploadOperationInTx(tx, user.tenantId, user.id, resolvedOperationId!);
              await tx
                .updateTable('upload_operations')
                .set({
                  status: 'expired',
                  retryable: true,
                  failure_code: 'UPLOAD_SESSION_EXPIRED',
                  updated_at: now,
                })
                .where('tenant_id', '=', user.tenantId)
                .where('actor_id', '=', user.id)
                .where('operation_id', '=', resolvedOperationId!)
                .where('session_id', '=', resolvedSessionId)
                .where('expires_at', '<=', now)
                .where('status', 'in', ['pending', 'verifying'])
                .execute();
            }).catch(() => undefined);
          }
        } else {
          const isRetryableFailure =
            err.code === 'FILE_HASH_MISMATCH' ||
            err.code === 'FILE_SIZE_MISMATCH' ||
            err.code === 'CHUNK_HASH_MISMATCH';
          const isTerminalFailure =
            err.code === 'FILE_CONFLICT' ||
            err.code === 'FILE_VERSION_MISMATCH' ||
            err.code === 'NOTE_BINARY_SYNC_UNSUPPORTED' ||
            err.code === 'FILE_QUARANTINED' ||
            err.code === 'FOLDER_NOT_FOUND' ||
            err.code === 'CLASSIFICATION_REQUIRED' ||
            err.code === 'CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION' ||
            err.code === 'ACCOUNT_SUSPENDED' ||
            err.code === 'USER_INACTIVE' ||
            err.code === 'TOKEN_EXPIRED_OR_REVOKED' ||
            err.code === 'TOKEN_SCOPE_INSUFFICIENT' ||
            err.code === 'TOKEN_FOLDER_OUT_OF_SCOPE' ||
            err.code === 'TOKEN_INVALID_SCOPE' ||
            err.code === 'AUTHZ_EPOCH_STALE' ||
            err.code === 'FORBIDDEN';
          if (isRetryableFailure || isTerminalFailure) {
            const callerTokenId = user.apiToken?.id ?? null;
            const abortedKey = await withTenantTransaction(db, user.tenantId, async (tx) => {
              // Global lock order (C-1): lock `upload_operations` BEFORE `sync_upload_sessions`.
              if (resolvedOperationId) {
                await lockUploadOperationInTx(tx, user.tenantId, user.id, resolvedOperationId);
              }
              // Fence against concurrent credential rebinding (Codex P2 5046635012),
              // while still allowing cleanup when our own C-2 rebind rolled back (H-5).
              if (resolvedSessionId) {
                const currentSession = await tx
                  .selectFrom('sync_upload_sessions')
                  .select(['id', 'api_token_id', 'status'])
                  .where('tenant_id', '=', user.tenantId)
                  .where('id', '=', resolvedSessionId)
                  .where('actor_id', '=', user.id)
                  .forUpdate()
                  .executeTakeFirst();
                const matchesCallerOrRolledBackRebind =
                  currentSession &&
                  (currentSession.api_token_id === callerTokenId ||
                    (reboundFromTokenId !== null &&
                      currentSession.api_token_id === reboundFromTokenId));
                if (
                  !currentSession ||
                  currentSession.status !== 'open' ||
                  !matchesCallerOrRolledBackRebind
                ) {
                  return null;
                }
              }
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
                  actorIp: ipAddress,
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
              if (resolvedOperationId && resolvedSessionId) {
                const markedFailed = await markUploadOperationFailedInTx(tx, {
                  tenantId: user.tenantId,
                  actorId: user.id,
                  operationId: resolvedOperationId,
                  sessionId: resolvedSessionId,
                  failureCode: err.code,
                  retryable: isRetryableFailure,
                });
                if (markedFailed) {
                  const auditOpId = `upop-${crypto.randomUUID()}`;
                  const scopeSnapshot: AuditScopeSnapshot = {
                    tenantId: user.tenantId,
                    targetType: 'upload_operation',
                    targetId: resolvedOperationId,
                    actorId: user.id,
                    capturedAt: new Date().toISOString(),
                  };
                  await recordAuditLog(tx, {
                    tenantId: user.tenantId,
                    operationId: auditOpId,
                    actorId: user.id,
                    actorEmail: user.email,
                    actorIp: ipAddress,
                    action: 'upload_operation.failed',
                    targetType: 'upload_operation',
                    targetId: resolvedOperationId,
                    status: isRetryableFailure ? 'failed' : 'blocked',
                    scopeSnapshot,
                    correlationId: c.get('correlationId'),
                    metadata: {
                      uploadOperationId: resolvedOperationId,
                      failureCode: err.code,
                      retryable: isRetryableFailure,
                    },
                  });
                  await enqueueOutboxEvent(
                    tx,
                    {
                      tenantId: user.tenantId,
                      operationId: auditOpId,
                      eventType: 'upload_operation.failed',
                      sink: 'retraced',
                      scopeSnapshot,
                      payload: {
                        actorId: user.id,
                        uploadOperationId: resolvedOperationId,
                        failureCode: err.code,
                        retryable: isRetryableFailure,
                        status: isRetryableFailure ? 'failed' : 'blocked',
                      },
                    },
                    boss,
                    { capacityPolicy: auditCapacityPolicy }
                  );
                }
              }
              if (!resolvedSessionId) return null;
              let abortQuery = tx
                .updateTable('sync_upload_sessions')
                .set({ status: 'aborted', updated_at: new Date() })
                .where('tenant_id', '=', user.tenantId)
                .where('id', '=', resolvedSessionId)
                .where('actor_id', '=', user.id)
                .where('status', '=', 'open');
              abortQuery = user.apiToken
                ? abortQuery.where('api_token_id', '=', user.apiToken.id)
                : abortQuery.where('api_token_id', 'is', null);
              const aborted = await abortQuery.returning('id').executeTakeFirst();
              return aborted ? `${user.tenantId}/${resolvedSessionId}` : null;
            }).catch(() => null);
            if (abortedKey) {
              await syncObjectStore.deleteSessionChunks(abortedKey).catch(() => undefined);
            }
          }
        }
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 422
        );
      }
      throw err;
    }
  });

  const handleFileContentUrl = async (
    c: Context<{ Variables: { authUser: OltpAuthUser; correlationId: string } }>,
    fileId: string,
    pinnedVersionId?: string
  ) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
    const intent = c.req.query('intent') === 'download' ? 'download' : 'preview';

    try {
      const payload = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const fileRow = await tx
          .selectFrom('files')
          .select(['id', 'folder_id', 'name', 'classification', 'upload_state', 'deleted_at'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', fileId)
          .executeTakeFirst();
        if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
          throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
        }
        // H-5: Live API token re-verification under FOR SHARE lock.
        let effectiveUser: OltpAuthUser = user;
        if (user.apiToken) {
          const liveToken = await verifyApiTokenLiveInTx(tx, {
            tenantId: user.tenantId,
            tokenId: user.apiToken.id,
            userId: user.id,
            requiredScope: 'files:content:read',
            folderId: fileRow.folder_id,
            lockMode: 'share',
          });
          if (!liveToken.ok) {
            if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
              throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
            }
            throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
          }
          effectiveUser = { ...user, apiToken: liveToken.token };
        }
        const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileId);
        if (!access || !access.exists || access.deletedAt !== null || access.accessMode === null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
        }
        const requiredCap = intent === 'download' ? 'item.download' : 'item.preview';
        if (access.accessMode !== 'full' || !can(access.capabilities, requiredCap)) {
          throw new OltpDomainError('FORBIDDEN', 403, `Forbidden: ${requiredCap} required`);
        }
        if (await isFileQuarantinedInTx(tx, user.tenantId, fileId)) {
          throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined');
        }
        if (pinnedVersionId) {
          const versionObj = await tx
            .selectFrom('file_objects')
            .select('version_id')
            .where('tenant_id', '=', user.tenantId)
            .where('file_id', '=', fileId)
            .where('version_id', '=', pinnedVersionId)
            .executeTakeFirst();
          if (!versionObj) {
            throw new OltpDomainError('FILE_VERSION_NOT_FOUND', 404, 'File version not found');
          }
        }
        const policyRow = await tx
          .selectFrom('tenant_policies')
          .select('require_watermark_confidential')
          .where('tenant_id', '=', user.tenantId)
          .executeTakeFirst();
        const canDownload = can(access.capabilities, 'item.download');
        const requireWatermark =
          (intent === 'preview' && !canDownload) ||
          (fileRow.classification === 'confidential' &&
            Boolean(policyRow?.require_watermark_confidential ?? true));
        const watermarkText = requireWatermark
          ? `${user.email} • ${new Date().toISOString().slice(0, 10)}`
          : null;

        // Always return a same-origin BFF bridge URL so delivery tickets are NEVER placed in URLs
        // and the browser sends cookie auth seamlessly whether or not Data Plane Gateway is enabled.
        const url = pinnedVersionId
          ? `/api/files/${encodeURIComponent(fileId)}/versions/${encodeURIComponent(pinnedVersionId)}/content?intent=${intent}`
          : `/api/files/${encodeURIComponent(fileId)}/content?intent=${intent}`;
        return {
          url,
          ...(pinnedVersionId ? { versionId: pinnedVersionId } : {}),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          disposition: intent === 'download' ? 'attachment' : 'inline',
          requireWatermark,
          watermarkText,
        };
      });
      return c.json(payload, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409
        );
      }
      throw err;
    }
  };

  const handleFileContent = async (
    c: Context<{
      Variables: {
        authUser: OltpAuthUser;
        correlationId: string;
        denialAuditRecorded?: boolean;
        matchedRouteTemplate?: string;
      };
    }>,
    fileId: string,
    pinnedVersionId?: string
  ) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const intent = c.req.query('intent') === 'download' ? 'download' : 'preview';

    // When Data Plane Gateway is configured, bridge the HMAC ticket via Authorization: Bearer
    // server-side (never exposing the ticket in any URL) and stream inspected/watermarked bytes back.
    if (dataPlane) {
      try {
        const ticketResult = await withTenantTransaction(db, user.tenantId, async (tx) => {
          const fileRow = await tx
            .selectFrom('files')
            .select(['name', 'mime_type'])
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', fileId)
            .executeTakeFirst();
          const issued = await issueDeliveryTicket(
            tx,
            user,
            {
              fileId,
              intent,
              versionId: pinnedVersionId,
              gatewayBaseUrl: dataPlane.gatewayBaseUrl,
              ticketSecret: dataPlane.ticketSecret,
              ttlSeconds: dataPlane.ticketTtlSeconds,
              actorIp: ipAddress,
              correlationId: c.get('correlationId'),
              auditCapacityPolicy,
              onAuditFailure: () => {
                emitSecurityOperationalLog(
                  {
                    event: 'security.denial_audit_failed',
                    routeTemplate:
                      c.get('matchedRouteTemplate') ?? '/api/files/:fileId/content',
                    method: c.req.method,
                    reasonCode: 'delivery_ticket_denied',
                    correlationId: c.get('correlationId'),
                  },
                  deps.onSecurityOperationalLog
                );
              },
            },
            boss
          );
          if ('denied' in issued) {
            // Return denial instead of throwing inside the tx so the `delivery.ticket.denied`
            // audit written by `issueDeliveryTicket` commits durably (`C-06c` / Issue #45).
            return {
              denied: true as const,
              status: issued.status,
              code: issued.code,
              message: issued.message,
              auditRecorded: issued.auditRecorded,
            };
          }
          return {
            denied: false as const,
            issued,
            fileName: fileRow?.name ?? 'download',
            mimeType: fileRow?.mime_type || 'application/octet-stream',
          };
        });

        if (ticketResult.denied) {
          if (ticketResult.auditRecorded) c.set('denialAuditRecorded', true);
          return c.json(
            { error: ticketResult.message, code: ticketResult.code },
            ticketResult.status
          );
        }

        const gatewayRes = await fetch(ticketResult.issued.gatewayUrl, {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${ticketResult.issued.ticket}`,
          },
          redirect: 'manual',
        });
        if (gatewayRes.status >= 300 && gatewayRes.status < 400) {
          return c.json(
            { error: 'Unexpected redirect from data plane gateway', code: 'GATEWAY_ERROR' },
            502
          );
        }
        if (!gatewayRes.ok) {
          const errText = await gatewayRes.text().catch(() => '');
          let errBody: Record<string, unknown> = {
            error: 'Data plane delivery refused',
            code: 'GATEWAY_DELIVERY_REFUSED',
          };
          try {
            const parsed = JSON.parse(errText) as Record<string, unknown>;
            if (typeof parsed.error === 'string' || typeof parsed.code === 'string') {
              errBody = parsed;
            }
          } catch {
            // keep default error body
          }
          return c.json(errBody, gatewayRes.status as 400 | 401 | 403 | 404 | 409 | 422 | 502 | 503);
        }
        const disposition = intent === 'download' ? 'attachment' : 'inline';
        const resHeaders = new Headers({
          'Content-Type': gatewayRes.headers.get('content-type') || ticketResult.mimeType,
          'Content-Disposition':
            gatewayRes.headers.get('content-disposition') ||
            formatContentDisposition(disposition, ticketResult.fileName),
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': "default-src 'none'; sandbox",
          'Cache-Control': 'private, no-store',
        });
        const contentLen = gatewayRes.headers.get('content-length');
        if (contentLen) resHeaders.set('Content-Length', contentLen);
        return new Response(gatewayRes.body, { status: 200, headers: resHeaders });
      } catch (err) {
        if (err instanceof OltpDomainError) {
          return c.json(
            { error: err.message, code: err.code },
            err.status as 400 | 403 | 404 | 409 | 502 | 503
          );
        }
        return c.json(
          { error: 'Failed to reach data plane gateway', code: 'GATEWAY_UNAVAILABLE' },
          502
        );
      }
    }

    if (!syncObjectStore) {
      return c.json(
        { error: 'Object store is not configured', code: 'OBJECT_STORE_UNCONFIGURED' },
        503
      );
    }

    try {
      const delivery = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const fileRow = await tx
          .selectFrom('files')
          .select([
            'id',
            'folder_id',
            'name',
            'mime_type',
            'size_bytes',
            'version',
            'classification',
            'upload_state',
            'deleted_at',
          ])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', fileId)
          .executeTakeFirst();
        if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
          throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
        }
        // Re-verify API token live under `FOR SHARE` lock held through the fallback
        // direct-delivery tx so concurrent revocation/rotation serializes cleanly.
        let effectiveUser: OltpAuthUser = user;
        if (user.apiToken) {
          const liveToken = await verifyApiTokenLiveInTx(tx, {
            tenantId: user.tenantId,
            tokenId: user.apiToken.id,
            userId: user.id,
            requiredScope: 'files:content:read',
            folderId: fileRow.folder_id,
            lockMode: 'share',
          });
          if (!liveToken.ok) {
            if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
              throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
            }
            throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
          }
          effectiveUser = { ...user, apiToken: liveToken.token };
        }
        const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileId);
        if (!access || !access.exists || access.deletedAt !== null || access.accessMode === null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
        }
        const requiredCap = intent === 'download' ? 'item.download' : 'item.preview';
        if (access.accessMode !== 'full' || !can(access.capabilities, requiredCap)) {
          throw new OltpDomainError('FORBIDDEN', 403, `Forbidden: ${requiredCap} required`);
        }
        if (await isFileQuarantinedInTx(tx, user.tenantId, fileId)) {
          throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined');
        }

        // Fail-closed: never serve unwatermarked bytes when server-side watermarking is required.
        const policyRow = await tx
          .selectFrom('tenant_policies')
          .select('require_watermark_confidential')
          .where('tenant_id', '=', user.tenantId)
          .executeTakeFirst();
        const requireWatermarkConfidential = policyRow?.require_watermark_confidential ?? true;
        const canDownload = can(access.capabilities, 'item.download');
        const watermarkRequired =
          (intent === 'preview' && !canDownload) ||
          (requireWatermarkConfidential && fileRow.classification === 'confidential');
        if (watermarkRequired) {
          throw new OltpDomainError(
            'WATERMARK_GATEWAY_REQUIRED',
            503,
            'Server-side watermarking requires Data Plane Gateway; delivery refused fail-closed'
          );
        }

        // Derive required content inspection policy identically to `downloadSyncChunk` / gateway.
        const activeDlpRows = await tx
          .selectFrom('dlp_rules')
          .select(['id', 'name', 'pattern', 'action'])
          .where('tenant_id', '=', user.tenantId)
          .where('enabled', '=', true)
          .where('deleted_at', 'is', null)
          .execute();
        const hasBlockingCustomRule = activeDlpRows.some(
          (r) => r.action === 'block' || r.action === 'quarantine'
        );
        const requiresInspection = fileRow.classification === 'confidential' || hasBlockingCustomRule;

        if (requiresInspection) {
          for (const rule of activeDlpRows) {
            const isBlocking = rule.action === 'block' || rule.action === 'quarantine';
            if (isBlocking && (rule.pattern.trim().length === 0 || rule.pattern.length > 120)) {
              throw new OltpDomainError(
                'UNSUPPORTED_DLP_RULE',
                422,
                'Active blocking DLP rule cannot be enforced during delivery'
              );
            }
          }
          if (!syncContentInspector) {
            throw new OltpDomainError(
              'CONTENT_INSPECTION_UNAVAILABLE',
              503,
              'Required content inspection is not configured; delivery refused fail-closed'
            );
          }
        }

        const objRow = pinnedVersionId
          ? await tx
              .selectFrom('file_objects')
              .select(['object_key', 'content_sha256', 'size_bytes', 'file_version', 'version_id', 'mime_type'])
              .where('tenant_id', '=', user.tenantId)
              .where('file_id', '=', fileRow.id)
              .where('version_id', '=', pinnedVersionId)
              .executeTakeFirst()
          : await tx
              .selectFrom('file_objects')
              .select(['object_key', 'content_sha256', 'size_bytes', 'file_version', 'version_id', 'mime_type'])
              .where('tenant_id', '=', user.tenantId)
              .where('file_id', '=', fileRow.id)
              .where('file_version', '=', fileRow.version)
              .executeTakeFirst();
        if (!objRow) {
          throw new OltpDomainError(
            pinnedVersionId ? 'FILE_VERSION_NOT_FOUND' : 'OBJECT_NOT_FOUND',
            404,
            pinnedVersionId
              ? 'File version not found'
              : 'Stored file object not found'
          );
        }

        const expectedLen = Number(objRow.size_bytes);
        const bytes = await syncObjectStore.getObjectSlice(objRow.object_key, 0, expectedLen);
        if (!bytes || bytes.byteLength !== expectedLen) {
          throw new OltpDomainError('INTEGRITY_ERROR', 502, 'Stored file payload missing or truncated');
        }
        if (!hexEqualConstantTime(sha256Hex(bytes), objRow.content_sha256)) {
          throw new OltpDomainError('INTEGRITY_ERROR', 502, 'Stored file checksum mismatch');
        }

        if (requiresInspection && syncContentInspector) {
          let verdict: { allowed: boolean; code?: string; message?: string };
          try {
            verdict = await syncContentInspector.inspect({
              tenantId: user.tenantId,
              fileId: fileRow.id,
              fileVersion: String(objRow.file_version),
              fileName: fileRow.name,
              mimeType: objRow.mime_type || fileRow.mime_type,
              classification: fileRow.classification,
              // `bytes` are already loaded & SHA-256 verified above; omit `objectKey` to avoid double fetch.
              expectedSha256: objRow.content_sha256,
              bytes,
              dlpRules: activeDlpRows,
            });
          } catch {
            throw new OltpDomainError(
              'CONTENT_INSPECTION_UNAVAILABLE',
              503,
              'Required content inspection failed; delivery refused fail-closed'
            );
          }
          if (!verdict.allowed) {
            throw new OltpDomainError(
              verdict.code ?? 'DLP_BLOCKED',
              403,
              verdict.message ?? 'File blocked by required content inspection policy'
            );
          }
        }

        await recordWebBffAuditAndOutboxInTx(tx, deps, {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: ipAddress,
          correlationId: c.get('correlationId'),
          action: intent === 'download' ? 'file.downloaded' : 'file.previewed',
          targetType: 'file',
          targetId: fileRow.id,
          classification: fileRow.classification,
          status: 'allowed',
          metadata: {
            version: objRow.file_version,
            versionId: objRow.version_id,
            sizeBytes: expectedLen,
          },
        });

        return {
          bytes,
          mimeType: objRow.mime_type || fileRow.mime_type || 'application/octet-stream',
          name: fileRow.name,
        };
      });

      const disposition = intent === 'download' ? 'attachment' : 'inline';
      return new Response(Buffer.from(delivery.bytes), {
        status: 200,
        headers: {
          'Content-Type': delivery.mimeType,
          'Content-Length': String(delivery.bytes.byteLength),
          'Content-Disposition': formatContentDisposition(disposition, delivery.name),
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': "default-src 'none'; sandbox",
          'Cache-Control': 'private, no-store',
        },
      });
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 401 | 403 | 404 | 409 | 422 | 502 | 503
        );
      }
      throw err;
    }
  };

  app.get('/api/files/:fileId/content-url', (c) =>
    handleFileContentUrl(c, c.req.param('fileId'))
  );

  app.get('/api/files/:fileId/content', (c) =>
    handleFileContent(c, c.req.param('fileId'))
  );

  app.get('/api/files/:fileId/versions/:versionId/content-url', (c) =>
    handleFileContentUrl(c, c.req.param('fileId'), c.req.param('versionId'))
  );

  app.get('/api/files/:fileId/versions/:versionId/content', (c) =>
    handleFileContent(c, c.req.param('fileId'), c.req.param('versionId'))
  );

  app.get('/api/files/:fileId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
    const fileId = c.req.param('fileId');

    const res = await withTenantTransaction(db, user.tenantId, async (tx) => {
      const fileRow = await tx
        .selectFrom('files')
        .select([
          'id',
          'folder_id',
          'name',
          'extension',
          'mime_type',
          'size_bytes',
          'version',
          'current_version_id',
          'classification',
          'upload_state',
          'updated_at',
          'deleted_at',
        ])
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', fileId)
        .executeTakeFirst();
      if (!fileRow || fileRow.deleted_at !== null) return null;
      const access = await resolveTargetAccess(tx, user, 'file', fileId);
      if (
        !access ||
        !access.exists ||
        access.deletedAt !== null ||
        access.accessMode !== 'full' ||
        (!can(access.capabilities, 'item.preview') &&
          !can(access.capabilities, 'item.download'))
      ) {
        return null;
      }
      return {
        file: toFileItem(fileRow, {
          effectiveRole: access.effectiveRole,
          capabilities: access.capabilities,
        }),
        effectiveRole: access.effectiveRole,
        capabilities: access.capabilities,
        canDownload: can(access.capabilities, 'item.download'),
      };
    });

    if (!res) {
      return c.json({ error: 'File not found', code: 'NOT_FOUND' }, 404);
    }
    return c.json(res, 200);
  });

  app.patch('/api/files/:fileId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const fileId = c.req.param('fileId');
    const body = (await c.req.json().catch(() => null)) as {
      name?: unknown;
      expectedVersion?: unknown;
    } | null;
    const nextName = validateSafeItemName(body?.name);
    if (!nextName) {
      return c.json({ error: 'Valid file name is required', code: 'INVALID_NAME' }, 400);
    }
    const parsedVersion = parseOptionalExpectedVersion(body?.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }

    try {
      const res = await withTenantTransaction(db, user.tenantId, async (tx) => {
        await lockTenantFolderHierarchy(tx, user.tenantId);
        const existing = await tx
          .selectFrom('files')
          .select(['id', 'version', 'mime_type', 'deleted_at'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', fileId)
          .forUpdate()
          .executeTakeFirst();
        if (!existing || existing.deleted_at !== null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
        }
        const access = await resolveTargetAccess(tx, user, 'file', fileId);
        if (!access || !access.exists || access.deletedAt !== null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
        }
        if (access.accessMode !== 'full' || !can(access.capabilities, 'item.rename')) {
          throw new FieldWriteDeniedError({
            action: 'file.field_write_denied',
            targetType: 'file',
            targetId: fileId,
            deniedFields: ['name'],
            requestedFields: Object.keys(body ?? {}),
            requiredCapabilities: ['item.rename'],
            reason: 'missing_field_capability',
            message: 'Forbidden: item.rename required',
          });
        }
        if (await isFileQuarantinedInTx(tx, user.tenantId, fileId)) {
          throw new OltpDomainError('FILE_QUARANTINED', 403, 'Quarantined files cannot be renamed');
        }
        if (parsedVersion.value === undefined) {
          throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
        }
        if (Number(existing.version) !== parsedVersion.value) {
          throw new OltpDomainError('VERSION_CONFLICT', 409, 'File version conflict', {
            details: { currentVersion: Number(existing.version) },
          });
        }

        const now = new Date();
        let row: {
          id: string;
          folder_id: string | null;
          name: string;
          extension: string | null;
          mime_type: string;
          size_bytes: string;
          version: string;
          classification: ClassificationLabel;
          upload_state: 'pending' | 'active' | 'failed';
          updated_at: Date;
        };
        const isNote = existing.mime_type === FILES_NOTE_MIME_TYPE;
        let resolvedName = nextName;
        if (isNote) {
          try {
            resolvedName = normalizeNoteFileName(nextName);
          } catch (err) {
            if (err instanceof NoteValidationError) {
              throw new OltpDomainError('INVALID_NAME', err.status, err.message);
            }
            throw err;
          }
        }
        if (!resolvedName) {
          throw new OltpDomainError('INVALID_NAME', 400, 'Invalid note file name');
        }
        try {
          row = await tx
            .updateTable('files')
            .set({
              name: resolvedName,
              extension: isNote ? 'nobita.json' : extractExtension(resolvedName),
              updated_by: user.id,
              updated_at: now,
              version: sql<string>`version + 1`,
            })
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', fileId)
            .where('deleted_at', 'is', null)
            .returning([
              'id',
              'folder_id',
              'name',
              'extension',
              'mime_type',
              'size_bytes',
              'version',
              'classification',
              'upload_state',
              'updated_at',
            ])
            .executeTakeFirstOrThrow();
        } catch (err) {
          if ((err as { code?: unknown })?.code === '23505') {
            throw new OltpDomainError(
              'NAME_CONFLICT',
              409,
              'A file with this name already exists'
            );
          }
          throw err;
        }

        // Preserve current content-object binding so downloads and sync listings stay valid.
        await carryForwardFileObjectMappingInTx(
          tx,
          user.tenantId,
          row.id,
          String(existing.version),
          String(row.version),
          user.id
        );
        const latestVer = await tx
          .selectFrom('files')
          .select('current_version_id')
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', row.id)
          .executeTakeFirst();

        await lockTenantSyncFeed(tx, user.tenantId);
        await recordFileUpdatedSyncChangeInTx(tx, {
          tenantId: user.tenantId,
          fileId: row.id,
          folderId: row.folder_id,
          name: row.name,
          extension: row.extension,
          classification: row.classification,
          version: String(row.version),
          currentVersionId: latestVer?.current_version_id ?? null,
          updatedAt: row.updated_at,
        });
        await recordWebBffAuditAndOutboxInTx(tx, deps, {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: ipAddress,
          correlationId: c.get('correlationId'),
          action: 'file.updated',
          targetType: 'file',
          targetId: row.id,
          classification: row.classification,
          status: 'allowed',
          metadata: { changedFields: ['name'] },
        });
        await ingestSourceActivityEvent(tx, {
          tenantId: user.tenantId,
          itemType: 'file',
          itemId: row.id,
          family: 'activity',
          eventType: 'file.renamed',
          audience: 'participants',
          actorKind: 'user',
          actorId: user.id,
          actorLabel: auth.session.displayName?.trim() || user.email,
          summary: `ファイル名を「${row.name}」に変更しました`,
          sourceName: 'files-oltp',
          sourceEventId: `file-rename:${row.id}:v${row.version}`,
        });
        return {
          file: toFileItem(
            { ...row, current_version_id: latestVer?.current_version_id ?? null },
            {
              effectiveRole: access.effectiveRole,
              capabilities: access.capabilities,
            }
          ),
        };
      });
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof FieldWriteDeniedError) {
        try {
          await recordFieldWriteDeniedAudit(db, {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: ipAddress,
            action: err.action,
            targetType: err.targetType,
            targetId: err.targetId,
            deniedFields: err.deniedFields,
            requestedFields: err.requestedFields,
            requiredCapabilities: err.requiredCapabilities,
            reason: err.reason,
            correlationId: c.get('correlationId'),
          });
        } catch (auditErr) {
          if (auditErr instanceof AuditCapacityExceededError) throw auditErr;
          emitSecurityOperationalLog(
            {
              event: 'security.denial_audit_failed',
              routeTemplate: '/api/files/:fileId',
              method: 'PATCH',
              reasonCode: 'FIELD_WRITE_DENIAL_AUDIT_FAILED',
              correlationId: c.get('correlationId'),
            },
            deps.onSecurityOperationalLog
          );
        }
        c.set('denialAuditRecorded', true);
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 401 | 403 | 404 | 409
        );
      }
      throw err;
    }
  });

  app.delete('/api/files/:fileId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const fileId = c.req.param('fileId');
    const body = (await c.req.json().catch(() => null)) as {
      expectedVersion?: unknown;
    } | null;
    const parsedVersion = parseOptionalExpectedVersionFromQueryOrBody(
      c.req.query('expectedVersion'),
      body?.expectedVersion
    );
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }

    try {
      const res = await withTenantTransaction(db, user.tenantId, async (tx) => {
        await lockTenantFolderHierarchy(tx, user.tenantId);
        const row = await tx
          .selectFrom('files')
          .select(['id', 'folder_id', 'classification', 'version', 'deleted_at'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', fileId)
          .forUpdate()
          .executeTakeFirst();
        if (!row || row.deleted_at !== null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
        }
        const access = await resolveTargetAccess(tx, user, 'file', fileId);
        if (!access || !access.exists || access.deletedAt !== null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'File not found');
        }
        if (access.accessMode !== 'full' || !can(access.capabilities, 'item.delete')) {
          throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.delete required');
        }
        if (await isFileQuarantinedInTx(tx, user.tenantId, fileId)) {
          throw new OltpDomainError('FILE_QUARANTINED', 403, 'Quarantined files cannot be deleted');
        }
        if (parsedVersion.value === undefined) {
          throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
        }
        if (Number(row.version) !== parsedVersion.value) {
          throw new OltpDomainError('VERSION_CONFLICT', 409, 'File version conflict', {
            details: { currentVersion: Number(row.version) },
          });
        }
        const now = new Date();
        const prevVersion = String(row.version);
        const nextVersion = String(Number(row.version) + 1);
        await tx
          .updateTable('files')
          .set({
            deleted_at: now,
            updated_by: user.id,
            updated_at: now,
            version: nextVersion,
          })
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', fileId)
          .execute();
        await carryForwardFileObjectMappingInTx(
          tx,
          user.tenantId,
          row.id,
          prevVersion,
          nextVersion,
          user.id
        );
        await lockTenantSyncFeed(tx, user.tenantId);
        await tx
          .insertInto('sync_changes')
          .values({
            tenant_id: user.tenantId,
            entity_type: 'file',
            entity_id: row.id,
            folder_id: row.folder_id,
            action: 'file.deleted',
            payload_json: {},
          })
          .execute();
        await recordWebBffAuditAndOutboxInTx(tx, deps, {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: ipAddress,
          correlationId: c.get('correlationId'),
          action: 'file.deleted',
          targetType: 'file',
          targetId: row.id,
          classification: row.classification,
          status: 'allowed',
          metadata: {},
        });
        return { ok: true, id: row.id };
      });
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 401 | 403 | 404 | 409
        );
      }
      throw err;
    }
  });

  // -------------------------------------------------------------------------
  // Search (authorized pre-filter via Closure Table)
  // -------------------------------------------------------------------------
  const parseOptionalDateBound = (
    raw: string | undefined,
    bound: 'from' | 'to'
  ): string | undefined => {
    const trimmed = (raw ?? '').trim();
    if (!trimmed) return undefined;
    const normalized = /^\d{4}-\d{2}-\d{2}$/.test(trimmed)
      ? bound === 'from'
        ? `${trimmed}T00:00:00.000Z`
        : `${trimmed}T23:59:59.999Z`
      : trimmed;
    if (Number.isNaN(Date.parse(normalized))) return undefined;
    return normalized;
  };
  const parseOptionalNonNegativeInt = (raw: string | undefined): number | undefined => {
    const trimmed = (raw ?? '').trim();
    if (!trimmed || !/^\d+$/.test(trimmed)) return undefined;
    const n = Number.parseInt(trimmed, 10);
    return Number.isSafeInteger(n) && n >= 0 ? n : undefined;
  };

  const parseSearchQuery = (
    rawQuery: string
  ): { classificationFilter: ClassificationLabel | null; textTerms: string[] } => {
    let classificationFilter: ClassificationLabel | null = null;
    const textTerms: string[] = [];
    for (const rawPart of rawQuery.trim().split(/\s+/)) {
      if (!rawPart) continue;
      const isMatch = rawPart.match(/^is:(confidential|unset|internal|public)$/i);
      if (isMatch) {
        const label = isMatch[1]!.toLowerCase() as ClassificationLabel;
        if (VALID_CLASSIFICATIONS.has(label)) {
          classificationFilter = label;
        }
        continue;
      }
      if (rawPart.length <= 64) {
        textTerms.push(rawPart);
      }
    }
    return {
      classificationFilter,
      textTerms: [...new Set(textTerms)].slice(0, 8),
    };
  };

  app.get('/api/search', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;

    const query = (c.req.query('q') ?? '').trim();
    const type = c.req.query('type') ?? 'all';
    const rawClass = c.req.query('classification');
    let classification: ClassificationLabel | undefined;
    if (rawClass) {
      if (!VALID_CLASSIFICATIONS.has(rawClass as ClassificationLabel)) {
        return c.json({ error: 'Invalid classification filter', code: 'INVALID_REQUEST' }, 400);
      }
      classification = rawClass as ClassificationLabel;
    }
    const rawFolderId = c.req.query('folderId')?.trim() || undefined;
    const parsedQuery = parseSearchQuery(query);
    const effectiveClassification = classification ?? parsedQuery.classificationFilter ?? undefined;
    const queryTerms = parsedQuery.textTerms.length > 0 ? parsedQuery.textTerms : undefined;
    const extension =
      (c.req.query('extension') ?? '').trim().replace(/^\.+/, '').toLowerCase() || undefined;
    const ownerId = c.req.query('ownerId')?.trim() || undefined;
    const tag = c.req.query('tag')?.trim() || undefined;
    const updatedFrom = parseOptionalDateBound(c.req.query('updatedFrom'), 'from');
    const updatedTo = parseOptionalDateBound(c.req.query('updatedTo'), 'to');
    const minSize = parseOptionalNonNegativeInt(c.req.query('minSize'));
    const maxSize = parseOptionalNonNegativeInt(c.req.query('maxSize'));

    const rawLimit = Number.parseInt(c.req.query('limit') ?? '50', 10);
    const limit = Number.isSafeInteger(rawLimit) ? Math.min(Math.max(rawLimit, 1), 100) : 50;
    const rawOffset = Number.parseInt(c.req.query('offset') ?? '0', 10);
    if (Number.isSafeInteger(rawOffset) && rawOffset > 10_000) {
      return c.json(
        { error: 'Search offset must be 0..10000', code: 'INVALID_REQUEST' },
        400
      );
    }
    const offset = Number.isSafeInteger(rawOffset) && rawOffset >= 0 ? rawOffset : 0;

    const payload = await withTenantTransaction(
      db,
      user.tenantId,
      async (tx) => {
        let results: Array<Record<string, unknown>> = [];
        let filesHasMore = false;
        let foldersHasMore = false;

        if (type !== 'folder') {
          const sliced: AuthorizedFileItem[] = [];
          let skipped = 0;
          let searchCursor: KeysetCursor | null = null;
          let moreAfterPage = false;

          // Advance through keyset pages to reach requested offset (supports > 200 matches).
          while (sliced.length < limit) {
            const remainingToSkip = Math.max(0, offset - skipped);
            const batchLimit = Math.min(Math.max(remainingToSkip + (limit - sliced.length) + 1, 1), 200);
            const page = await listAndSearchAuthorizedFiles(tx, user, {
              subtreeAncestorId: rawFolderId,
              classification: effectiveClassification,
              queryTerms,
              extension,
              ownerId,
              tag,
              updatedFrom,
              updatedTo,
              minSize,
              maxSize,
              limit: batchLimit,
              cursor: searchCursor,
              includeTotalCount: false,
            });
            if (page.items.length === 0) {
              moreAfterPage = false;
              break;
            }
            for (let idx = 0; idx < page.items.length; idx += 1) {
              const item = page.items[idx]!;
              if (skipped < offset) {
                skipped += 1;
                continue;
              }
              if (sliced.length < limit) {
                sliced.push(item);
              } else {
                moreAfterPage = true;
                break;
              }
            }
            if (moreAfterPage) {
              break;
            }
            if (page.nextCursor === null) {
              moreAfterPage = false;
              break;
            }
            searchCursor = decodeKeysetCursor(page.nextCursor);
            if (!searchCursor) {
              moreAfterPage = false;
              break;
            }
            if (sliced.length >= limit) {
              moreAfterPage = true;
              break;
            }
          }
          filesHasMore = moreAfterPage;

          const fileIds = sliced.map((f) => f.id);
          const folderIds = [...new Set(sliced.map((f) => f.folderId).filter((id): id is string => Boolean(id)))];
          const fileUpdatedMap = new Map<string, string>();
          const folderNameMap = new Map<string, string>();

          if (fileIds.length > 0) {
            const rows = await tx
              .selectFrom('files')
              .select(['id', 'updated_at'])
              .where('tenant_id', '=', user.tenantId)
              .where('id', 'in', fileIds)
              .execute();
            for (const r of rows) fileUpdatedMap.set(r.id, r.updated_at.toISOString());
          }
          if (folderIds.length > 0) {
            const rows = await tx
              .selectFrom('folders')
              .select(['id', 'name'])
              .where('tenant_id', '=', user.tenantId)
              .where('id', 'in', folderIds)
              .execute();
            for (const r of rows) folderNameMap.set(r.id, r.name);
          }

          results = sliced.map((f) => ({
            id: f.id,
            folderId: f.folderId,
            folderName: f.folderId ? folderNameMap.get(f.folderId) ?? null : null,
            name: f.name,
            extension: f.extension,
            mimeType: f.mimeType,
            sizeBytes: Number(f.sizeBytes),
            classification: f.classification,
            aiSuggestedLabel: null,
            aiConfidence: null,
            updatedAt: fileUpdatedMap.get(f.id) ?? new Date().toISOString(),
          }));
        }

        let folders: Array<Record<string, unknown>> = [];
        const hasFileOnlyFilter = Boolean(
          extension || ownerId || tag || minSize !== undefined || maxSize !== undefined
        );
        if (type !== 'file' && !hasFileOnlyFilter) {
          const filtered: AuthorizedFolderItem[] = [];
          let folderSkipped = 0;
          let folderCursor: KeysetCursor | null = null;
          let moreFoldersAfterPage = false;

          while (filtered.length < limit) {
            const remainingToSkip = Math.max(0, offset - folderSkipped);
            const batchLimit = Math.min(Math.max(remainingToSkip + (limit - filtered.length) + 1, 1), 200);
            const list = await listAuthorizedFolders(tx, user, {
              subtreeAncestorId: rawFolderId,
              classification: effectiveClassification,
              queryTerms,
              updatedFrom,
              updatedTo,
              fullAccessOnly: true,
              limit: batchLimit,
              cursor: folderCursor,
              includeTotalCount: false,
            });
            if (list.items.length === 0) {
              moreFoldersAfterPage = false;
              break;
            }
            for (const f of list.items) {
              if (folderSkipped < offset) {
                folderSkipped += 1;
                continue;
              }
              if (filtered.length < limit) {
                filtered.push(f);
              } else {
                moreFoldersAfterPage = true;
                break;
              }
            }
            if (moreFoldersAfterPage) {
              break;
            }
            if (list.nextCursor === null) {
              moreFoldersAfterPage = false;
              break;
            }
            const nextCursor = decodeKeysetCursor(list.nextCursor);
            if (!nextCursor) {
              moreFoldersAfterPage = false;
              break;
            }
            folderCursor = nextCursor;
            if (filtered.length >= limit) {
              moreFoldersAfterPage = true;
              break;
            }
          }
          foldersHasMore = moreFoldersAfterPage;

          const updatedMap = await loadFolderUpdatedAtMap(
            tx,
            user.tenantId,
            filtered.map((f) => f.id)
          );
          const parentIds = [
            ...new Set(filtered.map((f) => f.parentId).filter((id): id is string => Boolean(id))),
          ];
          const parentNameMap = new Map<string, string>();
          if (parentIds.length > 0) {
            const rows = await tx
              .selectFrom('folders')
              .select(['id', 'name'])
              .where('tenant_id', '=', user.tenantId)
              .where('id', 'in', parentIds)
              .where('deleted_at', 'is', null)
              .execute();
            for (const r of rows) {
              const parentAccess = await resolveTargetAccess(tx, user, 'folder', r.id);
              if (parentAccess && parentAccess.exists && parentAccess.deletedAt === null && parentAccess.accessMode !== null) {
                parentNameMap.set(r.id, r.name);
              }
            }
          }
          folders = filtered.map((f) => ({
            id: f.id,
            parentId: f.parentId,
            parentName: f.parentId ? parentNameMap.get(f.parentId) ?? null : null,
            name: f.name,
            depth: f.depth,
            classification: f.classification,
            updatedAt: updatedMap.get(f.id) ?? new Date().toISOString(),
          }));
        }

        const hasMore = filesHasMore || foldersHasMore;
        return {
          query,
          limit,
          offset,
          hasMore,
          nextOffset: hasMore ? offset + limit : null,
          folders,
          results,
        };
      },
      { isolationLevel: 'repeatable read' }
    );

    return c.json(payload, 200);
  });

  // -------------------------------------------------------------------------
  // TimelineKit Web BFF Routes (`OBS-01`, `AC-34`, `AC-35`)
  // -------------------------------------------------------------------------
  app.get('/api/items/:itemType/:itemId/timeline', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;

    const itemType = c.req.param('itemType');
    const itemId = c.req.param('itemId')?.trim();
    if ((itemType !== 'file' && itemType !== 'folder') || !itemId) {
      return c.json({ error: 'Valid itemType and itemId are required', code: 'INVALID_ITEM_TYPE' }, 400);
    }

    const cursor = c.req.query('cursor') || undefined;
    const rawLimit = c.req.query('limit');
    let limit: number | undefined;
    if (rawLimit !== undefined) {
      if (!/^[1-9][0-9]*$/.test(rawLimit.trim())) {
        return c.json({ error: 'Invalid limit parameter', code: 'INVALID_LIMIT' }, 400);
      }
      limit = Number.parseInt(rawLimit.trim(), 10);
      if (!Number.isSafeInteger(limit) || limit < 1) {
        return c.json({ error: 'Invalid limit parameter', code: 'INVALID_LIMIT' }, 400);
      }
    }

    const eventTypes = (c.req.queries('eventType') ?? [])
      .map((v) => v.trim())
      .filter((v) => v.length > 0);

    try {
      const page = await withTenantTransaction(db, user.tenantId, (tx) =>
        listTimelinePage(tx, user, {
          itemType: itemType as TimelineItemType,
          itemId,
          cursor,
          limit,
          filter: eventTypes.length > 0 ? { eventTypes } : undefined,
        })
      );
      return c.json(page, 200);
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

  app.post('/api/items/:itemType/:itemId/timeline/comments', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, displayName, ipAddress } = auth.session;

    const itemType = c.req.param('itemType');
    const itemId = c.req.param('itemId')?.trim();
    if ((itemType !== 'file' && itemType !== 'folder') || !itemId) {
      return c.json({ error: 'Valid itemType and itemId are required', code: 'INVALID_ITEM_TYPE' }, 400);
    }

    const rawBody = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
      return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
    }
    for (const key of Object.keys(rawBody)) {
      if (!TIMELINE_COMMENT_CREATE_WEB_KEYS.has(key)) {
        return c.json(
          { error: `Unknown property "${key}"`, code: 'UNKNOWN_PROPERTY' },
          422
        );
      }
    }

    const { submissionId, audience, body } = rawBody;
    if (
      typeof submissionId !== 'string' ||
      submissionId.trim().length === 0 ||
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
            itemType: itemType as TimelineItemType,
            itemId,
            submissionId,
            audience,
            bodyText: bodyObj.text,
            actorDisplayName: displayName,
            actorIp: ipAddress,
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
          err.status as 400 | 403 | 404 | 409 | 422 | 500
        );
      }
      throw err;
    }
  });

  app.get('/api/items/:itemType/:itemId/timeline/submissions/:submissionId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;

    const itemType = c.req.param('itemType');
    const itemId = c.req.param('itemId')?.trim();
    const submissionId = c.req.param('submissionId');
    if ((itemType !== 'file' && itemType !== 'folder') || !itemId || !submissionId) {
      return c.json({ error: 'Valid itemType, itemId, and submissionId are required', code: 'INVALID_REQUEST' }, 400);
    }

    try {
      const status = await withTenantTransaction(db, user.tenantId, (tx) =>
        getTimelineSubmissionStatus(tx, user, {
          itemType: itemType as TimelineItemType,
          itemId,
          submissionId,
        })
      );
      return c.json(status, 200);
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

  app.patch('/api/comments/:commentId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const commentId = c.req.param('commentId');

    const rawBody = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
      return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
    }
    for (const key of Object.keys(rawBody)) {
      if (!TIMELINE_COMMENT_EDIT_KEYS.has(key) && key !== 'expectedVersion') {
        return c.json(
          { error: `Unknown property "${key}"`, code: 'UNKNOWN_PROPERTY' },
          422
        );
      }
    }
    if (typeof rawBody.body !== 'string') {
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
            entryId: commentId,
            bodyText: rawBody.body,
            expectedVersion: parsedVersion.value,
            requireExpectedVersion: true,
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      return c.json({ ok: true, id: commentId, ...updated }, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 422 | 500
        );
      }
      throw err;
    }
  });

  app.delete('/api/comments/:commentId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const commentId = c.req.param('commentId');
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
            entryId: commentId,
            expectedVersion: parsedVersion.value,
            requireExpectedVersion: true,
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      return c.json({ id: commentId, ...deleted }, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code, ...(err.details ?? {}) },
          err.status as 400 | 403 | 404 | 409 | 422 | 500
        );
      }
      throw err;
    }
  });

  // -------------------------------------------------------------------------
  // Permissions Web BFF Routes (host-authorized RBAC mutations + epoch bumps)
  // -------------------------------------------------------------------------
  const bumpAffectedPermissionEpochs = async (
    tx: Transaction<OltpDatabase>,
    tenantId: string,
    granteeType: 'user' | 'group',
    granteeId: string,
    now: Date
  ): Promise<void> => {
    // Deterministic lock ordering: `users` sorted by `id ASC` before `tenants`.
    const userIds: string[] = [];
    if (granteeType === 'user') {
      userIds.push(granteeId);
    } else {
      const memberRows = await tx
        .selectFrom('group_members')
        .select('user_id')
        .where('tenant_id', '=', tenantId)
        .where('group_id', '=', granteeId)
        .orderBy('user_id', 'asc')
        .execute();
      for (const m of memberRows) {
        userIds.push(m.user_id);
      }
    }
    const sortedUserIds = [...new Set(userIds)].sort((a, b) => a.localeCompare(b));
    for (const uid of sortedUserIds) {
      await tx
        .updateTable('users')
        .set({
          permission_epoch: sql<string>`permission_epoch + 1`,
          updated_at: now,
        })
        .where('tenant_id', '=', tenantId)
        .where('id', '=', uid)
        .execute();
    }
    await tx
      .updateTable('tenants')
      .set({
        authz_epoch: sql<string>`authz_epoch + 1`,
        updated_at: now,
      })
      .where('id', '=', tenantId)
      .execute();
  };

  const computeGrantableRolesForCaller = (input: {
    targetType: 'folder' | 'file';
    callerCapabilities: Capability[];
    callerRole: ResourceRole | null;
    isAdmin: boolean;
    canInvite: boolean;
    advancedRolesEnabled: boolean;
  }): ResourceRole[] => {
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
  };

  const loadAdvancedRolesEnabled = async (
    tx: Transaction<OltpDatabase>,
    tenantId: string
  ): Promise<boolean> => {
    const policy = await tx
      .selectFrom('tenant_policies')
      .select('advanced_roles_enabled')
      .where('tenant_id', '=', tenantId)
      .executeTakeFirst();
    return Boolean(policy?.advanced_roles_enabled);
  };

  app.get('/api/permissions', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;

    const targetType = c.req.query('targetType');
    const targetId = c.req.query('targetId')?.trim();
    if ((targetType !== 'folder' && targetType !== 'file') || !targetId) {
      return c.json({ error: 'targetType and targetId are required', code: 'INVALID_REQUEST' }, 400);
    }

    try {
      const payload = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const access = await resolveTargetAccess(tx, user, targetType, targetId);
        if (!access || !access.exists || access.deletedAt !== null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
        }
        const canManage = can(access.capabilities, 'permission.manage');
        const canInvite = can(access.capabilities, 'permission.invite');
        const canView = can(access.capabilities, 'permission.view');
        if (access.accessMode !== 'full' || (!canView && !canInvite)) {
          throw new OltpDomainError(
            'FORBIDDEN',
            403,
            'Forbidden: permission.view required'
          );
        }

        const advancedRolesEnabled = await loadAdvancedRolesEnabled(tx, user.tenantId);

        const rows =
          targetType === 'folder'
            ? await sql<{
                id: string;
                target_type: 'folder' | 'file';
                target_id: string;
                grantee_type: 'user' | 'group';
                grantee_id: string;
                role: ResourceRole;
                version: string;
                granted_by: string;
                created_at: Date;
                user_display_name: string | null;
                user_email: string | null;
                group_name: string | null;
                source_name: string | null;
                is_inherited: boolean;
              }>`
                SELECT p.id,
                       p.target_type,
                       p.target_id,
                       p.grantee_type,
                       p.grantee_id,
                       p.role,
                       p.version,
                       p.granted_by,
                       p.created_at,
                       u.display_name AS user_display_name,
                       u.email AS user_email,
                       g.name AS group_name,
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
            : await sql<{
                id: string;
                target_type: 'folder' | 'file';
                target_id: string;
                grantee_type: 'user' | 'group';
                grantee_id: string;
                role: ResourceRole;
                version: string;
                granted_by: string;
                created_at: Date;
                user_display_name: string | null;
                user_email: string | null;
                group_name: string | null;
                source_name: string | null;
                is_inherited: boolean;
              }>`
                SELECT p.id,
                       p.target_type,
                       p.target_id,
                       p.grantee_type,
                       p.grantee_id,
                       p.role,
                       p.version,
                       p.granted_by,
                       p.created_at,
                       u.display_name AS user_display_name,
                       u.email AS user_email,
                       g.name AS group_name,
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
          canManage,
          canInvite,
          grantableRoles,
          effectiveBreakdown: [],
          permissions: rows.rows.map((row) => ({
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
            role: row.role,
            version: Number(row.version),
            inherited: Boolean(row.is_inherited),
            sourceName: row.source_name ?? null,
            grantedBy: row.granted_by,
            createdAt: new Date(row.created_at).toISOString(),
          })),
        };
      });
      return c.json(payload, 200);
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

  app.post('/api/permissions', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, displayName, ipAddress } = auth.session;

    const body = (await c.req.json().catch(() => null)) as {
      targetType?: unknown;
      targetId?: unknown;
      granteeType?: unknown;
      granteeId?: unknown;
      role?: unknown;
      expectedVersion?: unknown;
      expectedPermissionId?: unknown;
    } | null;

    if (
      !body ||
      (body.targetType !== 'folder' && body.targetType !== 'file') ||
      typeof body.targetId !== 'string' ||
      !body.targetId.trim() ||
      (body.granteeType !== 'user' && body.granteeType !== 'group') ||
      typeof body.granteeId !== 'string' ||
      !body.granteeId.trim() ||
      !isResourceRole(body.role)
    ) {
      return c.json({ error: 'Invalid permission payload', code: 'INVALID_REQUEST' }, 400);
    }

    const parsedVersion = parseOptionalNonNegativeExpectedVersion(body.expectedVersion);
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }
    let expectedPermissionId: string | undefined;
    if (
      body.expectedPermissionId !== undefined &&
      body.expectedPermissionId !== null &&
      body.expectedPermissionId !== ''
    ) {
      if (typeof body.expectedPermissionId !== 'string') {
        return c.json({ error: 'expectedPermissionId must be a string', code: 'INVALID_REQUEST' }, 400);
      }
      const trimmedPermId = body.expectedPermissionId.trim();
      if (
        trimmedPermId.length === 0 ||
        trimmedPermId.length > 128 ||
        /[\u0000-\u001f\u007f]/.test(trimmedPermId)
      ) {
        return c.json({ error: 'expectedPermissionId must be 1..128 printable chars', code: 'INVALID_REQUEST' }, 400);
      }
      expectedPermissionId = trimmedPermId;
    }

    const targetType = body.targetType;
    const targetId = body.targetId.trim();
    const granteeType = body.granteeType;
    const granteeId = body.granteeId.trim();
    const requestedRole = body.role;

    if (targetType === 'file' && FILE_FORBIDDEN_ROLES.has(requestedRole)) {
      return c.json(
        { error: 'Uploader roles cannot be granted on files', code: 'INVALID_ROLE' },
        400
      );
    }

    try {
      const outcome = await withTenantTransaction(db, user.tenantId, async (tx) => {
        await lockTenantFolderHierarchy(tx, user.tenantId);

        const access = await resolveTargetAccess(tx, user, targetType, targetId);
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

        if (isAdvancedResourceRole(requestedRole)) {
          const advancedRolesEnabled = await loadAdvancedRolesEnabled(tx, user.tenantId);
          if (!advancedRolesEnabled) {
            throw new OltpDomainError(
              'ADVANCED_ROLES_DISABLED',
              403,
              'Advanced roles are disabled for this tenant'
            );
          }
        }

        if (granteeType === 'user') {
          const granteeUser = await tx
            .selectFrom('users')
            .select(['id', 'status', 'user_type'])
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', granteeId)
            .executeTakeFirst();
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
          if (
            granteeUser.user_type === 'guest' &&
            (requestedRole === 'owner' || requestedRole === 'co_owner' || isAdvancedResourceRole(requestedRole))
          ) {
            throw new OltpDomainError(
              'GUEST_ROLE_RESTRICTED',
              403,
              'Requested role is not allowed for guest accounts'
            );
          }
        } else {
          const granteeGroup = await tx
            .selectFrom('groups')
            .select('id')
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', granteeId)
            .executeTakeFirst();
          if (!granteeGroup) {
            throw new OltpDomainError('NOT_FOUND', 404, 'Target group not found in tenant');
          }
        }

        const existing = await tx
          .selectFrom('permissions')
          .select(['id', 'role', 'version'])
          .where('tenant_id', '=', user.tenantId)
          .where('target_type', '=', targetType)
          .where('target_id', '=', targetId)
          .where('grantee_type', '=', granteeType)
          .where('grantee_id', '=', granteeId)
          .forUpdate()
          .executeTakeFirst();

        const isOwnerChange = requestedRole === 'owner' || existing?.role === 'owner';
        const callerCanGrantOwner =
          access.effectiveRole === 'owner' ||
          (isTenantAdmin(user) && capabilitiesForRole('owner').every((cap) => can(access.capabilities, cap)));
        if (isOwnerChange && !callerCanGrantOwner) {
          throw new OltpDomainError(
            'FORBIDDEN',
            403,
            'Only owner can grant or modify owner permissions'
          );
        }

        if (existing) {
          if (parsedVersion.value === 0) {
            throw new OltpDomainError(
              'VERSION_CONFLICT',
              409,
              'Permission already exists (expectedVersion >= 1 and expectedPermissionId required to update)',
              {
                details: {
                  currentVersion: Number(existing.version),
                  currentRole: existing.role,
                  currentPermissionId: existing.id,
                },
              }
            );
          }
          if (parsedVersion.value === undefined || expectedPermissionId === undefined) {
            throw new OltpDomainError(
              'EXPECTED_VERSION_REQUIRED',
              400,
              'expectedVersion and expectedPermissionId are required when updating an existing permission'
            );
          }
          if (
            expectedPermissionId !== existing.id ||
            parsedVersion.value !== Number(existing.version)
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
                },
              }
            );
          }
        } else if (
          (parsedVersion.value !== undefined && parsedVersion.value !== 0) ||
          expectedPermissionId !== undefined
        ) {
          throw new OltpDomainError(
            'VERSION_CONFLICT',
            409,
            'Permission does not exist yet (omit expectedPermissionId/expectedVersion or pass expectedVersion: 0 to create)',
            { details: { currentVersion: 0, currentPermissionId: null } }
          );
        }

        if (existing?.role === 'owner' && requestedRole !== 'owner') {
          const remainingOwners = await countEffectiveOwners(
            tx,
            user.tenantId,
            targetType,
            targetId,
            access.folderId,
            existing.id
          );
          if (remainingOwners < 1) {
            throw new OltpDomainError(
              'LAST_OWNER_LOCKOUT',
              409,
              'Cannot remove the last owner of this resource'
            );
          }
        }

        const now = new Date();
        const permissionId = existing?.id ?? crypto.randomUUID();
        let nextVersion = 1;
        if (existing) {
          const updatedPerm = await updatePermissionRoleOptimisticallyInTx(tx, {
            tenantId: user.tenantId,
            id: existing.id,
            expectedVersion: existing.version,
            role: requestedRole,
            grantedBy: user.id,
            updatedAt: now,
          });
          if (!updatedPerm) {
            throw new OltpDomainError('VERSION_CONFLICT', 409, 'Permission version conflict');
          }
          nextVersion = Number(updatedPerm.version);
        } else {
          await insertPermissionRowInTx(tx, {
            id: permissionId,
            tenant_id: user.tenantId,
            target_type: targetType,
            target_id: targetId,
            grantee_type: granteeType,
            grantee_id: granteeId,
            role: requestedRole,
            version: '1',
            granted_by: user.id,
            created_at: now,
            updated_at: now,
          });
        }

        await bumpAffectedPermissionEpochs(tx, user.tenantId, granteeType, granteeId, now);

        const syncFolderId = targetType === 'folder' ? targetId : access.folderId;
        await lockTenantSyncFeed(tx, user.tenantId);
        await tx
          .insertInto('sync_changes')
          .values({
            tenant_id: user.tenantId,
            entity_type: 'permission',
            entity_id: permissionId,
            folder_id: syncFolderId,
            action: existing && existing.role !== requestedRole ? 'permission.revoke' : 'permission.grant',
            payload_json: {
              permissionId,
              targetType,
              targetId,
              granteeType,
              granteeId,
              role: requestedRole,
              previousRole: existing?.role ?? null,
            },
          })
          .execute();

        await recordWebBffAuditAndOutboxInTx(tx, deps, {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: ipAddress,
          correlationId: c.get('correlationId'),
          action: existing ? 'permission.updated' : 'permission.granted',
          targetType,
          targetId,
          classification: access.classification,
          status: 'allowed',
          metadata: {
            permissionId,
            granteeType,
            granteeId,
            role: requestedRole,
            previousRole: existing?.role ?? null,
          },
        });

        return {
          created: !existing,
          permissionId,
          version: nextVersion,
        };
      });

      return c.json(
        {
          ok: true,
          id: outcome.permissionId,
          version: outcome.version,
          permission: {
            id: outcome.permissionId,
            targetType,
            targetId,
            granteeType,
            granteeId,
            role: requestedRole,
            version: outcome.version,
          },
        },
        outcome.created ? 201 : 200
      );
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

  app.delete('/api/permissions/:permissionId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const permissionId = c.req.param('permissionId');
    const parsedBody = await parseOptionalJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return c.json({ error: 'Malformed JSON request body', code: 'INVALID_REQUEST' }, 400);
    }
    const parsedVersion = parseOptionalExpectedVersionFromQueryOrBody(
      c.req.query('expectedVersion'),
      parsedBody.body?.expectedVersion
    );
    if (!parsedVersion.ok) {
      return c.json({ error: parsedVersion.message, code: parsedVersion.code }, 400);
    }

    try {
      await withTenantTransaction(db, user.tenantId, async (tx) => {
        await lockTenantFolderHierarchy(tx, user.tenantId);

        const perm = await tx
          .selectFrom('permissions')
          .select(['id', 'target_type', 'target_id', 'grantee_type', 'grantee_id', 'role', 'version'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', permissionId)
          .forUpdate()
          .executeTakeFirst();
        if (!perm) {
          throw new OltpDomainError('NOT_FOUND', 404, 'Permission not found');
        }

        const access = await resolveTargetAccess(tx, user, perm.target_type, perm.target_id);
        if (!access || !access.exists || access.deletedAt !== null) {
          throw new OltpDomainError('NOT_FOUND', 404, 'Target resource not found');
        }
        if (access.accessMode !== 'full' || !can(access.capabilities, 'permission.manage')) {
          throw new OltpDomainError(
            'MANAGE_PERMISSION_REQUIRED',
            403,
            'Only co_owner or owner can revoke permissions'
          );
        }

        if (perm.role === 'owner') {
          if (access.effectiveRole !== 'owner' && !isTenantAdmin(user)) {
            throw new OltpDomainError(
              'FORBIDDEN',
              403,
              'Only owner can revoke an owner permission'
            );
          }
        }

        if (parsedVersion.value === undefined) {
          throw new OltpDomainError(
            'EXPECTED_VERSION_REQUIRED',
            400,
            'expectedVersion is required'
          );
        }
        if (Number(perm.version) !== parsedVersion.value) {
          throw new OltpDomainError(
            'VERSION_CONFLICT',
            409,
            'Permission version conflict',
            {
              details: {
                currentVersion: Number(perm.version),
                currentRole: perm.role,
              },
            }
          );
        }

        if (perm.role === 'owner') {
          const remainingOwners = await countEffectiveOwners(
            tx,
            user.tenantId,
            perm.target_type,
            perm.target_id,
            access.folderId,
            permissionId
          );
          if (remainingOwners < 1) {
            throw new OltpDomainError(
              'LAST_OWNER_LOCKOUT',
              409,
              'Cannot remove the last owner of this resource'
            );
          }
        }

        const now = new Date();
        const deletedPerm = await deletePermissionRowOptimisticallyInTx(tx, {
          tenantId: user.tenantId,
          id: permissionId,
          expectedVersion: perm.version,
        });
        if (!deletedPerm) {
          throw new OltpDomainError('VERSION_CONFLICT', 409, 'Permission version conflict');
        }

        await bumpAffectedPermissionEpochs(
          tx,
          user.tenantId,
          perm.grantee_type,
          perm.grantee_id,
          now
        );

        const syncFolderId = perm.target_type === 'folder' ? perm.target_id : access.folderId;
        await lockTenantSyncFeed(tx, user.tenantId);
        await tx
          .insertInto('sync_changes')
          .values({
            tenant_id: user.tenantId,
            entity_type: 'permission',
            entity_id: permissionId,
            folder_id: syncFolderId,
            action: 'permission.revoke',
            payload_json: {
              permissionId,
              targetType: perm.target_type,
              targetId: perm.target_id,
              granteeType: perm.grantee_type,
              granteeId: perm.grantee_id,
              revokedRole: perm.role,
            },
          })
          .execute();

        await recordWebBffAuditAndOutboxInTx(tx, deps, {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: ipAddress,
          correlationId: c.get('correlationId'),
          action: 'permission.revoked',
          targetType: perm.target_type,
          targetId: perm.target_id,
          classification: access.classification,
          status: 'allowed',
          metadata: {
            permissionId,
            granteeType: perm.grantee_type,
            granteeId: perm.grantee_id,
            revokedRole: perm.role,
          },
        });
      });

      return c.json({ ok: true, id: permissionId }, 200);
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

  // -------------------------------------------------------------------------
  // Principal Directory Search (`GET /api/principals/search`, member only)
  // -------------------------------------------------------------------------
  app.get('/api/principals/search', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;

    if (user.userType === 'guest') {
      return c.json(
        { error: 'External guests cannot enumerate tenant principals', code: 'FORBIDDEN' },
        403
      );
    }

    const rawQuery = (c.req.query('q') ?? '').trim();
    const rawKind = (c.req.query('kind') ?? 'all').trim();
    if (rawKind !== 'all' && rawKind !== 'member' && rawKind !== 'guest') {
      return c.json(
        { error: 'kind must be one of all, member, guest', code: 'INVALID_REQUEST' },
        400
      );
    }
    if (rawQuery.length < 2) {
      return c.json({ principals: [] }, 200);
    }
    const includeMembers = rawKind === 'all' || rawKind === 'member';
    const includeGuests = rawKind === 'all' || rawKind === 'guest';
    const pattern = `%${rawQuery.replace(/[%_\\]/g, '\\$&')}%`;

    const payload = await withTenantTransaction(db, user.tenantId, async (tx) => {
      const userTypeFilter =
        rawKind === 'member'
          ? sql`AND u.user_type = 'member'`
          : rawKind === 'guest'
            ? sql`AND u.user_type = 'guest'`
            : sql``;

      const usersRes = await sql<{
        id: string;
        display_name: string;
        email: string;
        department: string | null;
        user_type: 'member' | 'guest';
      }>`
        SELECT u.id, u.display_name, u.email, u.department, u.user_type
          FROM users u
         WHERE u.tenant_id = ${user.tenantId}
           AND u.status = 'active'
           ${userTypeFilter}
           AND (
             u.display_name ILIKE ${pattern} ESCAPE '\\'
             OR u.email ILIKE ${pattern} ESCAPE '\\'
           )
         ORDER BY u.user_type ASC, u.display_name ASC
         LIMIT 15
      `.execute(tx);

      const groupsRes = includeMembers
        ? await sql<{ id: string; name: string }>`
            SELECT id, name
              FROM groups
             WHERE tenant_id = ${user.tenantId}
               AND name ILIKE ${pattern} ESCAPE '\\'
             ORDER BY name ASC
             LIMIT 10
          `.execute(tx)
        : { rows: [] as Array<{ id: string; name: string }> };

      return {
        principals: [
          ...usersRes.rows
            .filter(
              (u) =>
                (u.user_type === 'member' && includeMembers) ||
                (u.user_type === 'guest' && includeGuests)
            )
            .map((u) => ({
              type: 'user' as const,
              id: u.id,
              displayName: u.display_name,
              email: u.email,
              department: u.department,
              userType: u.user_type,
              externalOrg: null,
              expiresAt: null,
              lastLoginAt: null,
              invitedBy: null,
              invitationStatus: null,
            })),
          ...(includeMembers
            ? groupsRes.rows.map((g) => ({
                type: 'group' as const,
                id: g.id,
                displayName: g.name,
                email: null,
                department: null,
                userType: 'member' as const,
                externalOrg: null,
                expiresAt: null,
                lastLoginAt: null,
                invitedBy: null,
                invitationStatus: null,
              }))
            : []),
        ],
      };
    });

    return c.json(payload, 200);
  });

  // -------------------------------------------------------------------------
  // Nobita Files Notes Web BFF Routes (`AC-34`, `AC-35`, `AC-40`)
  // -------------------------------------------------------------------------
  const recordWebNoteDenial = async (
    c: Context<{
      Variables: {
        authUser: OltpAuthUser;
        correlationId: string;
        denialAuditRecorded?: boolean;
        matchedRouteTemplate?: string;
        requestTargetIds?: string[];
      };
    }>,
    user: OltpAuthUser,
    ipAddress: string,
    denied: {
      action: string;
      targetType: 'folder' | 'file';
      targetId: string;
      reason: string;
      message: string;
    }
  ) => {
    const noteTargetIds = [
      ...new Set([denied.targetId, ...(c.get('requestTargetIds') ?? [])].filter(Boolean)),
    ];
    c.set('denialAuditRecorded', true);
    try {
      await withTenantTransaction(db, user.tenantId, (tx) =>
        recordAuditLog(tx, {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: ipAddress,
          action: denied.action,
          targetType: denied.targetType,
          targetId: denied.targetId,
          status: 'blocked',
          correlationId: c.get('correlationId'),
          metadata: { reason: denied.reason, targetIds: noteTargetIds },
        })
      );
    } catch {
      emitSecurityOperationalLog(
        {
          event: 'security.denial_audit_failed',
          routeTemplate: c.get('matchedRouteTemplate') ?? '/api/notes',
          method: c.req.method,
          reasonCode: denied.reason,
          correlationId: c.get('correlationId'),
        },
        deps.onSecurityOperationalLog
      );
    }
    return c.json({ error: denied.message, code: 'FORBIDDEN' }, 403);
  };

  const resolveNoteWatermark = async (
    tx: Transaction<OltpDatabase>,
    user: OltpAuthUser,
    snapshot: FilesNoteSnapshot
  ): Promise<{ requireWatermark: boolean; watermarkText: string | null }> => {
    const previewOnly = !can(snapshot.permissions.capabilities, 'item.download');
    let requireConfidentialWm = false;
    if (snapshot.file.classification === 'confidential') {
      const policy = await tx
        .selectFrom('tenant_policies')
        .select('require_watermark_confidential')
        .where('tenant_id', '=', user.tenantId)
        .executeTakeFirst();
      requireConfidentialWm = policy?.require_watermark_confidential ?? true;
    }
    const requireWatermark = previewOnly || requireConfidentialWm;
    return {
      requireWatermark,
      watermarkText: requireWatermark
        ? `${user.email} • ${snapshot.file.classification.toUpperCase()} • ${new Date().toISOString().slice(0, 10)}`
        : null,
    };
  };

  const toWebNoteResponse = (
    snapshot: FilesNoteSnapshot,
    watermark: { requireWatermark: boolean; watermarkText: string | null }
  ) => ({
    file: {
      id: snapshot.file.id,
      folder_id: snapshot.file.folderId,
      name: snapshot.file.name,
      extension: 'nobita.json',
      mime_type: snapshot.file.mimeType,
      size_bytes: snapshot.file.sizeBytes,
      current_version_num: snapshot.file.currentVersionNum,
      meta_version: Number(snapshot.file.version),
      classification: snapshot.file.classification,
      ai_suggested_label: null,
      ai_confidence: null,
      ai_reason: null,
      updated_at: snapshot.file.updatedAt,
      effectiveRole: snapshot.permissions.effectiveRole ?? undefined,
      capabilities: snapshot.permissions.capabilities,
    },
    note: {
      ...snapshot.note,
      rawBytesPreserved: snapshot.note.unsupportedVersion,
    },
    permissions: snapshot.permissions,
    accessVersion: snapshot.accessVersion,
    requireWatermark: watermark.requireWatermark,
    watermarkText: watermark.watermarkText,
    ...(snapshot.replayed ? { replayed: true } : {}),
  });

  app.post('/api/notes', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, displayName, ipAddress } = auth.session;

    const noteBodyRes = await readBoundedUtf8Body(c.req.raw, MAX_NOTE_DOC_BYTES + 16_384);
    if (!noteBodyRes.ok) {
      return c.json({ error: 'Note request body too large', code: 'NOTE_TOO_LARGE' }, 413);
    }
    const rawText = noteBodyRes.text;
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
      const outcome = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const res = await createFilesNote(
          tx,
          user,
          {
            folderId: body.folderId as string,
            name: body.name as string,
            doc: body.doc,
            classification,
            idempotencyKey,
            actorDisplayName: displayName,
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        );
        if ('denied' in res) return res;
        const watermark = await resolveNoteWatermark(tx, user, res);
        return { response: toWebNoteResponse(res, watermark), replayed: Boolean(res.replayed) };
      });
      if ('denied' in outcome) {
        return recordWebNoteDenial(c, user, ipAddress, outcome.denied);
      }
      return c.json(outcome.response, outcome.replayed ? 200 : 201);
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

  app.get('/api/notes/:fileId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const fileId = c.req.param('fileId');

    try {
      const outcome = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const snapshot = await getFilesNote(tx, user, fileId);
        if ('denied' in snapshot) return snapshot;
        const watermark = await resolveNoteWatermark(tx, user, snapshot);
        return { response: toWebNoteResponse(snapshot, watermark) };
      });
      if ('denied' in outcome) {
        return recordWebNoteDenial(c, user, ipAddress, outcome.denied);
      }
      return c.json(outcome.response, 200);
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

  app.put('/api/notes/:fileId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, displayName, ipAddress } = auth.session;
    const fileId = c.req.param('fileId');

    const noteSaveBodyRes = await readBoundedUtf8Body(c.req.raw, MAX_NOTE_DOC_BYTES + 16_384);
    if (!noteSaveBodyRes.ok) {
      return c.json({ error: 'Note request body too large', code: 'NOTE_TOO_LARGE' }, 413);
    }
    const rawText = noteSaveBodyRes.text;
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
      const outcome = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const res = await saveFilesNote(
          tx,
          user,
          {
            fileId,
            doc: body.doc,
            expectedVersion,
            requireExpectedVersion: true,
            comment: typeof body.comment === 'string' ? body.comment : undefined,
            idempotencyKey,
            actorDisplayName: displayName,
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        );
        if ('denied' in res) return res;
        const watermark = await resolveNoteWatermark(tx, user, res);
        return { response: toWebNoteResponse(res, watermark) };
      });
      if ('denied' in outcome) {
        return recordWebNoteDenial(c, user, ipAddress, outcome.denied);
      }
      return c.json(outcome.response, 200);
    } catch (err) {
      if (err instanceof NoteVersionConflictError) {
        return c.json({ error: err.message, code: err.code, ...err.details }, 409);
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

  app.get('/api/notes/:fileId/versions', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const fileId = c.req.param('fileId');

    try {
      const versions = await withTenantTransaction(db, user.tenantId, (tx) =>
        listNoteVersions(tx, user, fileId)
      );
      if ('denied' in versions) {
        return recordWebNoteDenial(c, user, ipAddress, versions.denied);
      }
      return c.json({ versions }, 200);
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

  app.post('/api/notes/:fileId/versions/:versionNum/restore', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, displayName, ipAddress } = auth.session;
    const fileId = c.req.param('fileId');
    const rawVersionNum = c.req.param('versionNum');
    if (!/^[1-9][0-9]*$/.test(rawVersionNum)) {
      return c.json({ error: 'Invalid version number', code: 'INVALID_REQUEST' }, 400);
    }
    const targetVersionNum = Number.parseInt(rawVersionNum, 10);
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
      const outcome = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const res = await restoreNoteVersion(
          tx,
          user,
          {
            fileId,
            targetVersionNum,
            expectedVersion,
            requireExpectedVersion: true,
            idempotencyKey,
            actorDisplayName: displayName,
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        );
        if ('denied' in res) return res;
        const watermark = await resolveNoteWatermark(tx, user, res);
        return { response: toWebNoteResponse(res, watermark) };
      });
      if ('denied' in outcome) {
        return recordWebNoteDenial(c, user, ipAddress, outcome.denied);
      }
      return c.json(outcome.response, 200);
    } catch (err) {
      if (err instanceof NoteVersionConflictError) {
        return c.json({ error: err.message, code: err.code, ...err.details }, 409);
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

  app.delete('/api/notes/:fileId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, displayName, ipAddress } = auth.session;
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
            actorDisplayName: displayName,
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        )
      );
      if ('denied' in res) {
        return recordWebNoteDenial(c, user, ipAddress, res.denied);
      }
      return c.json(res, 200);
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

  app.post('/api/notes/:fileId/attachments', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    if (!noteAttachmentStore) {
      return c.json(
        {
          error: 'Note attachment storage is not configured',
          code: 'ATTACHMENT_STORE_UNCONFIGURED',
        },
        503
      );
    }
    const { user, ipAddress } = auth.session;
    const fileId = c.req.param('fileId');
    const contentType = c.req.header('content-type')?.toLowerCase() ?? '';
    let declaredMimeType = '';
    let fileName = c.req.header('x-file-name')?.trim() || 'image';
    let bytes: Uint8Array;

    if (contentType.startsWith('multipart/form-data')) {
      const contentLen = Number.parseInt(c.req.header('content-length') ?? '', 10);
      if (Number.isFinite(contentLen) && contentLen > MAX_ATTACHMENT_BYTES + 65_536) {
        return c.json(
          { error: `Attachment exceeds ${MAX_ATTACHMENT_BYTES} bytes`, code: 'PAYLOAD_TOO_LARGE' },
          413
        );
      }
      const bounded = await readBoundedBinaryBody(c.req.raw, MAX_ATTACHMENT_BYTES + 65_536);
      if (!bounded.ok) {
        return c.json(
          { error: `Attachment exceeds ${MAX_ATTACHMENT_BYTES} bytes`, code: 'PAYLOAD_TOO_LARGE' },
          413
        );
      }
      const boundedReq = new Request(c.req.url, {
        method: 'POST',
        headers: c.req.raw.headers,
        body: Buffer.from(bounded.bytes),
      });
      const form = await boundedReq.formData().catch(() => null);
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
      const bounded = await readBoundedBinaryBody(c.req.raw, MAX_ATTACHMENT_BYTES);
      if (!bounded.ok) {
        return c.json(
          { error: `Attachment exceeds ${MAX_ATTACHMENT_BYTES} bytes`, code: 'PAYLOAD_TOO_LARGE' },
          413
        );
      }
      bytes = bounded.bytes;
    }

    let writtenObjectKey: string | undefined;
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
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
          },
          boss
        );
        if ('denied' in created) {
          return created;
        }
        await noteAttachmentStore.putObject(created.objectKey, bytes, created.mimeType);
        writtenObjectKey = created.objectKey;
        return created;
      });
      if ('denied' in record) {
        return recordWebNoteDenial(c, user, ipAddress, record.denied);
      }
      return c.json(
        {
          id: record.id,
          attachmentId: record.id,
          fileId: record.fileId,
          fileName: record.fileName,
          mimeType: record.mimeType,
          sizeBytes: record.sizeBytes,
          contentSha256: record.contentSha256,
          url: `/api/notes/${encodeURIComponent(record.fileId)}/attachments/${record.id}`,
          createdAt: record.createdAt,
        },
        201
      );
    } catch (err) {
      if (writtenObjectKey) {
        await noteAttachmentStore.deleteObject?.(writtenObjectKey).catch(() => undefined);
      }
      if (err instanceof OltpDomainError) {
        return c.json(
          { error: err.message, code: err.code },
          err.status as 400 | 403 | 404 | 409 | 413 | 415 | 500
        );
      }
      throw err;
    }
  });

  app.get('/api/notes/:fileId/attachments/:attachmentId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    if (!noteAttachmentStore) {
      return c.json(
        {
          error: 'Note attachment storage is not configured',
          code: 'ATTACHMENT_STORE_UNCONFIGURED',
        },
        503
      );
    }
    const { user, ipAddress } = auth.session;
    const fileId = c.req.param('fileId');
    const attachmentId = c.req.param('attachmentId');

    try {
      const record = await withTenantTransaction(db, user.tenantId, (tx) =>
        getAuthorizedNoteAttachment(tx, user, fileId, attachmentId)
      );
      if ('denied' in record) {
        return recordWebNoteDenial(c, user, ipAddress, record.denied);
      }
      const stored = await noteAttachmentStore.getObject(record.objectKey);
      if (!stored) {
        return c.json({ error: 'Attachment payload missing', code: 'NOT_FOUND' }, 404);
      }
      return new Response(Buffer.from(stored.bytes), {
        status: 200,
        headers: {
          'Content-Type': record.mimeType,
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

  // -------------------------------------------------------------------------
  // Draflow Governance & Approval Workflow Web BFF (`AC-36`..`AC-38`, `AC-41`)
  // -------------------------------------------------------------------------
  app.get('/api/governance/rules', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
    const rawLimit = c.req.query('limit');
    const limit = rawLimit && /^[1-9][0-9]*$/.test(rawLimit.trim())
      ? Number.parseInt(rawLimit.trim(), 10)
      : undefined;
    try {
      const res = await withTenantTransaction(db, user.tenantId, (tx) =>
        listGovernanceRules(tx, user, { limit })
      );
      if ('denied' in res) {
        return c.json({ error: res.message, code: res.code }, res.status);
      }
      return c.json(res, 200);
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

  app.post('/api/governance/rules', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    if (!isTenantAdmin(user) || user.userType === 'guest') {
      return c.json({ error: 'Governance administrator role required', code: 'FORBIDDEN' }, 403);
    }
    const ruleBodyRes = await readBoundedUtf8Body(c.req.raw, MAX_GOVERNANCE_RULE_BYTES + 4_096);
    if (!ruleBodyRes.ok) {
      return c.json(
        {
          error: `Rule request body exceeds maximum size (${MAX_GOVERNANCE_RULE_BYTES} bytes)`,
          code: 'PAYLOAD_TOO_LARGE',
        },
        413
      );
    }
    const rawText = ruleBodyRes.text;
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
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/api/governance/rules',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                deps.onSecurityOperationalLog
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

  app.get('/api/governance/workflows', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
    const rawLimit = c.req.query('limit');
    const limit = rawLimit && /^[1-9][0-9]*$/.test(rawLimit.trim())
      ? Number.parseInt(rawLimit.trim(), 10)
      : undefined;
    try {
      const res = await withTenantTransaction(db, user.tenantId, (tx) =>
        listGovernanceWorkflows(tx, user, { limit })
      );
      if ('denied' in res) {
        return c.json({ error: res.message, code: res.code }, res.status);
      }
      return c.json(res, 200);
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

  app.post('/api/governance/workflows', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    if (!isTenantAdmin(user) || user.userType === 'guest') {
      return c.json({ error: 'Governance administrator role required', code: 'FORBIDDEN' }, 403);
    }
    const wfBodyRes = await readBoundedUtf8Body(c.req.raw, MAX_GOVERNANCE_WORKFLOW_BYTES + 8_192);
    if (!wfBodyRes.ok) {
      return c.json(
        {
          error: `Workflow request body exceeds maximum size (${MAX_GOVERNANCE_WORKFLOW_BYTES} bytes)`,
          code: 'PAYLOAD_TOO_LARGE',
        },
        413
      );
    }
    const rawText = wfBodyRes.text;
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
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/api/governance/workflows',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                deps.onSecurityOperationalLog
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

  app.post('/api/governance/events', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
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
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/api/governance/events',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                deps.onSecurityOperationalLog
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

  app.get('/api/governance/operations/:operationId', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
    const operationId = c.req.param('operationId');
    try {
      const result = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const bundle = await getGovernanceOperation(tx, user, operationId);
        if ('denied' in bundle) return bundle;
        const [fileRow, userRow] = await Promise.all([
          tx
            .selectFrom('files')
            .select(['id', 'name'])
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', bundle.operation.targetId)
            .executeTakeFirst(),
          tx
            .selectFrom('users')
            .select(['id', 'display_name'])
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', bundle.operation.requestedBy)
            .executeTakeFirst(),
        ]);
        return {
          ...bundle,
          operation: {
            ...bundle.operation,
            targetName: fileRow?.name ?? null,
            requestedByName: userRow?.display_name ?? null,
          },
        };
      });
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

  app.post('/api/governance/operations/:operationId/cancel', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
    const operationId = c.req.param('operationId');
    try {
      const result = await withTenantTransaction(db, user.tenantId, (tx) =>
        cancelGovernanceOperation(
          tx,
          user,
          {
            operationId,
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/api/governance/operations/:operationId/cancel',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                deps.onSecurityOperationalLog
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

  app.get('/api/governance/approvals', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user } = auth.session;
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
    const limit = rawLimit && /^[1-9][0-9]*$/.test(rawLimit.trim())
      ? Number.parseInt(rawLimit.trim(), 10)
      : undefined;
    try {
      const result = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const listed = await listGovernanceApprovals(tx, user, { status, limit });
        if ('denied' in listed) return listed;
        if (listed.approvals.length === 0) return listed;

        const fileIds = [...new Set(listed.approvals.map((a) => a.targetId))];
        const userIds = [
          ...new Set(
            listed.approvals.flatMap((a) =>
              a.decidedBy ? [a.requestedBy, a.decidedBy] : [a.requestedBy]
            )
          ),
        ];
        const [fileRows, userRows] = await Promise.all([
          tx
            .selectFrom('files')
            .select(['id', 'name'])
            .where('tenant_id', '=', user.tenantId)
            .where('id', 'in', fileIds)
            .execute(),
          tx
            .selectFrom('users')
            .select(['id', 'display_name'])
            .where('tenant_id', '=', user.tenantId)
            .where('id', 'in', userIds)
            .execute(),
        ]);
        const fileMap = new Map(fileRows.map((f) => [f.id, f.name]));
        const userMap = new Map(userRows.map((u) => [u.id, u.display_name]));

        return {
          approvals: listed.approvals.map((a) => ({
            ...a,
            targetName: fileMap.get(a.targetId) ?? null,
            requestedByName: userMap.get(a.requestedBy) ?? null,
            decidedByName: a.decidedBy ? (userMap.get(a.decidedBy) ?? null) : null,
          })),
        };
      });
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

  app.post('/api/governance/approvals/:requestId/decide', async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const { user, ipAddress } = auth.session;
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
            actorIp: ipAddress,
            correlationId: c.get('correlationId'),
            auditCapacityPolicy,
            onAuditFailure: () => {
              emitSecurityOperationalLog(
                {
                  event: 'security.denial_audit_failed',
                  routeTemplate: '/api/governance/approvals/:requestId/decide',
                  method: 'POST',
                  reasonCode: 'DRAFLOW_DENIAL_AUDIT_FAILED',
                  correlationId: c.get('correlationId'),
                },
                deps.onSecurityOperationalLog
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

  // -------------------------------------------------------------------------
  // Auxiliary workspace stubs (non-blocking UI preloads)
  // -------------------------------------------------------------------------
  app.get('/api/favorites', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    return c.json({ items: [] }, 200);
  });

  app.get('/api/collections', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    return c.json({ collections: [] }, 200);
  });

  app.post('/api/recents/touch', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    return c.json({ ok: true }, 200);
  });

  app.get('/api/notifications', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    return c.json({ notifications: [], nextCursor: null }, 200);
  });

  app.get('/api/notifications/unread-count', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    return c.json({ unreadCount: 0 }, 200);
  });

  // -------------------------------------------------------------------------
  // Admin SCIM Token Management Bridge (`sys_admin` member only)
  // -------------------------------------------------------------------------
  app.get('/api/admin/scim-tokens', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await listScimTokens(db, auth.session.user);
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409);
      }
      throw err;
    }
  });

  app.post('/api/admin/scim-tokens', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const body = (await c.req.json().catch(() => null)) as {
      name?: unknown;
      idpIssuer?: unknown;
    } | null;
    try {
      const res = await createScimToken(
        db,
        auth.session.user,
        {
          name: body?.name,
          idpIssuer: body?.idpIssuer,
          ipAddress: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(res, 201);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409);
      }
      throw err;
    }
  });

  app.post('/api/admin/scim-tokens/:tokenId/rotate', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await rotateScimToken(
        db,
        auth.session.user,
        {
          tokenId: c.req.param('tokenId'),
          ipAddress: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409);
      }
      throw err;
    }
  });

  app.post('/api/admin/scim-tokens/:tokenId/revoke', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await revokeScimToken(
        db,
        auth.session.user,
        {
          tokenId: c.req.param('tokenId'),
          ipAddress: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409);
      }
      throw err;
    }
  });

  // -------------------------------------------------------------------------
  // Scoped API Tokens & General File Versions (Issue #1)
  // -------------------------------------------------------------------------
  app.get('/api/api-tokens', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await listApiTokens(db, auth.session.user);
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

  app.get('/api/api-tokens/:tokenId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const token = await getApiToken(db, auth.session.user, c.req.param('tokenId'));
      if (!token) {
        return c.json({ error: 'API token not found', code: 'API_TOKEN_NOT_FOUND' }, 404);
      }
      return c.json({ apiToken: token }, 200);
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

  app.post('/api/api-tokens', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    const body = await c.req.json().catch(() => null);
    try {
      const res = await createApiToken(
        db,
        auth.session.user,
        body,
        {
          ipAddress: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json({ ok: true, ...res }, 201);
    } catch (err) {
      if (err instanceof AuditCapacityExceededError) throw err;
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 403 | 404 | 409 | 422 | 500);
      }
      throw err;
    }
  });

  app.post('/api/api-tokens/:tokenId/rotate', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await rotateApiToken(
        db,
        auth.session.user,
        c.req.param('tokenId'),
        {
          ipAddress: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      return c.json({ ok: true, ...res }, 200);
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

  app.delete('/api/api-tokens/:tokenId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await revokeApiToken(
        db,
        auth.session.user,
        c.req.param('tokenId'),
        {
          ipAddress: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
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

  app.get('/api/upload-operations/:operationId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await getUploadOperation(db, auth.session.user, c.req.param('operationId'));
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

  app.get('/api/files/:fileId/versions', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await listFileVersionsWithRetention(
        db,
        auth.session.user,
        c.req.param('fileId')
      );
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

  app.get('/api/governance/retention-guarantees', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await getRetentionGuarantees(db, auth.session.user);
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.post('/api/governance/version-retentions/backfill', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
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
        auth.session.user,
        {
          fileIds,
          folderId,
          actorIp: auth.session.ipAddress,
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

  app.get('/api/files/:fileId/versions/:versionId/restore-preview', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await previewFileVersionRestore(db, auth.session.user, {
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

  app.post('/api/files/:fileId/versions/:versionId/restore', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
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
        auth.session.user,
        {
          fileId: c.req.param('fileId'),
          versionId: c.req.param('versionId'),
          expectedVersion,
          expectedCurrentVersionId,
          requireExpectedVersion: true,
          reason,
          actorIp: auth.session.ipAddress,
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

  app.post('/api/files/:fileId/versions/prune', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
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
        auth.session.user,
        {
          fileId: c.req.param('fileId'),
          versionIds,
          keepLatest,
          dryRun: body.dryRun === true,
          actorIp: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (syncObjectStore && !res.dryRun && res.prunedCount > 0) {
        await drainStorageBlobDeletions(db, syncObjectStore, auth.session.user.tenantId, {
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

  app.post('/api/trash/restore-preview', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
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
      const res = await previewTrashRestore(db, auth.session.user, {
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

  app.post('/api/trash/restore', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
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
        auth.session.user,
        {
          targetType: body.targetType,
          targetId: body.targetId.trim(),
          conflictStrategy,
          reason: typeof body.reason === 'string' ? body.reason.slice(0, 500) : undefined,
          actorIp: auth.session.ipAddress,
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

  app.post('/api/trash/bulk-purge', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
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
        auth.session.user,
        {
          operationId: body.operationId.trim(),
          jobKind: 'bulk_purge',
          fileIds,
          dryRun: body.dryRun === true,
          maxItemsPerPass:
            typeof body.maxItemsPerPass === 'number' ? body.maxItemsPerPass : undefined,
          actorIp: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (syncObjectStore && !res.dryRun && res.purgedCount > 0) {
        await drainStorageBlobDeletions(db, syncObjectStore, auth.session.user.tenantId, {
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

  app.get('/api/trash/purge-jobs/:jobId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await getPurgeJob(db, auth.session.user, c.req.param('jobId'));
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.delete('/api/folders/:folderId/purge', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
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
        auth.session.user,
        {
          operationId,
          jobKind: 'folder_purge',
          targetFolderId: c.req.param('folderId'),
          dryRun,
          maxItemsPerPass:
            typeof body.maxItemsPerPass === 'number' ? body.maxItemsPerPass : parsedQueryMax,
          actorIp: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, auditCapacityPolicy }
      );
      if (syncObjectStore && !res.dryRun && res.purgedCount > 0) {
        await drainStorageBlobDeletions(db, syncObjectStore, auth.session.user.tenantId, {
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

  app.get('/api/files/:fileId/classification-status', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await getFileClassificationStatus(db, auth.session.user, c.req.param('fileId'));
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

  app.get('/api/admin/folder-ai-policies', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await listFolderAiPolicies(db, auth.session.user, {
        boss,
        aiRuntime,
        auditCapacityPolicy,
      });
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.get('/api/admin/folder-ai-policies/:folderId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await getFolderAiPolicyView(db, auth.session.user, c.req.param('folderId'), {
        boss,
        aiRuntime,
        auditCapacityPolicy,
      });
      return c.json(res, 200);
    } catch (err) {
      if (err instanceof OltpDomainError) {
        return c.json({ error: err.message, code: err.code }, err.status as 400 | 401 | 403 | 404 | 409 | 500);
      }
      throw err;
    }
  });

  app.put('/api/admin/folder-ai-policies/:folderId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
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
        auth.session.user,
        {
          folderId: c.req.param('folderId'),
          rawBody: policyBody,
          expectedVersion,
          requireExpectedVersion: true,
          actorIp: auth.session.ipAddress,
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

  app.delete('/api/admin/folder-ai-policies/:folderId', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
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
        auth.session.user,
        {
          folderId: c.req.param('folderId'),
          expectedVersion,
          requireExpectedVersion: true,
          actorIp: auth.session.ipAddress,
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

  app.post('/api/admin/folder-ai-policies/:folderId/cancel-queued-jobs', async (c) => {
    const auth = await requireWebSession(c);
    if (!auth.ok) return auth.response;
    try {
      const res = await cancelQueuedAiJobsForFolder(
        db,
        auth.session.user,
        {
          folderId: c.req.param('folderId'),
          actorIp: auth.session.ipAddress,
          correlationId: c.get('correlationId'),
        },
        { boss, aiRuntime, auditCapacityPolicy }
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
}
