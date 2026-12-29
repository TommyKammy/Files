import crypto from 'node:crypto';
import type { PgBoss } from 'pg-boss';
import { sql, type Transaction } from 'kysely';
import type { OltpDatabase } from '../db/types.js';
import { can, type ClassificationLabel } from '../domain/capabilities.js';
import {
  assertAuditCapacityAvailable,
  enqueueOutboxEvent,
  recordAuditLog,
  type AuditScopeSnapshot,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import {
  readDbClockTimestampInTx,
  resolveAuthzEpoch,
  resolveTargetAccess,
  type OltpAuthUser,
  type TargetMetadata,
} from './authorization-repository.js';
import {
  createFolder,
  lockTenantFolderHierarchy,
  lockTenantSyncFeed,
  OltpDomainError,
} from './folder-repository.js';
export { lockTenantSyncFeed };
import {
  ObjectStorePreconditionError,
  type SyncObjectStore,
} from './sync-object-store.js';
import {
  ContentInspectorIntegrityError,
  ContentInspectorObjectNotFoundError,
} from './sync-content-inspector.js';
import { ingestSourceActivityEvent } from './timeline-repository.js';
import { registerOrReuseCasBlobInTx } from './cas-repository.js';
import { verifyApiTokenLiveInTx } from './api-token-repository.js';
import { lockUploadOperationInTx } from './upload-operation-repository.js';
import {
  buildConflictRenamedFileName,
} from '../domain/upload-operations.js';
import {
  evaluateUploadClassificationPolicy,
  type UploadClassificationDecision,
  type UploadClassificationStatus,
} from '../domain/folder-ai-policy.js';
import {
  carryForwardOrSnapshotVersionRetentionInTx,
  snapshotVersionRetentionInTx,
} from './version-retention-repository.js';
import {
  enqueueAiClassificationJobInTx,
  resolveEffectiveFolderAiPolicyInTx,
  type AiClassifyQueuePayload,
} from './folder-ai-policy-repository.js';
import {
  checkDetachedClassificationRetentionInTx,
  formatPurgeProtectionMessage,
} from './legal-hold-repository.js';

export class UploadClassificationRejectedError extends OltpDomainError {
  readonly policyVersion: string;
  readonly decisionReason: string;
  readonly folderId: string;

  constructor(input: {
    code: 'CLASSIFICATION_REQUIRED' | 'CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION';
    status: 400 | 422;
    message: string;
    policyVersion: string;
    decisionReason: string;
    folderId: string;
  }) {
    super(input.code, input.status, input.message);
    this.name = 'UploadClassificationRejectedError';
    this.policyVersion = input.policyVersion;
    this.decisionReason = input.decisionReason;
    this.folderId = input.folderId;
  }
}

const OBJECT_KEY_EXTRACTOR_MIMES = new Set([
  'application/pdf',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
]);

export const MAX_SYNC_FILE_BYTES = 64 * 1024 * 1024;
export const MIN_SYNC_CHUNK_BYTES = 4 * 1024;
export const MAX_SYNC_CHUNK_BYTES = 8 * 1024 * 1024;
export const MAX_SYNC_CHUNKS = 4096;
export const MAX_SYNC_PATH_DEPTH = 16;
export const SYNC_SESSION_TTL_MS = 15 * 60 * 1000;

const SHA256_LOWER_RE = /^[0-9a-f]{64}$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const RESERVED_MANIFEST_NAME = '.files-sync-state.json';
const RESERVED_JOURNAL_NAME = '.files-sync-state.journal.ndjson';
const RESERVED_LOCK_NAME = '.files-sync.lock';
const RESERVED_TMP_PREFIX = '.files-sync-tmp.';
const FILES_NOTE_MIME_TYPE = 'application/vnd.files.nobita+json';

async function assertNotNativeNoteTargetInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  fileId: string,
  fileMimeType?: string
): Promise<void> {
  if (fileMimeType === FILES_NOTE_MIME_TYPE) {
    throw new OltpDomainError(
      'NOTE_BINARY_SYNC_UNSUPPORTED',
      409,
      'Native note documents cannot be overwritten by binary sync uploads'
    );
  }
  const noteRow = await tx
    .selectFrom('note_documents')
    .select('file_id')
    .where('tenant_id', '=', tenantId)
    .where('file_id', '=', fileId)
    .executeTakeFirst();
  if (noteRow) {
    throw new OltpDomainError(
      'NOTE_BINARY_SYNC_UNSUPPORTED',
      409,
      'Native note documents cannot be overwritten by binary sync uploads'
    );
  }
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function sha256EqualsConstantTime(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.toLowerCase(), 'utf8');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

export function validateSyncRelativePath(raw: string): {
  normalized: string;
  segments: string[];
  dirSegments: string[];
  fileName: string;
} {
  if (!raw || Buffer.byteLength(raw, 'utf8') > 1024) {
    throw new OltpDomainError('INVALID_SYNC_PATH', 400, 'relativePath must be 1..1024 UTF-8 bytes');
  }
  if (raw.startsWith('/') || raw.endsWith('/') || raw.includes('\\') || CONTROL_CHAR_RE.test(raw)) {
    throw new OltpDomainError('INVALID_SYNC_PATH', 400, 'relativePath contains disallowed characters');
  }
  const segments = raw.split('/');
  if (segments.length > MAX_SYNC_PATH_DEPTH) {
    throw new OltpDomainError('INVALID_SYNC_PATH', 400, 'relativePath exceeds max directory depth');
  }
  for (const seg of segments) {
    if (
      !seg ||
      seg === '.' ||
      seg === '..' ||
      Buffer.byteLength(seg, 'utf8') > 255 ||
      seg !== seg.trim()
    ) {
      throw new OltpDomainError('INVALID_SYNC_PATH', 400, 'relativePath contains invalid segment');
    }
    const lowerSeg = seg.toLowerCase();
    if (
      lowerSeg === RESERVED_MANIFEST_NAME ||
      lowerSeg === RESERVED_JOURNAL_NAME ||
      lowerSeg === RESERVED_LOCK_NAME ||
      lowerSeg.startsWith(RESERVED_TMP_PREFIX)
    ) {
      throw new OltpDomainError('INVALID_SYNC_PATH', 400, 'relativePath uses reserved sync metadata name');
    }
  }
  const fileName = segments[segments.length - 1]!;
  return {
    normalized: segments.join('/'),
    segments,
    dirSegments: segments.slice(0, -1),
    fileName,
  };
}

function isValidSyncRelativePath(raw: string): boolean {
  try {
    validateSyncRelativePath(raw);
    return true;
  } catch {
    return false;
  }
}

function inferExtension(fileName: string): string | null {
  const dot = fileName.lastIndexOf('.');
  if (dot <= 0 || dot === fileName.length - 1) return null;
  const ext = fileName.slice(dot + 1).toLowerCase();
  return ext.length <= 32 ? ext : null;
}

function scopeForFile(
  tenantId: string,
  fileId: string,
  actorId: string,
  classification?: ClassificationLabel
): AuditScopeSnapshot {
  return {
    tenantId,
    targetType: 'file',
    targetId: fileId,
    actorId,
    ...(classification ? { classification } : {}),
    capturedAt: new Date().toISOString(),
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

async function ensureActiveUser(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser
): Promise<OltpAuthUser> {
  const row = await tx
    .selectFrom('users')
    .select(['id', 'tenant_id', 'email', 'role', 'user_type', 'status'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', user.id)
    .executeTakeFirst();
  if (!row || row.status !== 'active') {
    throw new OltpDomainError('USER_INACTIVE', 403, 'User is inactive or does not exist');
  }
  return {
    id: row.id,
    tenantId: row.tenant_id,
    email: row.email,
    role: row.role,
    userType: row.user_type,
    status: row.status,
    ...(user.apiToken ? { apiToken: user.apiToken } : {}),
  };
}

async function getSyncWatermarksInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<{ currentSeq: number; purgedBeforeSeq: number }> {
  const horizonRow = await tx
    .selectFrom('tenant_sync_horizons')
    .select('purged_before_seq')
    .where('tenant_id', '=', tenantId)
    .executeTakeFirst();
  const maxRow = await tx
    .selectFrom('sync_changes')
    .select((eb) => eb.fn.max('seq').as('max_seq'))
    .where('tenant_id', '=', tenantId)
    .executeTakeFirst();
  const purgedBeforeSeq = Number(horizonRow?.purged_before_seq ?? 0);
  const maxSeq = Number(maxRow?.max_seq ?? 0);
  return {
    purgedBeforeSeq,
    currentSeq: Math.max(purgedBeforeSeq, maxSeq),
  };
}

async function buildSubtreeFolderPathMap(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  rootFolderId: string
): Promise<{ paths: Map<string, string>; allSubtreeFolderIds: Set<string> }> {
  const rows = await tx
    .selectFrom('folder_closures as fc')
    .innerJoin('folders as f', (join) =>
      join.onRef('f.tenant_id', '=', 'fc.tenant_id').onRef('f.id', '=', 'fc.descendant_id')
    )
    .select(['f.id', 'f.parent_id', 'f.name', 'f.deleted_at'])
    .where('fc.tenant_id', '=', tenantId)
    .where('fc.ancestor_id', '=', rootFolderId)
    .execute();

  const byId = new Map<string, { id: string; parentId: string | null; name: string; deletedAt: Date | null }>();
  for (const r of rows) {
    byId.set(r.id, {
      id: r.id,
      parentId: r.parent_id,
      name: r.name,
      deletedAt: r.deleted_at,
    });
  }

  const paths = new Map<string, string>();
  const resolveFolderPath = (id: string, seen: Set<string>): string | null => {
    const cached = paths.get(id);
    if (cached !== undefined) return cached;
    if (id === rootFolderId) {
      const rootNode = byId.get(id);
      if (!rootNode || rootNode.deletedAt !== null) return null;
      paths.set(id, '');
      return '';
    }
    if (seen.has(id)) return null;
    seen.add(id);
    const node = byId.get(id);
    if (!node || node.deletedAt !== null || !node.parentId) return null;
    const parentPath = resolveFolderPath(node.parentId, seen);
    if (parentPath === null) return null;
    const full = parentPath ? `${parentPath}/${node.name}` : node.name;
    paths.set(id, full);
    return full;
  };

  for (const id of byId.keys()) {
    resolveFolderPath(id, new Set());
  }
  return { paths, allSubtreeFolderIds: new Set(byId.keys()) };
}

export interface SyncBootstrapEntry {
  fileId: string;
  folderId: string;
  relativePath: string;
  fileName: string;
  version: string;
  sha256: string;
  sizeBytes: number;
  mimeType: string;
  updatedAt: string;
}

export interface SyncContentInspector {
  readonly prefersObjectKey?: boolean;
  inspect(input: {
    tenantId: string;
    fileId: string;
    fileVersion: string;
    fileName: string;
    mimeType: string;
    classification: ClassificationLabel;
    objectKey?: string;
    expectedSha256?: string;
    bytes?: Uint8Array;
    dlpRules: ReadonlyArray<{ id: string; name: string; pattern: string; action: string }>;
  }): Promise<{
    allowed: boolean;
    code?: string;
    message?: string;
    inspectedObjectEtag?: string;
  }>;
}

interface SyncInspectionVerdict {
  allowed: boolean;
  code?: string;
  message?: string;
  inspectedObjectEtag?: string;
}

interface SyncInspectionCacheBucket {
  entries: Map<string, { verdict: SyncInspectionVerdict; expiresAt: number }>;
  inflight: Map<string, Promise<SyncInspectionVerdict>>;
}

const SYNC_INSPECTION_CACHE_TTL_MS = 60_000;
const SYNC_INSPECTION_CACHE_MAX_ENTRIES = 512;

const syncInspectionCaches = new WeakMap<
  SyncObjectStore,
  WeakMap<SyncContentInspector, SyncInspectionCacheBucket>
>();

function getSyncInspectionBucket(
  store: SyncObjectStore,
  inspector: SyncContentInspector
): SyncInspectionCacheBucket {
  let byInspector = syncInspectionCaches.get(store);
  if (!byInspector) {
    byInspector = new WeakMap();
    syncInspectionCaches.set(store, byInspector);
  }
  let bucket = byInspector.get(inspector);
  if (!bucket) {
    bucket = { entries: new Map(), inflight: new Map() };
    byInspector.set(inspector, bucket);
  }
  return bucket;
}

function buildSyncInspectionCacheKey(input: {
  tenantId: string;
  objectKey: string;
  contentSha256: string;
  totalSizeBytes: number;
  fileName: string;
  mimeType: string;
  classification: ClassificationLabel;
  dlpRules: ReadonlyArray<{ id: string; name: string; pattern: string; action: string }>;
}): string {
  const canonicalRules = [...input.dlpRules]
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((r) => [r.id, r.name, r.pattern, r.action]);
  return crypto
    .createHash('sha256')
    .update(
      JSON.stringify([
        input.tenantId,
        input.objectKey,
        input.contentSha256.toLowerCase(),
        input.totalSizeBytes,
        input.fileName,
        input.mimeType,
        input.classification,
        canonicalRules,
      ])
    )
    .digest('hex');
}

/**
 * Marks up to `limit` expired open upload sessions for a tenant as aborted using
 * `FOR UPDATE SKIP LOCKED` and returns their object-store session keys for chunk reclamation.
 */
export async function cleanupExpiredSyncUploadSessions(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  limit = 32,
  now?: Date
): Promise<string[]> {
  const safeLimit = Math.min(Math.max(Math.floor(limit), 1), 128);
  const effectiveNow = now ?? (await readDbClockTimestampInTx(tx));
  const expiredRows = await tx
    .selectFrom('sync_upload_sessions')
    .select('id')
    .where('tenant_id', '=', tenantId)
    .where('status', '=', 'open')
    .where('expires_at', '<=', effectiveNow)
    .orderBy('expires_at', 'asc')
    .limit(safeLimit)
    .forUpdate()
    .skipLocked()
    .execute();

  if (expiredRows.length === 0) {
    return [];
  }

  const ids = expiredRows.map((r) => r.id);
  await tx
    .updateTable('sync_upload_sessions')
    .set({ status: 'aborted', updated_at: effectiveNow })
    .where('tenant_id', '=', tenantId)
    .where('id', 'in', ids)
    .execute();

  return ids.map((id) => `${tenantId}/${id}`);
}

export interface SyncBootstrapResult {
  tenantId: string;
  principalId: string;
  rootFolderId: string;
  authzEpoch: string;
  currentSeq: number;
  purgedBeforeSeq: number;
  hasMore: boolean;
  nextCursor: string | null;
  entries: SyncBootstrapEntry[];
  unsupportedFileIds: string[];
}

export async function getSyncBootstrap(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  input: { folderId: string; afterId?: string; limit?: number }
): Promise<SyncBootstrapResult> {
  const user = await ensureActiveUser(tx, caller);
  const rootAccess = await resolveTargetAccess(tx, user, 'folder', input.folderId);
  if (!rootAccess || !rootAccess.exists || rootAccess.deletedAt !== null) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Sync root folder not found');
  }
  if (
    rootAccess.accessMode !== 'full' ||
    !can(rootAccess.capabilities, 'folder.list') ||
    !can(rootAccess.capabilities, 'item.download')
  ) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'Forbidden: folder.list and item.download capabilities required on sync root'
    );
  }
  if (rootAccess.accessMode !== 'full' || !can(rootAccess.capabilities, 'folder.list')) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: folder.list capability required');
  }

  const authzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id);
  const { currentSeq, purgedBeforeSeq } = await getSyncWatermarksInTx(tx, user.tenantId);
  const { paths: folderPaths } = await buildSubtreeFolderPathMap(tx, user.tenantId, input.folderId);
  const folderIds = [...folderPaths.keys()];
  const limit = Math.min(Math.max(Math.floor(input.limit ?? 500), 1), 1000);

  const entries: SyncBootstrapEntry[] = [];
  const unsupportedFileIds: string[] = [];
  let hasMore = false;
  let nextCursor: string | null = null;
  if (folderIds.length > 0) {
    // Scan in bounded batches and advance `nextCursor` strictly from authorized,
    // non-quarantined items returned to this caller so unauthorized/quarantined file IDs
    // can never be enumerated via `afterId`/`nextCursor` (`AC-09` / `SEC-01`).
    const batchSize = Math.min(Math.max(limit * 2, 100), 1000);
    let scanAfterId = input.afterId;
    let authorizedCount = 0;
    let lastAuthorizedId: string | null = null;

    outer: while (true) {
      let query = tx
        .selectFrom('files as f')
        .innerJoin('file_objects as fo', (join) =>
          join
            .onRef('fo.tenant_id', '=', 'f.tenant_id')
            .onRef('fo.file_id', '=', 'f.id')
            .onRef('fo.file_version', '=', 'f.version')
        )
        .select([
          'f.id',
          'f.folder_id',
          'f.name',
          'f.mime_type',
          'f.version',
          'f.updated_at',
          'fo.content_sha256',
          'fo.size_bytes',
        ])
        .where('f.tenant_id', '=', user.tenantId)
        .where('f.folder_id', 'in', folderIds)
        .where('f.deleted_at', 'is', null)
        .where('f.upload_state', '=', 'active');
      if (scanAfterId) {
        query = query.where('f.id', '>', scanAfterId);
      }
      const batchRows = await query.orderBy('f.id', 'asc').limit(batchSize).execute();
      if (batchRows.length === 0) {
        break;
      }
      scanAfterId = batchRows[batchRows.length - 1]!.id;

      for (const row of batchRows) {
        if (!row.folder_id) continue;
        const folderRel = folderPaths.get(row.folder_id);
        if (folderRel === undefined) continue;
        if (await isFileQuarantinedInTx(tx, user.tenantId, row.id)) continue;
        const access = await resolveTargetAccess(tx, user, 'file', row.id);
        if (
          !access ||
          !access.exists ||
          access.deletedAt !== null ||
          access.uploadState !== 'active' ||
          access.accessMode !== 'full' ||
          !can(access.capabilities, 'item.download')
        ) {
          continue;
        }
        authorizedCount += 1;
        if (authorizedCount > limit) {
          hasMore = true;
          nextCursor = lastAuthorizedId;
          break outer;
        }
        lastAuthorizedId = row.id;
        const relPath = folderRel ? `${folderRel}/${row.name}` : row.name;
        if (!isValidSyncRelativePath(relPath)) {
          // Distinguish accessible files with unsupported sync paths (e.g. folder depth 17..20)
          // from revoked/deleted files so clients do not destructively purge local copies.
          unsupportedFileIds.push(row.id);
          continue;
        }
        entries.push({
          fileId: row.id,
          folderId: row.folder_id,
          relativePath: relPath,
          fileName: row.name,
          version: String(row.version),
          sha256: row.content_sha256.toLowerCase(),
          sizeBytes: Number(row.size_bytes),
          mimeType: row.mime_type,
          updatedAt: row.updated_at.toISOString(),
        });
      }

      if (batchRows.length < batchSize) {
        break;
      }
    }
  }

  return {
    tenantId: user.tenantId,
    principalId: user.id,
    rootFolderId: input.folderId,
    authzEpoch,
    currentSeq,
    purgedBeforeSeq,
    hasMore,
    nextCursor,
    entries,
    unsupportedFileIds,
  };
}

export type SyncDeltaChange =
  | {
      seq: number;
      action: 'upsert';
      fileId: string;
      relativePath: string;
      version: string;
      sha256: string;
      sizeBytes: number;
      mimeType: string;
      updatedAt: string;
    }
  | {
      seq: number;
      action: 'delete';
      fileId: string;
      relativePath: null;
    };

export interface SyncDeltaResult {
  tenantId: string;
  principalId: string;
  resetRequired: boolean;
  authzEpoch: string;
  currentSeq: number;
  purgedBeforeSeq: number;
  nextSeq: number;
  hasMore: boolean;
  changes: SyncDeltaChange[];
}

export async function getSyncDelta(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    folderId: string;
    sinceSeq: number;
    clientAuthzEpoch?: string;
    clientTenantId?: string;
    clientPrincipalId?: string;
    limit?: number;
  }
): Promise<SyncDeltaResult> {
  const user = await ensureActiveUser(tx, caller);
  const rootAccess = await resolveTargetAccess(tx, user, 'folder', input.folderId);
  if (!rootAccess || !rootAccess.exists || rootAccess.deletedAt !== null) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Sync root folder not found');
  }
  if (
    rootAccess.accessMode !== 'full' ||
    !can(rootAccess.capabilities, 'folder.list') ||
    !can(rootAccess.capabilities, 'item.download')
  ) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'Forbidden: folder.list and item.download capabilities required on sync root'
    );
  }
  if (rootAccess.accessMode !== 'full' || !can(rootAccess.capabilities, 'folder.list')) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: folder.list capability required');
  }

  const authzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id);
  const { currentSeq, purgedBeforeSeq } = await getSyncWatermarksInTx(tx, user.tenantId);
  const sinceSeq = Math.max(0, Math.floor(input.sinceSeq));
  const limit = Math.min(Math.max(Math.floor(input.limit ?? 200), 1), 500);

  if (
    sinceSeq < purgedBeforeSeq ||
    sinceSeq > currentSeq ||
    input.clientAuthzEpoch !== authzEpoch ||
    (input.clientTenantId !== undefined && input.clientTenantId !== user.tenantId) ||
    (input.clientPrincipalId !== undefined && input.clientPrincipalId !== user.id)
  ) {
    return {
      tenantId: user.tenantId,
      principalId: user.id,
      resetRequired: true,
      authzEpoch,
      currentSeq,
      purgedBeforeSeq,
      nextSeq: currentSeq,
      hasMore: false,
      changes: [],
    };
  }

  if (sinceSeq === currentSeq) {
    return {
      tenantId: user.tenantId,
      principalId: user.id,
      resetRequired: false,
      authzEpoch,
      currentSeq,
      purgedBeforeSeq,
      nextSeq: currentSeq,
      hasMore: false,
      changes: [],
    };
  }

  const rows = await tx
    .selectFrom('sync_changes')
    .select(['seq', 'entity_type', 'entity_id', 'folder_id', 'action', 'payload_json'])
    .where('tenant_id', '=', user.tenantId)
    .where('seq', '>', String(sinceSeq))
    .orderBy('seq', 'asc')
    .limit(limit + 1)
    .execute();

  const hasMore = rows.length > limit;
  const pageRows = hasMore ? rows.slice(0, limit) : rows;
  const { paths: folderPaths, allSubtreeFolderIds } = await buildSubtreeFolderPathMap(
    tx,
    user.tenantId,
    input.folderId
  );
  const changes: SyncDeltaChange[] = [];
  let nextSeq = sinceSeq;

  const folderDownloadCache = new Map<string, boolean>();
  const canDownloadInFolder = async (folderId: string): Promise<boolean> => {
    const cached = folderDownloadCache.get(folderId);
    if (cached !== undefined) {
      return cached;
    }
    const fa = await resolveTargetAccess(tx, user, 'folder', folderId);
    const allowed = Boolean(
      fa && fa.exists && fa.accessMode === 'full' && can(fa.capabilities, 'item.download')
    );
    folderDownloadCache.set(folderId, allowed);
    return allowed;
  };
  const hasDirectFileDownloadGrant = async (fileId: string): Promise<boolean> => {
    const fa = await resolveTargetAccess(tx, user, 'file', fileId);
    if (!fa || !fa.exists || fa.accessMode !== 'full') {
      return false;
    }
    return can(fa.capabilities, 'item.download');
  };

  for (const row of pageRows) {
    const seqNum = Number(row.seq);
    if (seqNum > nextSeq) nextSeq = seqNum;
    if (row.entity_type !== 'file') continue;

    const payload =
      row.payload_json && typeof row.payload_json === 'object' && !Array.isArray(row.payload_json)
        ? (row.payload_json as Record<string, unknown>)
        : null;
    const previousFolderId =
      typeof payload?.previousFolderId === 'string' ? payload.previousFolderId : null;

    const fileRow = await tx
      .selectFrom('files as f')
      .leftJoin('file_objects as fo', (join) =>
        join
          .onRef('fo.tenant_id', '=', 'f.tenant_id')
          .onRef('fo.file_id', '=', 'f.id')
          .onRef('fo.file_version', '=', 'f.version')
      )
      .select([
        'f.id',
        'f.folder_id',
        'f.name',
        'f.mime_type',
        'f.version',
        'f.deleted_at',
        'f.upload_state',
        'f.updated_at',
        'fo.content_sha256',
        'fo.size_bytes',
      ])
      .where('f.tenant_id', '=', user.tenantId)
      .where('f.id', '=', row.entity_id)
      .executeTakeFirst();

    const rowInScope =
      (row.folder_id !== null && allSubtreeFolderIds.has(row.folder_id)) ||
      (previousFolderId !== null && allSubtreeFolderIds.has(previousFolderId));
    const currentInScope =
      fileRow !== undefined &&
      fileRow.folder_id !== null &&
      allSubtreeFolderIds.has(fileRow.folder_id);
    if (!rowInScope && !currentInScope) {
      continue;
    }

    const folderRel = fileRow?.folder_id ? folderPaths.get(fileRow.folder_id) : undefined;
    const quarantined = fileRow
      ? await isFileQuarantinedInTx(tx, user.tenantId, fileRow.id)
      : false;
    const access =
      fileRow && folderRel !== undefined && fileRow.deleted_at === null && !quarantined
        ? await resolveTargetAccess(tx, user, 'file', fileRow.id)
        : null;

    const relCandidate =
      fileRow && folderRel !== undefined
        ? folderRel
          ? `${folderRel}/${fileRow.name}`
          : fileRow.name
        : null;
    if (
      fileRow &&
      folderRel !== undefined &&
      relCandidate !== null &&
      isValidSyncRelativePath(relCandidate) &&
      fileRow.deleted_at === null &&
      fileRow.upload_state === 'active' &&
      !quarantined &&
      fileRow.content_sha256 &&
      fileRow.size_bytes !== null &&
      access &&
      access.exists &&
      access.deletedAt === null &&
      access.uploadState === 'active' &&
      access.accessMode === 'full' &&
      can(access.capabilities, 'item.download')
    ) {
      changes.push({
        seq: seqNum,
        action: 'upsert',
        fileId: fileRow.id,
        relativePath: relCandidate,
        version: String(fileRow.version),
        sha256: fileRow.content_sha256.toLowerCase(),
        sizeBytes: Number(fileRow.size_bytes),
        mimeType: fileRow.mime_type,
        updatedAt: fileRow.updated_at.toISOString(),
      });
    } else if (
      !fileRow ||
      fileRow.deleted_at !== null ||
      fileRow.upload_state !== 'active' ||
      quarantined ||
      row.action === 'file.deleted' ||
      row.action === 'file.quarantined' ||
      (previousFolderId !== null && allSubtreeFolderIds.has(previousFolderId)) ||
      !currentInScope
    ) {
      // Do not emit a destructive delete tombstone when an accessible active file merely
      // moved to an unsupported sync path (e.g. depth 17..20); matches bootstrap semantics.
      const isAccessibleUnsupportedPath = Boolean(
        fileRow &&
          folderRel !== undefined &&
          relCandidate !== null &&
          !isValidSyncRelativePath(relCandidate) &&
          fileRow.deleted_at === null &&
          fileRow.upload_state === 'active' &&
          !quarantined &&
          access &&
          access.exists &&
          access.deletedAt === null &&
          access.uploadState === 'active' &&
          access.accessMode === 'full' &&
          can(access.capabilities, 'item.download')
      );
      if (isAccessibleUnsupportedPath) {
        continue;
      }

      // Authorize tombstone emission: callers without `item.download` on any touched
      // in-scope folder (e.g. `previewer` / `uploader`) or directly on the file must not
      // receive deleted/quarantined file IDs (`AC-09` / `SEC-01`).
      const touchedFolders = new Set<string>();
      if (row.folder_id && allSubtreeFolderIds.has(row.folder_id)) {
        touchedFolders.add(row.folder_id);
      }
      if (previousFolderId && allSubtreeFolderIds.has(previousFolderId)) {
        touchedFolders.add(previousFolderId);
      }
      if (fileRow?.folder_id && allSubtreeFolderIds.has(fileRow.folder_id)) {
        touchedFolders.add(fileRow.folder_id);
      }
      let authorizedForTombstone = false;
      for (const fid of touchedFolders) {
        if (await canDownloadInFolder(fid)) {
          authorizedForTombstone = true;
          break;
        }
      }
      if (!authorizedForTombstone && fileRow) {
        authorizedForTombstone = await hasDirectFileDownloadGrant(row.entity_id);
      }
      if (!authorizedForTombstone) {
        continue;
      }

      changes.push({
        seq: seqNum,
        action: 'delete',
        fileId: row.entity_id,
        relativePath: null,
      });
    }
  }

  return {
    tenantId: user.tenantId,
    principalId: user.id,
    resetRequired: false,
    authzEpoch,
    currentSeq,
    purgedBeforeSeq,
    nextSeq,
    hasMore,
    changes,
  };
}

export interface InitSyncUploadInput {
  folderId: string;
  relativePath: string;
  mimeType?: string;
  expectedFileId?: string | null;
  expectedVersion?: string | null;
  expectedSha256: string;
  classification?: ClassificationLabel | null;
  totalSizeBytes: number;
  chunkSizeBytes: number;
  chunkCount: number;
  correlationId?: string;
  actorIp?: string;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
}

export type InitSyncUploadResult =
  | {
      status: 'open';
      sessionId: string;
      fileId: string | null;
      targetFolderId: string;
      chunkSizeBytes: number;
      chunkCount: number;
      expiresAt: string;
      classificationDecision: UploadClassificationDecision;
    }
  | {
      status: 'already_synced';
      fileId: string;
      version: string;
      sha256: string;
    }
  | {
      status: 'conflict';
      fileId: string;
      currentVersion: string;
      currentSha256: string | null;
    };

function assertSyncRootAccess(
  user: OltpAuthUser,
  rootAccess: TargetMetadata | null
): void {
  if (!rootAccess || !rootAccess.exists || rootAccess.deletedAt !== null) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Sync root folder not found');
  }
  if (user.apiToken) {
    if (
      rootAccess.accessMode !== 'full' ||
      (!can(rootAccess.capabilities, 'item.upload_new') &&
        !can(rootAccess.capabilities, 'item.upload_version'))
    ) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Forbidden: item.upload_new or item.upload_version capability required on sync root'
      );
    }
  } else if (
    rootAccess.accessMode !== 'full' ||
    !can(rootAccess.capabilities, 'folder.list') ||
    !can(rootAccess.capabilities, 'item.download')
  ) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'Forbidden: folder.list and item.download capabilities required on sync root'
    );
  }
}

async function assertSyncSessionFreshInTx(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId'>,
  session: { expires_at: Date; authz_epoch: string },
  asOf: Date
): Promise<void> {
  if (session.expires_at.getTime() <= asOf.getTime()) {
    throw new OltpDomainError('UPLOAD_SESSION_EXPIRED', 409, 'Upload session has expired');
  }
  const liveEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id, { asOf });
  if (liveEpoch !== session.authz_epoch) {
    throw new OltpDomainError('AUTHZ_EPOCH_STALE', 409, 'Authorization generation changed');
  }
}

export async function initSyncUpload(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  input: InitSyncUploadInput,
  boss?: PgBoss
): Promise<InitSyncUploadResult> {
  const user = await ensureActiveUser(tx, caller);
  // Authorize access on the sync root BEFORE validating request fields/path depth so
  // unauthorized callers cannot probe path/depth constraints via 400 responses.
  const preLockNow = await readDbClockTimestampInTx(tx);
  const preRootAccess = await resolveTargetAccess(tx, user, 'folder', input.folderId, {
    asOf: preLockNow,
  });
  assertSyncRootAccess(user, preRootAccess);
  const parsedPath = validateSyncRelativePath(input.relativePath);
  if (user.apiToken && !user.apiToken.includeSubfolders && parsedPath.dirSegments.length > 0) {
    throw new OltpDomainError(
      'TOKEN_FOLDER_OUT_OF_SCOPE',
      403,
      'API token does not allow subfolder access'
    );
  }
  const expectedSha256 = input.expectedSha256.trim().toLowerCase();
  if (!SHA256_LOWER_RE.test(expectedSha256)) {
    throw new OltpDomainError('INVALID_SHA256', 400, 'expectedSha256 must be 64 lowercase hex chars');
  }
  if (
    !Number.isSafeInteger(input.totalSizeBytes) ||
    input.totalSizeBytes < 0 ||
    input.totalSizeBytes > MAX_SYNC_FILE_BYTES
  ) {
    throw new OltpDomainError(
      'INVALID_FILE_SIZE',
      400,
      `totalSizeBytes must be 0..${MAX_SYNC_FILE_BYTES}`
    );
  }
  if (
    !Number.isSafeInteger(input.chunkSizeBytes) ||
    input.chunkSizeBytes < MIN_SYNC_CHUNK_BYTES ||
    input.chunkSizeBytes > MAX_SYNC_CHUNK_BYTES
  ) {
    throw new OltpDomainError(
      'INVALID_CHUNK_SIZE',
      400,
      `chunkSizeBytes must be ${MIN_SYNC_CHUNK_BYTES}..${MAX_SYNC_CHUNK_BYTES}`
    );
  }
  const requiredChunkCount = Math.max(1, Math.ceil(input.totalSizeBytes / input.chunkSizeBytes));
  if (
    !Number.isSafeInteger(input.chunkCount) ||
    input.chunkCount !== requiredChunkCount ||
    input.chunkCount > MAX_SYNC_CHUNKS
  ) {
    throw new OltpDomainError(
      'INVALID_CHUNK_COUNT',
      400,
      `chunkCount must equal ${requiredChunkCount} (max ${MAX_SYNC_CHUNKS})`
    );
  }
  let expectedVersion: string | null = null;
  if (input.expectedVersion !== undefined && input.expectedVersion !== null) {
    if (!/^[1-9][0-9]*$/.test(String(input.expectedVersion))) {
      throw new OltpDomainError('INVALID_VERSION', 400, 'expectedVersion must be a positive integer');
    }
    expectedVersion = String(input.expectedVersion);
  }
  let expectedFileId: string | null = null;
  if (input.expectedFileId !== undefined && input.expectedFileId !== null) {
    const trimmed = String(input.expectedFileId).trim();
    if (trimmed.length === 0 || trimmed.length > 128 || CONTROL_CHAR_RE.test(trimmed)) {
      throw new OltpDomainError('INVALID_FILE_ID', 400, 'expectedFileId must be 1..128 printable chars');
    }
    expectedFileId = trimmed;
  }

  // Serialize hierarchy/policy reads with concurrent subtree moves (M-8).
  await lockTenantFolderHierarchy(tx, user.tenantId);
  let postLockNow = await readDbClockTimestampInTx(tx);
  const refreshedRootAccess = await resolveTargetAccess(tx, user, 'folder', input.folderId, {
    asOf: postLockNow,
  });
  assertSyncRootAccess(user, refreshedRootAccess);

  // Pre-evaluate ancestor folder classification policy on the deepest existing prefix folder
  // BEFORE creating any intermediate subfolders (M-3).
  const preRequestedClassification: ClassificationLabel | null = input.classification ?? null;
  let preTargetFolderId = input.folderId;
  for (const seg of parsedPath.dirSegments) {
    const existingPreSub = await tx
      .selectFrom('folders')
      .select(['id', 'name'])
      .where('tenant_id', '=', user.tenantId)
      .where('parent_id', '=', preTargetFolderId)
      .where(sql<boolean>`lower(name) = lower(${seg})`)
      .where('deleted_at', 'is', null)
      .executeTakeFirst();
    if (!existingPreSub || existingPreSub.name !== seg) {
      break;
    }
    preTargetFolderId = existingPreSub.id;
  }
  const prePolicyRes = await resolveEffectiveFolderAiPolicyInTx(
    tx,
    user.tenantId,
    preTargetFolderId
  );
  if (!prePolicyRes.ok) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder or ancestor is deleted');
  }
  if (preTargetFolderId !== input.folderId || parsedPath.dirSegments.length === 0) {
    const existingPreFile = await tx
      .selectFrom('files')
      .select(['id', 'classification'])
      .where('tenant_id', '=', user.tenantId)
      .where('folder_id', '=', preTargetFolderId)
      .where('name', '=', parsedPath.fileName)
      .where('deleted_at', 'is', null)
      .where('upload_state', '=', 'active')
      .orderBy('id', 'asc')
      .executeTakeFirst();
    if (!existingPreFile) {
      const preEval = evaluateUploadClassificationPolicy({
        effectivePolicy: prePolicyRes.effectivePolicy,
        existingFileClassification: null,
        requestedClassification: preRequestedClassification,
      });
      if (!preEval.ok) {
        throw new UploadClassificationRejectedError({
          code: preEval.code,
          status: preEval.status,
          message: preEval.message,
          policyVersion: preEval.policyVersion,
          decisionReason: preEval.decisionReason,
          folderId: preTargetFolderId,
        });
      }
    }
  } else {
    // New intermediate subfolders monotonically inherit ancestor policies and cannot hold an existing file.
    const preEval = evaluateUploadClassificationPolicy({
      effectivePolicy: prePolicyRes.effectivePolicy,
      existingFileClassification: null,
      requestedClassification: preRequestedClassification,
    });
    if (!preEval.ok) {
      throw new UploadClassificationRejectedError({
        code: preEval.code,
        status: preEval.status,
        message: preEval.message,
        policyVersion: preEval.policyVersion,
        decisionReason: preEval.decisionReason,
        folderId: preTargetFolderId,
      });
    }
  }

  // Traverse or create intermediate subfolders under rootFolderId using the DB's
  // case-folding uniqueness contract (`uq_folders_active_name` on `lower(name)`).
  let targetFolderId = input.folderId;
  for (const seg of parsedPath.dirSegments) {
    const existingSub = await tx
      .selectFrom('folders')
      .select(['id', 'name'])
      .where('tenant_id', '=', user.tenantId)
      .where('parent_id', '=', targetFolderId)
      .where(sql<boolean>`lower(name) = lower(${seg})`)
      .where('deleted_at', 'is', null)
      .executeTakeFirst();
    if (existingSub) {
      if (existingSub.name !== seg) {
        const parentAccess = await resolveTargetAccess(tx, user, 'folder', targetFolderId, {
          asOf: postLockNow,
        });
        const requireDownload = !user.apiToken;
        if (
          !parentAccess ||
          !parentAccess.exists ||
          parentAccess.deletedAt !== null ||
          parentAccess.accessMode !== 'full' ||
          (!can(parentAccess.capabilities, 'item.upload_new') &&
            !(user.apiToken && can(parentAccess.capabilities, 'item.upload_version'))) ||
          (requireDownload && !can(parentAccess.capabilities, 'item.download'))
        ) {
          throw new OltpDomainError(
            'FORBIDDEN',
            403,
            requireDownload
              ? 'Forbidden: item.upload_new and item.download capabilities required for sync'
              : 'Forbidden: upload capability required for sync'
          );
        }
        throw new OltpDomainError(
          'NAME_CONFLICT',
          409,
          'Folder case conflict: a folder with the same case-insensitive name already exists'
        );
      }
      targetFolderId = existingSub.id;
    } else {
      await tx
        .selectFrom('folders')
        .select('id')
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', targetFolderId)
        .forUpdate()
        .executeTakeFirst();
      postLockNow = await readDbClockTimestampInTx(tx);
      const parentAccess = await resolveTargetAccess(tx, user, 'folder', targetFolderId, {
        asOf: postLockNow,
      });
      const requireDownload = !user.apiToken;
      if (
        !parentAccess ||
        !parentAccess.exists ||
        parentAccess.deletedAt !== null ||
        parentAccess.accessMode !== 'full' ||
        !can(parentAccess.capabilities, 'folder.create') ||
        (requireDownload && !can(parentAccess.capabilities, 'item.download'))
      ) {
        throw new OltpDomainError(
          'FORBIDDEN',
          403,
          requireDownload
            ? 'Forbidden: folder.create and item.download capabilities required to create subfolder'
            : 'Forbidden: folder.create capability required to create subfolder'
        );
      }
      const created = await createFolder(
        tx,
        {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: input.actorIp,
          parentId: targetFolderId,
          name: seg,
          correlationId: input.correlationId,
          auditCapacityPolicy: input.auditCapacityPolicy,
        },
        boss
      );
      targetFolderId = created.folderId;
    }
  }

  const matchingFiles = await tx
    .selectFrom('files')
    .select(['id', 'version', 'classification', 'mime_type'])
    .where('tenant_id', '=', user.tenantId)
    .where('folder_id', '=', targetFolderId)
    .where('name', '=', parsedPath.fileName)
    .where('deleted_at', 'is', null)
    .where('upload_state', '=', 'active')
    .orderBy('id', 'asc')
    .execute();
  const existingFile =
    (expectedFileId !== null
      ? matchingFiles.find((f) => f.id === expectedFileId)
      : undefined) ?? matchingFiles[0];

  const requiredInitFolderCap = existingFile ? 'item.upload_version' : 'item.upload_new';
  if (user.apiToken) {
    const requiredScope = existingFile ? 'files:version:create' : 'files:create';
    const liveToken = await verifyApiTokenLiveInTx(tx, {
      tenantId: user.tenantId,
      tokenId: user.apiToken.id,
      userId: user.id,
      requiredScope,
      folderId: targetFolderId,
    });
    if (!liveToken.ok) {
      throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
    }
  }
  // Lock target folder with FOR KEY SHARE (matching the FK lock taken by
  // INSERT INTO sync_upload_sessions) BEFORE capturing postLockNow and running
  // final authorization checks so FK lock waits cannot outlive expiry (`R9-P2-02`).
  await sql`
    SELECT id
      FROM folders
     WHERE tenant_id = ${user.tenantId}
       AND id = ${targetFolderId}
     FOR KEY SHARE
  `.execute(tx);
  postLockNow = await readDbClockTimestampInTx(tx);
  if (targetFolderId !== input.folderId) {
    const finalRootAccess = await resolveTargetAccess(tx, user, 'folder', input.folderId, {
      asOf: postLockNow,
    });
    assertSyncRootAccess(user, finalRootAccess);
  }
  const targetAccess = await resolveTargetAccess(tx, user, 'folder', targetFolderId, {
    asOf: postLockNow,
  });
  const requireDownloadOnInit = !user.apiToken;
  if (
    !targetAccess ||
    !targetAccess.exists ||
    targetAccess.deletedAt !== null ||
    targetAccess.accessMode !== 'full' ||
    !can(targetAccess.capabilities, requiredInitFolderCap) ||
    (requireDownloadOnInit && !can(targetAccess.capabilities, 'item.download'))
  ) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      requireDownloadOnInit
        ? `Forbidden: ${requiredInitFolderCap} and item.download capabilities required for sync`
        : `Forbidden: ${requiredInitFolderCap} capability required for sync`
    );
  }

  if (existingFile) {
    if (await isFileQuarantinedInTx(tx, user.tenantId, existingFile.id)) {
      throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined and cannot be modified');
    }
    await assertNotNativeNoteTargetInTx(tx, user.tenantId, existingFile.id, existingFile.mime_type);
    const fileAccess = await resolveTargetAccess(tx, user, 'file', existingFile.id, {
      asOf: postLockNow,
    });
    if (
      !fileAccess ||
      !fileAccess.exists ||
      fileAccess.accessMode !== 'full' ||
      !can(fileAccess.capabilities, 'item.upload_version')
    ) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_version capability required on file');
    }

    if (expectedFileId !== null && expectedVersion === null) {
      throw new OltpDomainError(
        'EXPECTED_VERSION_REQUIRED',
        400,
        'expectedVersion is required when expectedFileId is specified'
      );
    }
    if (expectedVersion !== null && expectedFileId === null) {
      throw new OltpDomainError(
        'EXPECTED_VERSION_REQUIRED',
        400,
        'expectedFileId is required when expectedVersion is specified'
      );
    }

    const existingObj = await tx
      .selectFrom('file_objects')
      .select(['content_sha256'])
      .where('tenant_id', '=', user.tenantId)
      .where('file_id', '=', existingFile.id)
      .where('file_version', '=', String(existingFile.version))
      .executeTakeFirst();

    if (
      expectedVersion === null ||
      expectedFileId === null ||
      String(existingFile.version) !== expectedVersion ||
      existingFile.id !== expectedFileId
    ) {
      return {
        status: 'conflict',
        fileId: existingFile.id,
        currentVersion: String(existingFile.version),
        currentSha256: existingObj?.content_sha256?.toLowerCase() ?? null,
      };
    }
    if (existingObj && existingObj.content_sha256.toLowerCase() === expectedSha256) {
      return {
        status: 'already_synced',
        fileId: existingFile.id,
        version: String(existingFile.version),
        sha256: expectedSha256,
      };
    }
  } else if (expectedFileId !== null && expectedVersion === null) {
    throw new OltpDomainError(
      'EXPECTED_VERSION_REQUIRED',
      400,
      'expectedVersion is required when expectedFileId is specified'
    );
  } else if (expectedVersion !== null && expectedFileId === null) {
    throw new OltpDomainError(
      'EXPECTED_VERSION_REQUIRED',
      400,
      'expectedFileId is required when expectedVersion is specified'
    );
  } else if (expectedVersion !== null || expectedFileId !== null) {
    // Caller expected to update an existing file/version that no longer exists at this path.
    throw new OltpDomainError('FILE_VERSION_MISMATCH', 409, 'Target file no longer exists at expected version');
  }

  const requestedClassification: ClassificationLabel | null = input.classification ?? null;
  const targetPolicyRes = await resolveEffectiveFolderAiPolicyInTx(
    tx,
    user.tenantId,
    targetFolderId
  );
  if (!targetPolicyRes.ok) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder or ancestor is deleted');
  }
  const initClassificationEval = evaluateUploadClassificationPolicy({
    effectivePolicy: targetPolicyRes.effectivePolicy,
    existingFileClassification: existingFile ? existingFile.classification : null,
    requestedClassification,
  });
  if (!initClassificationEval.ok) {
    throw new UploadClassificationRejectedError({
      code: initClassificationEval.code,
      status: initClassificationEval.status,
      message: initClassificationEval.message,
      policyVersion: initClassificationEval.policyVersion,
      decisionReason: initClassificationEval.decisionReason,
      folderId: targetFolderId,
    });
  }

  await assertAuditCapacityAvailable(tx, user.tenantId, input.auditCapacityPolicy, 'retraced');

  const authzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id, {
    asOf: postLockNow,
  });
  const sessionId = crypto.randomUUID();
  const expiresAt = new Date(postLockNow.getTime() + SYNC_SESSION_TTL_MS);
  const mimeType =
    input.mimeType && input.mimeType.trim().length > 0 && input.mimeType.length <= 128
      ? input.mimeType.trim()
      : 'application/octet-stream';
  if (mimeType === FILES_NOTE_MIME_TYPE) {
    throw new OltpDomainError(
      'NOTE_BINARY_SYNC_UNSUPPORTED',
      409,
      'Native note MIME type cannot be uploaded via binary sync'
    );
  }

  await tx
    .insertInto('sync_upload_sessions')
    .values({
      id: sessionId,
      tenant_id: user.tenantId,
      actor_id: user.id,
      folder_id: targetFolderId,
      file_id: existingFile?.id ?? null,
      file_name: parsedPath.fileName,
      relative_path: parsedPath.normalized,
      mime_type: mimeType,
      expected_version: expectedVersion,
      expected_sha256: expectedSha256,
      expected_sha256_required: true,
      requested_classification: requestedClassification,
      total_size_bytes: String(input.totalSizeBytes),
      chunk_size_bytes: input.chunkSizeBytes,
      chunk_count: input.chunkCount,
      uploaded_chunks_json: {},
      status: 'open',
      authz_epoch: authzEpoch,
      api_token_id: user.apiToken?.id ?? null,
      expires_at: expiresAt,
    })
    .execute();

  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId: crypto.randomUUID(),
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'sync.upload.initiated',
    targetType: existingFile ? 'file' : 'folder',
    targetId: existingFile?.id ?? targetFolderId,
    status: 'allowed',
    scopeSnapshot: {
      tenantId: user.tenantId,
      targetType: existingFile ? 'file' : 'folder',
      targetId: existingFile?.id ?? targetFolderId,
      actorId: user.id,
      capturedAt: new Date().toISOString(),
    },
    correlationId: input.correlationId ?? null,
    metadata: {
      sessionId,
      chunkCount: input.chunkCount,
      totalSizeBytes: input.totalSizeBytes,
      policyVersion: initClassificationEval.decision.policyVersion,
      classificationDecisionReason: initClassificationEval.decision.reason,
    },
  });

  return {
    status: 'open',
    sessionId,
    fileId: existingFile?.id ?? null,
    targetFolderId,
    chunkSizeBytes: input.chunkSizeBytes,
    chunkCount: input.chunkCount,
    expiresAt: expiresAt.toISOString(),
    classificationDecision: initClassificationEval.decision,
  };
}

function expectedChunkByteLength(totalSizeBytes: number, chunkSizeBytes: number, chunkIndex: number): number {
  if (totalSizeBytes === 0) return 0;
  const start = chunkIndex * chunkSizeBytes;
  return Math.max(0, Math.min(chunkSizeBytes, totalSizeBytes - start));
}

export async function uploadSyncChunk(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  store: SyncObjectStore,
  input: {
    sessionId: string;
    chunkIndex: number;
    bytes: Uint8Array;
    chunkSha256: string;
  }
): Promise<{ chunkIndex: number; sha256: string; sizeBytes: number }> {
  const user = await ensureActiveUser(tx, caller);
  // Global lock order (C-1): always lock `upload_operations` BEFORE `sync_upload_sessions`
  // to prevent AB-BA deadlocks with `upload-init` replay / `upload-complete`.
  const sessionPeek = await tx
    .selectFrom('sync_upload_sessions')
    .select(['actor_id', 'operation_id'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.sessionId)
    .executeTakeFirst();
  if (sessionPeek?.operation_id) {
    await lockUploadOperationInTx(tx, user.tenantId, sessionPeek.actor_id, sessionPeek.operation_id);
    await tx
      .selectFrom('upload_operations')
      .select('id')
      .where('tenant_id', '=', user.tenantId)
      .where('actor_id', '=', sessionPeek.actor_id)
      .where('operation_id', '=', sessionPeek.operation_id)
      .forUpdate()
      .executeTakeFirst();
  }
  const session = await tx
    .selectFrom('sync_upload_sessions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.sessionId)
    .forUpdate()
    .executeTakeFirst();
  if (!session) {
    throw new OltpDomainError('UPLOAD_SESSION_NOT_FOUND', 404, 'Sync upload session not found');
  }
  if (session.actor_id !== user.id) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another user');
  }
  if (user.apiToken && session.api_token_id !== user.apiToken.id) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another credential');
  }
  if (session.status !== 'open') {
    throw new OltpDomainError('UPLOAD_SESSION_CLOSED', 409, 'Upload session is no longer open');
  }

  // Serialize upload epoch validation and destination classification read with concurrent
  // subtree moves (`moveFolderSubtree` / `createFilesNote`) until commit.
  await lockTenantFolderHierarchy(tx, user.tenantId);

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
  const postLockNow = await readDbClockTimestampInTx(tx);
  await assertSyncSessionFreshInTx(tx, user, session, postLockNow);

  const folderAccess = await resolveTargetAccess(tx, user, 'folder', session.folder_id, {
    asOf: postLockNow,
  });
  const requiredFolderCap = session.file_id ? 'item.upload_version' : 'item.upload_new';
  const requireDownloadOnChunk = !user.apiToken;
  if (
    !folderAccess ||
    !folderAccess.exists ||
    folderAccess.deletedAt !== null ||
    folderAccess.accessMode !== 'full' ||
    !can(folderAccess.capabilities, requiredFolderCap) ||
    (requireDownloadOnChunk && !can(folderAccess.capabilities, 'item.download'))
  ) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      requireDownloadOnChunk
        ? `Forbidden: ${requiredFolderCap} and item.download capabilities revoked`
        : `Forbidden: ${requiredFolderCap} capability revoked`
    );
  }
  if (session.file_id) {
    if (await isFileQuarantinedInTx(tx, user.tenantId, session.file_id)) {
      throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined');
    }
    const fileAccess = await resolveTargetAccess(tx, user, 'file', session.file_id, {
      asOf: postLockNow,
    });
    if (
      !fileAccess ||
      !fileAccess.exists ||
      fileAccess.accessMode !== 'full' ||
      !can(fileAccess.capabilities, 'item.upload_version')
    ) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_version capability revoked on file');
    }
  }

  if (
    !Number.isSafeInteger(input.chunkIndex) ||
    input.chunkIndex < 0 ||
    input.chunkIndex >= session.chunk_count
  ) {
    throw new OltpDomainError('INVALID_CHUNK_INDEX', 400, 'Chunk index out of bounds');
  }

  const totalSize = Number(session.total_size_bytes);
  const expectedLen = expectedChunkByteLength(totalSize, session.chunk_size_bytes, input.chunkIndex);
  if (input.bytes.byteLength !== expectedLen) {
    throw new OltpDomainError(
      'CHUNK_SIZE_MISMATCH',
      422,
      `Expected ${expectedLen} bytes for chunk ${input.chunkIndex}, received ${input.bytes.byteLength}`
    );
  }

  const providedHash = input.chunkSha256.trim().toLowerCase();
  if (!SHA256_LOWER_RE.test(providedHash)) {
    throw new OltpDomainError('INVALID_SHA256', 400, 'chunkSha256 must be 64 lowercase hex chars');
  }
  const actualHash = sha256Hex(input.bytes);
  if (!sha256EqualsConstantTime(actualHash, providedHash)) {
    throw new OltpDomainError('CHUNK_HASH_MISMATCH', 422, 'Chunk SHA-256 verification failed');
  }

  const existingChunk = session.uploaded_chunks_json?.[String(input.chunkIndex)];
  if (existingChunk) {
    if (
      existingChunk.sizeBytes === input.bytes.byteLength &&
      sha256EqualsConstantTime(actualHash, existingChunk.sha256)
    ) {
      return {
        chunkIndex: input.chunkIndex,
        sha256: actualHash,
        sizeBytes: input.bytes.byteLength,
      };
    }
    throw new OltpDomainError(
      'CHUNK_CONFLICT',
      409,
      `Chunk ${input.chunkIndex} was already uploaded with different content`
    );
  }

  const sessionKey = `${user.tenantId}/${session.id}`;
  const chunkKey = await store.putChunk(sessionKey, input.chunkIndex, input.bytes);
  const updatedChunks = {
    ...(session.uploaded_chunks_json ?? {}),
    [String(input.chunkIndex)]: {
      chunkKey,
      sha256: actualHash,
      sizeBytes: input.bytes.byteLength,
    },
  };

  await tx
    .updateTable('sync_upload_sessions')
    .set({
      uploaded_chunks_json: updatedChunks,
      updated_at: new Date(),
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', session.id)
    .execute();

  return {
    chunkIndex: input.chunkIndex,
    sha256: actualHash,
    sizeBytes: input.bytes.byteLength,
  };
}

export type CommitSyncUploadResult =
  | {
      status: 'committed';
      fileId: string;
      versionId: string;
      relativePath: string;
      version: string;
      sha256: string;
      sizeBytes: number;
      classification: ClassificationLabel;
      classificationStatus: UploadClassificationStatus;
      classificationDecision: UploadClassificationDecision;
      classificationJobId: string | null;
      completedAt: string;
      seq: string;
      deduplicated: boolean;
    }
  | {
      status: 'conflict';
      fileId: string;
      currentVersion: string;
      currentSha256: string | null;
    };

export async function commitSyncUpload(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  store: SyncObjectStore,
  boss: PgBoss | undefined,
  input: {
    sessionId: string;
    actorDisplayName?: string;
    correlationId?: string;
    actorIp?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    requireDownloadCapability?: boolean;
  }
): Promise<{
  result: CommitSyncUploadResult;
  cleanupSessionKey: string | null;
  writtenObjectKey?: string;
  orphanObjectKey?: string;
  aiJobToSchedule?: AiClassifyQueuePayload | null;
}> {
  const user = await ensureActiveUser(tx, caller);
  // Global lock order (C-1): always lock `upload_operations` BEFORE `sync_upload_sessions`
  // to prevent AB-BA deadlocks with `upload-init` replay / `upload-complete`.
  const sessionPeek = await tx
    .selectFrom('sync_upload_sessions')
    .select(['actor_id', 'operation_id'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.sessionId)
    .executeTakeFirst();
  if (sessionPeek?.operation_id) {
    await lockUploadOperationInTx(tx, user.tenantId, sessionPeek.actor_id, sessionPeek.operation_id);
    await tx
      .selectFrom('upload_operations')
      .select('id')
      .where('tenant_id', '=', user.tenantId)
      .where('actor_id', '=', sessionPeek.actor_id)
      .where('operation_id', '=', sessionPeek.operation_id)
      .forUpdate()
      .executeTakeFirst();
  }
  const session = await tx
    .selectFrom('sync_upload_sessions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.sessionId)
    .forUpdate()
    .executeTakeFirst();
  if (!session) {
    throw new OltpDomainError('UPLOAD_SESSION_NOT_FOUND', 404, 'Sync upload session not found');
  }
  if (session.actor_id !== user.id) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another user');
  }
  if (user.apiToken && session.api_token_id !== user.apiToken.id) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another credential');
  }
  if (session.status !== 'open') {
    throw new OltpDomainError('UPLOAD_SESSION_CLOSED', 409, 'Upload session is no longer open');
  }

  // Serialize upload epoch validation and destination classification read with concurrent
  // subtree moves (`moveFolderSubtree` / `createFilesNote`) until commit.
  await lockTenantFolderHierarchy(tx, user.tenantId);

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
  const postLockNow = await readDbClockTimestampInTx(tx);
  await assertSyncSessionFreshInTx(tx, user, session, postLockNow);

  const folderRow = await tx
    .selectFrom('folders')
    .select(['id', 'classification', 'deleted_at'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', session.folder_id)
    .executeTakeFirst();
  if (!folderRow || folderRow.deleted_at !== null) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder no longer exists');
  }
  const folderAccess = await resolveTargetAccess(tx, user, 'folder', session.folder_id, {
    asOf: postLockNow,
  });
  if (!folderAccess || !folderAccess.exists || folderAccess.deletedAt !== null) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder no longer exists');
  }
  const requiredCommitFolderCap = session.file_id ? 'item.upload_version' : 'item.upload_new';
  const requireDownload = input.requireDownloadCapability !== false && !user.apiToken;
  if (
    folderAccess.accessMode !== 'full' ||
    !can(folderAccess.capabilities, requiredCommitFolderCap) ||
    (requireDownload && !can(folderAccess.capabilities, 'item.download'))
  ) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      requireDownload
        ? `Forbidden: ${requiredCommitFolderCap} and item.download capabilities revoked`
        : `Forbidden: ${requiredCommitFolderCap} capability revoked`
    );
  }

  const chunksMap = session.uploaded_chunks_json ?? {};
  const chunkParts: Uint8Array[] = [];
  let assembledLen = 0;
  for (let i = 0; i < session.chunk_count; i++) {
    const entry = chunksMap[String(i)];
    if (!entry) {
      throw new OltpDomainError('MISSING_CHUNK', 400, `Chunk ${i} has not been uploaded`);
    }
    const bytes = await store.getChunk(entry.chunkKey);
    if (!bytes) {
      throw new OltpDomainError('MISSING_CHUNK', 409, `Chunk ${i} storage object missing`);
    }
    if (!sha256EqualsConstantTime(sha256Hex(bytes), entry.sha256)) {
      throw new OltpDomainError('CHUNK_HASH_MISMATCH', 422, `Stored chunk ${i} failed integrity check`);
    }
    chunkParts.push(bytes);
    assembledLen += bytes.byteLength;
  }

  const totalSize = Number(session.total_size_bytes);
  if (assembledLen !== totalSize) {
    throw new OltpDomainError('FILE_SIZE_MISMATCH', 422, 'Assembled size does not match session totalSizeBytes');
  }

  const assembled = Buffer.concat(chunkParts.map((p) => Buffer.from(p.buffer, p.byteOffset, p.byteLength)), totalSize);
  const actualSha = sha256Hex(assembled);
  if (!sha256EqualsConstantTime(actualSha, session.expected_sha256)) {
    throw new OltpDomainError('FILE_HASH_MISMATCH', 422, 'Assembled file SHA-256 mismatch');
  }

  let now = postLockNow;
  const cleanupSessionKey = `${user.tenantId}/${session.id}`;

  const failLinkedOperationOnConflict = async (reason: string, eventNow: Date = now): Promise<void> => {
    if (!session.operation_id) return;
    await assertAuditCapacityAvailable(tx, user.tenantId, input.auditCapacityPolicy);
    const updated = await tx
      .updateTable('upload_operations')
      .set({
        status: 'failed',
        retryable: false,
        failure_code: 'FILE_CONFLICT',
        updated_at: eventNow,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('actor_id', '=', session.actor_id)
      .where('operation_id', '=', session.operation_id)
      .where('session_id', '=', session.id)
      .where('status', 'in', ['pending', 'verifying'])
      .returning('id')
      .executeTakeFirst();
    if (!updated) return;
    const auditOpId = `upop-${crypto.randomUUID()}`;
    const scopeSnapshot: AuditScopeSnapshot = {
      tenantId: user.tenantId,
      targetType: 'upload_operation',
      targetId: session.operation_id,
      actorId: user.id,
      capturedAt: eventNow.toISOString(),
    };
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId: auditOpId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: input.actorIp,
      action: 'upload_operation.failed',
      targetType: 'upload_operation',
      targetId: session.operation_id,
      status: 'blocked',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        uploadOperationId: session.operation_id,
        sessionId: session.id,
        failureCode: 'FILE_CONFLICT',
        retryable: false,
        reason,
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
          uploadOperationId: session.operation_id,
          failureCode: 'FILE_CONFLICT',
          retryable: false,
          reason,
          status: 'blocked',
        },
      },
      boss,
      { capacityPolicy: input.auditCapacityPolicy }
    );
  };

  // Serialize concurrent commits targeting the same (tenant, folder, file_name) path so
  // two absent-row `FOR UPDATE` lookups cannot both insert duplicate active files.
  const pathLockKey = `${user.tenantId}:${session.folder_id}:${session.file_name}`;
  await sql`SELECT pg_advisory_xact_lock(hashtextextended(${pathLockKey}, 0))`.execute(tx);

  // Re-check target file with row lock to serialize concurrent sync commits.
  let committedFileName = session.file_name;
  let currentFile = session.file_id
    ? await tx
        .selectFrom('files')
        .select(['id', 'folder_id', 'name', 'version', 'classification', 'mime_type', 'deleted_at', 'upload_state'])
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', session.file_id)
        .forUpdate()
        .executeTakeFirst()
    : await tx
        .selectFrom('files')
        .select(['id', 'folder_id', 'name', 'version', 'classification', 'mime_type', 'deleted_at', 'upload_state'])
        .where('tenant_id', '=', user.tenantId)
        .where('folder_id', '=', session.folder_id)
        .where('name', '=', session.file_name)
        .where('deleted_at', 'is', null)
        .where('upload_state', '=', 'active')
        .forUpdate()
        .executeTakeFirst();

  // M-5: On concurrent create race for `conflictPolicy === 'rename'`, allocate a
  // collision-free name (preserving extension within 255 chars) instead of failing 409.
  if (!session.file_id && currentFile && session.operation_id) {
    const linkedOp = await tx
      .selectFrom('upload_operations')
      .select(['conflict_policy'])
      .where('tenant_id', '=', user.tenantId)
      .where('actor_id', '=', session.actor_id)
      .where('operation_id', '=', session.operation_id)
      .executeTakeFirst();
    if (linkedOp?.conflict_policy === 'rename') {
      let renamed: string | null = null;
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const candidate = buildConflictRenamedFileName(session.file_name);
        const candidateLockKey = `${user.tenantId}:${session.folder_id}:${candidate}`;
        await sql`SELECT pg_advisory_xact_lock(hashtextextended(${candidateLockKey}, 0))`.execute(tx);
        const existsCandidate = await tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', user.tenantId)
          .where('folder_id', '=', session.folder_id)
          .where('name', '=', candidate)
          .where('deleted_at', 'is', null)
          .where('upload_state', '=', 'active')
          .executeTakeFirst();
        if (!existsCandidate) {
          renamed = candidate;
          break;
        }
      }
      if (renamed) {
        committedFileName = renamed;
        currentFile = undefined;
      }
    }
  }

  if (session.file_id && !currentFile) {
    throw new OltpDomainError('FILE_VERSION_MISMATCH', 409, 'Target file no longer exists');
  }
  if (currentFile && (currentFile.deleted_at !== null || currentFile.upload_state !== 'active')) {
    throw new OltpDomainError('FILE_VERSION_MISMATCH', 409, 'Target file is no longer active');
  }
  if (
    session.file_id &&
    currentFile &&
    (currentFile.folder_id !== session.folder_id || currentFile.name !== session.file_name)
  ) {
    // Target file moved/renamed away between init and commit; report conflict against any
    // replacement occupant at the path (or the moved file itself) so caller preserves edits.
    const occupant = await tx
      .selectFrom('files')
      .select(['id', 'version'])
      .where('tenant_id', '=', user.tenantId)
      .where('folder_id', '=', session.folder_id)
      .where('name', '=', session.file_name)
      .where('deleted_at', 'is', null)
      .where('upload_state', '=', 'active')
      .forUpdate()
      .executeTakeFirst();
    const conflictTarget = occupant ?? currentFile;
    const conflictNow = await readDbClockTimestampInTx(tx);
    await assertSyncSessionFreshInTx(tx, user, session, conflictNow);
    const conflictObj = await tx
      .selectFrom('file_objects')
      .select('content_sha256')
      .where('tenant_id', '=', user.tenantId)
      .where('file_id', '=', conflictTarget.id)
      .where('file_version', '=', String(conflictTarget.version))
      .executeTakeFirst();
    await tx
      .updateTable('sync_upload_sessions')
      .set({ status: 'aborted', updated_at: conflictNow })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', session.id)
      .execute();
    await failLinkedOperationOnConflict('target_moved_or_renamed', conflictNow);
    return {
      result: {
        status: 'conflict',
        fileId: conflictTarget.id,
        currentVersion: String(conflictTarget.version),
        currentSha256: conflictObj?.content_sha256?.toLowerCase() ?? null,
      },
      cleanupSessionKey,
    };
  }

  if (session.mime_type === FILES_NOTE_MIME_TYPE) {
    throw new OltpDomainError(
      'NOTE_BINARY_SYNC_UNSUPPORTED',
      409,
      'Native note MIME type cannot be committed via binary sync'
    );
  }

  // Re-capture authoritative DB timestamp AFTER acquiring path advisory lock
  // and target file `FOR UPDATE` lock so lock waits spanning an expiry boundary
  // fail closed before committing (`R7-P1-02`).
  now = await readDbClockTimestampInTx(tx);
  await assertSyncSessionFreshInTx(tx, user, session, now);

  let previousVersionId: string | null = null;
  if (currentFile) {
    if (await isFileQuarantinedInTx(tx, user.tenantId, currentFile.id)) {
      throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined');
    }
    await assertNotNativeNoteTargetInTx(tx, user.tenantId, currentFile.id, currentFile.mime_type);
    const fileAccess = await resolveTargetAccess(tx, user, 'file', currentFile.id, {
      asOf: now,
    });
    if (!fileAccess || !fileAccess.exists || fileAccess.deletedAt !== null) {
      throw new OltpDomainError('FILE_VERSION_MISMATCH', 409, 'Target file is no longer active');
    }
    if (
      fileAccess.accessMode !== 'full' ||
      !can(fileAccess.capabilities, 'item.upload_version')
    ) {
      throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_version capability revoked on file');
    }
    const currentObj = await tx
      .selectFrom('file_objects')
      .select(['content_sha256', 'version_id'])
      .where('tenant_id', '=', user.tenantId)
      .where('file_id', '=', currentFile.id)
      .where('file_version', '=', String(currentFile.version))
      .executeTakeFirst();
    previousVersionId = currentObj?.version_id ?? null;

    if (
      session.expected_version === null ||
      String(currentFile.version) !== String(session.expected_version)
    ) {
      await tx
        .updateTable('sync_upload_sessions')
        .set({ status: 'aborted', updated_at: now })
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', session.id)
        .execute();
      await failLinkedOperationOnConflict('version_conflict');
      return {
        result: {
          status: 'conflict',
          fileId: currentFile.id,
          currentVersion: String(currentFile.version),
          currentSha256: currentObj?.content_sha256?.toLowerCase() ?? null,
        },
        cleanupSessionKey,
      };
    }
  } else if (session.expected_version !== null) {
    throw new OltpDomainError('FILE_VERSION_MISMATCH', 409, 'Target file no longer exists');
  }

  // Fail closed on audit capacity BEFORE materializing the full-file object on disk.
  await assertAuditCapacityAvailable(tx, user.tenantId, input.auditCapacityPolicy);

  const fileId = currentFile?.id ?? crypto.randomUUID();
  const nextVersion = currentFile ? (BigInt(currentFile.version) + 1n).toString() : '1';
  const versionId = crypto.randomUUID();

  // Re-evaluate live folder AI policy + full ancestor floor on commit (prevents policy drift between init and commit).
  const livePolicyRes = await resolveEffectiveFolderAiPolicyInTx(
    tx,
    user.tenantId,
    session.folder_id
  );
  if (!livePolicyRes.ok) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder or ancestor is deleted');
  }
  const commitClassificationEval = evaluateUploadClassificationPolicy({
    effectivePolicy: livePolicyRes.effectivePolicy,
    existingFileClassification: currentFile ? currentFile.classification : null,
    requestedClassification: session.requested_classification ?? null,
  });
  if (!commitClassificationEval.ok) {
    throw new UploadClassificationRejectedError({
      code: commitClassificationEval.code,
      status: commitClassificationEval.status,
      message: commitClassificationEval.message,
      policyVersion: commitClassificationEval.policyVersion,
      decisionReason: commitClassificationEval.decisionReason,
      folderId: session.folder_id,
    });
  }
  const classification: ClassificationLabel = commitClassificationEval.effectiveClassification;

  // Tenant-scoped CAS: register or reuse `(tenant_id, sha256)` blob safely.
  // `newlyWrittenObjectKey` is only set if THIS call won the INSERT race and wrote the object;
  // `orphanObjectKey` is set if a concurrent upload won and our candidate key must be cleaned up.
  const cas = await registerOrReuseCasBlobInTx(tx, store, {
    tenantId: user.tenantId,
    sha256: actualSha,
    bytes: assembled,
  });
  const objectKey = cas.objectKey;

  try {
    if (currentFile) {
      const classificationElevated = classification !== currentFile.classification;
      if (classificationElevated) {
        const createdAtRow = await tx
          .selectFrom('files')
          .select('created_at')
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', fileId)
          .executeTakeFirst();
        if (createdAtRow) {
          const detached = await checkDetachedClassificationRetentionInTx(tx, user.tenantId, {
            fromClassification: currentFile.classification,
            toClassification: classification,
            createdAt: createdAtRow.created_at,
            fileId,
          });
          if (detached.blocked) {
            throw new OltpDomainError(
              'RETENTION_POLICY_ACTIVE',
              423,
              formatPurgeProtectionMessage(detached)
            );
          }
        }
      }
      await tx
        .updateTable('files')
        .set({
          mime_type: session.mime_type,
          size_bytes: String(totalSize),
          current_version_id: versionId,
          version: nextVersion,
          ...(classificationElevated ? { classification } : {}),
          updated_by: user.id,
          updated_at: now,
        })
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', fileId)
        .execute();
      if (classificationElevated && classification === 'confidential') {
        await tx
          .updateTable('tenants')
          .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: now })
          .where('id', '=', user.tenantId)
          .execute();
      }
    } else {
      await tx
        .insertInto('files')
        .values({
          id: fileId,
          tenant_id: user.tenantId,
          folder_id: session.folder_id,
          name: committedFileName,
          extension: inferExtension(committedFileName),
          mime_type: session.mime_type,
          size_bytes: String(totalSize),
          upload_state: 'active',
          classification,
          current_version_id: versionId,
          version: nextVersion,
          created_by: user.id,
          updated_by: user.id,
          deleted_at: null,
        })
        .execute();
    }

    await tx
      .insertInto('file_objects')
      .values({
        tenant_id: user.tenantId,
        file_id: fileId,
        file_version: nextVersion,
        version_id: versionId,
        mime_type: session.mime_type,
        object_key: objectKey,
        content_sha256: actualSha,
        blob_sha256: cas.blobSha256,
        size_bytes: String(totalSize),
        created_by: user.id,
        created_at: now,
      })
      .execute();

    // Anchor immutable UTC retention snapshot for this newly finalized version (Issue #4).
    // For replacement uploads, carry forward the previous version's retention deadline so
    // disabling/shortening a policy cannot drop existing protection on subsequent versions.
    if (currentFile && previousVersionId) {
      await carryForwardOrSnapshotVersionRetentionInTx(tx, {
        tenantId: user.tenantId,
        fileId,
        sourceVersionId: previousVersionId,
        targetVersionId: versionId,
        targetFileVersion: nextVersion,
        folderId: session.folder_id,
        classification,
        anchoredAt: now,
      });
    } else {
      await snapshotVersionRetentionInTx(tx, {
        tenantId: user.tenantId,
        fileId,
        versionId,
        fileVersion: nextVersion,
        folderId: session.folder_id,
        classification,
        anchoredAt: now,
      });
    }

    await lockTenantSyncFeed(tx, user.tenantId);

    const changeRow = await tx
      .insertInto('sync_changes')
      .values({
        tenant_id: user.tenantId,
        entity_type: 'file',
        entity_id: fileId,
        folder_id: session.folder_id,
        action: 'file.synced',
        payload_json: {
          version: nextVersion,
          versionId,
          sha256: actualSha,
          sizeBytes: totalSize,
        },
      })
      .returning('seq')
      .executeTakeFirstOrThrow();

    await tx
      .updateTable('sync_upload_sessions')
      .set({
        file_id: fileId,
        status: 'committed',
        updated_at: now,
      })
      .where('tenant_id', '=', user.tenantId)
      .where('id', '=', session.id)
      .execute();

    if (session.operation_id) {
      await tx
        .updateTable('upload_operations')
        .set({
          file_name: committedFileName,
          status: 'completed',
          retryable: false,
          failure_code: null,
          file_id: fileId,
          version_id: versionId,
          version_num: nextVersion,
          sha256: actualSha,
          committed_size_bytes: String(totalSize),
          classification,
          completed_at: now,
          updated_at: now,
        })
        .where('tenant_id', '=', user.tenantId)
        .where('actor_id', '=', session.actor_id)
        .where('operation_id', '=', session.operation_id)
        .execute();
    }

    const operationId = crypto.randomUUID();
    const scopeSnapshot = scopeForFile(user.tenantId, fileId, user.id, classification);
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: input.actorIp,
      action: 'sync.upload.committed',
      targetType: 'file',
      targetId: fileId,
      status: 'allowed',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        sessionId: session.id,
        ...(session.operation_id ? { uploadOperationId: session.operation_id } : {}),
        version: nextVersion,
        versionId,
        sizeBytes: totalSize,
        sha256: actualSha,
        seq: String(changeRow.seq),
        deduplicated: cas.deduplicated,
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId,
        eventType: 'sync.file.uploaded',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: user.id,
          fileId,
          ...(session.operation_id ? { uploadOperationId: session.operation_id } : {}),
          version: nextVersion,
          versionId,
          sizeBytes: totalSize,
          sha256: actualSha,
          status: 'allowed',
        },
      },
      boss,
      { capacityPolicy: input.auditCapacityPolicy }
    );

    const isNewFile = !currentFile;
    await ingestSourceActivityEvent(tx, {
      tenantId: user.tenantId,
      itemType: 'file',
      itemId: fileId,
      family: 'activity',
      eventType: isNewFile ? 'file.uploaded' : 'file.version_uploaded',
      audience: 'participants',
      actorKind: 'user',
      actorId: user.id,
      actorLabel: input.actorDisplayName?.trim() || user.email,
      summary: isNewFile
        ? `ファイル「${committedFileName}」をアップロードしました`
        : `ファイル「${committedFileName}」の新しい版 (v${nextVersion}) をアップロードしました`,
      sourceName: 'files-oltp',
      sourceEventId: operationId,
    });

    let aiJobId: string | null = null;
    let aiJobToSchedule: AiClassifyQueuePayload | null = null;
    if (commitClassificationEval.shouldEnqueueAi) {
      const enq = await enqueueAiClassificationJobInTx(
        tx,
        {
          tenantId: user.tenantId,
          fileId,
          fileVersion: nextVersion,
          versionId,
          folderId: session.folder_id,
          requestedBy: user.id,
          actorEmail: user.email,
          actorIp: input.actorIp,
          correlationId: input.correlationId,
          effectivePolicy: livePolicyRes.effectivePolicy,
          auditCapacityPolicy: input.auditCapacityPolicy,
        },
        boss
      );
      aiJobId = enq.jobId;
      aiJobToSchedule = enq.queuePayload;
    }

    return {
      result: {
        status: 'committed',
        fileId,
        versionId,
        relativePath: session.relative_path,
        version: nextVersion,
        sha256: actualSha,
        sizeBytes: totalSize,
        classification,
        classificationStatus: commitClassificationEval.classificationStatus,
        classificationDecision: commitClassificationEval.decision,
        classificationJobId: aiJobId,
        completedAt: now.toISOString(),
        seq: String(changeRow.seq),
        deduplicated: cas.deduplicated,
      },
      cleanupSessionKey,
      writtenObjectKey: cas.newlyWrittenObjectKey,
      orphanObjectKey: cas.orphanObjectKey,
      aiJobToSchedule,
    };
  } catch (err) {
    // Only delete an object newly written by this call or our losing race candidate —
    // never delete a shared existing CAS blob!
    if (cas.newlyWrittenObjectKey) {
      await store.deleteObject(cas.newlyWrittenObjectKey).catch(() => undefined);
    }
    if (cas.orphanObjectKey) {
      await store.deleteObject(cas.orphanObjectKey).catch(() => undefined);
    }
    throw err;
  }
}

export async function downloadSyncChunk(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  store: SyncObjectStore,
  input: {
    fileId: string;
    expectedVersion?: string;
    offset: number;
    length: number;
    contentInspector?: SyncContentInspector;
    correlationId?: string;
    actorIp?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    requireDownloadCapability?: boolean;
  },
  boss?: PgBoss
): Promise<{
  bytes: Uint8Array;
  totalSizeBytes: number;
  fileVersion: string;
  fileSha256: string;
  chunkSha256: string;
  mimeType: string;
}> {
  const user = await ensureActiveUser(tx, caller);
  const fileRow = await tx
    .selectFrom('files')
    .select(['id', 'folder_id', 'name', 'version', 'mime_type', 'classification', 'deleted_at', 'upload_state'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.fileId)
    .executeTakeFirst();
  if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
    throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
  }

  // Re-verify API token live under `FOR SHARE` lock held through the delivery tx
  // so concurrent `revokeApiToken`/`rotateApiToken` (`FOR UPDATE`) cannot complete
  // before bytes are authorized, read, inspected, and returned.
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
        throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
      }
      throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message);
    }
    effectiveUser = { ...user, apiToken: liveToken.token };
  }

  const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileRow.id);
  if (
    !access ||
    !access.exists ||
    access.deletedAt !== null ||
    access.uploadState !== 'active' ||
    access.accessMode !== 'full'
  ) {
    throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
  }
  if (!can(access.capabilities, 'item.download')) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.download capability required');
  }
  if (await isFileQuarantinedInTx(tx, user.tenantId, fileRow.id)) {
    throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined and cannot be synced');
  }
  if (
    input.expectedVersion !== undefined &&
    String(fileRow.version) !== String(input.expectedVersion)
  ) {
    throw new OltpDomainError('FILE_VERSION_MISMATCH', 409, 'File version changed');
  }

  const objRow = await tx
    .selectFrom('file_objects')
    .select(['object_key', 'content_sha256', 'size_bytes'])
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', fileRow.id)
    .where('file_version', '=', String(fileRow.version))
    .executeTakeFirst();
  if (!objRow) {
    throw new OltpDomainError('FILE_OBJECT_NOT_FOUND', 404, 'No stored object for file version');
  }

  const totalSizeBytes = Number(objRow.size_bytes);
  if (
    !Number.isSafeInteger(input.offset) ||
    input.offset < 0 ||
    input.offset > totalSizeBytes
  ) {
    throw new OltpDomainError('INVALID_RANGE', 400, 'Chunk offset out of bounds');
  }
  if (
    !Number.isSafeInteger(input.length) ||
    input.length < 0 ||
    input.length > MAX_SYNC_CHUNK_BYTES
  ) {
    throw new OltpDomainError(
      'INVALID_RANGE',
      400,
      `Chunk length must be 0..${MAX_SYNC_CHUNK_BYTES}`
    );
  }

  // Derive required content inspection policy identically to `delivery-repository.ts` (`SEC-10`/`SEC-12`).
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

  let bytes: Uint8Array;
  if (requiresInspection) {
    for (const rule of activeDlpRows) {
      const isBlocking = rule.action === 'block' || rule.action === 'quarantine';
      if (isBlocking && (rule.pattern.trim().length === 0 || rule.pattern.length > 120)) {
        throw new OltpDomainError(
          'UNSUPPORTED_DLP_RULE',
          422,
          'Active blocking DLP rule cannot be enforced during sync'
        );
      }
    }
    if (!input.contentInspector) {
      throw new OltpDomainError(
        'CONTENT_INSPECTION_UNAVAILABLE',
        503,
        'Required content inspection is not configured; sync delivery refused fail-closed'
      );
    }

    const inspector = input.contentInspector;
    const baseMime = (fileRow.mime_type.split(';')[0] ?? '').trim().toLowerCase();
    const delegateByObjectKey =
      Boolean(inspector.prefersObjectKey) &&
      OBJECT_KEY_EXTRACTOR_MIMES.has(baseMime) &&
      totalSizeBytes > 0;
    const bucket = getSyncInspectionBucket(store, inspector);
    const inspectionKey = buildSyncInspectionCacheKey({
      tenantId: user.tenantId,
      objectKey: objRow.object_key,
      contentSha256: objRow.content_sha256,
      totalSizeBytes,
      fileName: fileRow.name,
      mimeType: fileRow.mime_type,
      classification: fileRow.classification,
      dlpRules: activeDlpRows,
    });
    const nowMs = Date.now();
    const cached = bucket.entries.get(inspectionKey);
    let verdict: SyncInspectionVerdict;
    let inspectedFullBytes: Uint8Array | null = null;

    if (cached && cached.expiresAt > nowMs) {
      verdict = cached.verdict;
    } else {
      if (cached) {
        bucket.entries.delete(inspectionKey);
      }
      const existingInflight = bucket.inflight.get(inspectionKey);
      if (existingInflight) {
        verdict = await existingInflight;
      } else {
        const runInspection = (async (): Promise<SyncInspectionVerdict> => {
          let fullBytes: Uint8Array | undefined;
          if (!delegateByObjectKey) {
            const loaded = await store.getObjectSlice(objRow.object_key, 0, totalSizeBytes);
            if (!loaded || loaded.byteLength !== totalSizeBytes) {
              throw new OltpDomainError(
                'OBJECT_NOT_FOUND',
                404,
                'Stored object missing or truncated in sync store'
              );
            }
            if (!sha256EqualsConstantTime(sha256Hex(loaded), objRow.content_sha256)) {
              throw new OltpDomainError(
                'OBJECT_INTEGRITY_ERROR',
                500,
                'Stored object failed SHA-256 verification'
              );
            }
            fullBytes = loaded;
          }

          let result: SyncInspectionVerdict;
          try {
            result = await inspector.inspect({
              tenantId: user.tenantId,
              fileId: fileRow.id,
              fileVersion: String(fileRow.version),
              fileName: fileRow.name,
              mimeType: fileRow.mime_type,
              classification: fileRow.classification,
              objectKey: objRow.object_key,
              expectedSha256: objRow.content_sha256,
              bytes: fullBytes,
              dlpRules: activeDlpRows,
            });
          } catch (err) {
            if (err instanceof ContentInspectorObjectNotFoundError) {
              throw new OltpDomainError(
                'OBJECT_NOT_FOUND',
                404,
                'Stored object missing in object store'
              );
            }
            if (err instanceof ContentInspectorIntegrityError) {
              throw new OltpDomainError(
                'OBJECT_INTEGRITY_ERROR',
                500,
                'Stored object failed SHA-256 verification'
              );
            }
            throw new OltpDomainError(
              'CONTENT_INSPECTION_UNAVAILABLE',
              503,
              'Required content inspection failed; sync delivery refused fail-closed'
            );
          }
          if (delegateByObjectKey && result.allowed && !result.inspectedObjectEtag) {
            throw new OltpDomainError(
              'CONTENT_INSPECTION_UNAVAILABLE',
              503,
              'Content inspection did not return an object ETag required for safe range delivery'
            );
          }
          if (fullBytes) {
            inspectedFullBytes = fullBytes;
          }
          if (bucket.entries.size >= SYNC_INSPECTION_CACHE_MAX_ENTRIES) {
            const oldestKey = bucket.entries.keys().next().value;
            if (oldestKey !== undefined) {
              bucket.entries.delete(oldestKey);
            }
          }
          bucket.entries.set(inspectionKey, {
            verdict: result,
            expiresAt: Date.now() + SYNC_INSPECTION_CACHE_TTL_MS,
          });
          return result;
        })();

        bucket.inflight.set(inspectionKey, runInspection);
        try {
          verdict = await runInspection;
        } finally {
          if (bucket.inflight.get(inspectionKey) === runInspection) {
            bucket.inflight.delete(inspectionKey);
          }
        }
      }
    }

    if (!verdict.allowed) {
      throw new OltpDomainError(
        verdict.code ?? 'DLP_BLOCKED',
        403,
        verdict.message ?? 'File blocked by required content inspection policy'
      );
    }

    const expectedSliceLen = Math.min(input.length, totalSizeBytes - input.offset);
    if (inspectedFullBytes !== null) {
      const full: Uint8Array = inspectedFullBytes;
      bytes = full.subarray(input.offset, input.offset + expectedSliceLen);
    } else {
      if (delegateByObjectKey && !verdict.inspectedObjectEtag) {
        bucket.entries.delete(inspectionKey);
        throw new OltpDomainError(
          'CONTENT_INSPECTION_UNAVAILABLE',
          503,
          'Missing inspected object ETag binding; refusing unverified range delivery'
        );
      }
      let slice: Uint8Array | null;
      try {
        slice = await store.getObjectSlice(
          objRow.object_key,
          input.offset,
          input.length,
          delegateByObjectKey ? { ifMatchEtag: verdict.inspectedObjectEtag } : undefined
        );
      } catch (err) {
        if (err instanceof ObjectStorePreconditionError) {
          bucket.entries.delete(inspectionKey);
          throw new OltpDomainError(
            'OBJECT_VERSION_CHANGED',
            409,
            'Stored object changed after inspection; retry sync download'
          );
        }
        throw err;
      }
      if (!slice || slice.byteLength !== expectedSliceLen) {
        throw new OltpDomainError(
          'OBJECT_NOT_FOUND',
          404,
          'Stored object missing or truncated in sync store'
        );
      }
      bytes = slice;
    }
  } else {
    const expectedSliceLen = Math.min(input.length, totalSizeBytes - input.offset);
    const slice = await store.getObjectSlice(objRow.object_key, input.offset, input.length);
    if (!slice || slice.byteLength !== expectedSliceLen) {
      throw new OltpDomainError(
        'OBJECT_NOT_FOUND',
        404,
        'Stored object missing or truncated in sync store'
      );
    }
    bytes = slice;
  }

  // Always enforce the tenant's audit backlog capacity policy before exposing sync bytes,
  // even when chunk-level audit emission is deduplicated within the short window below.
  await assertAuditCapacityAvailable(tx, user.tenantId, input.auditCapacityPolicy, 'retraced');

  const fileVersion = String(fileRow.version);
  const auditDedupKey = `sync-dl-audit:${user.tenantId}:${user.id}:${fileRow.id}:${fileVersion}`;
  await sql`SELECT pg_advisory_xact_lock(hashtextextended(${auditDedupKey}, 0))`.execute(tx);
  const existingAudit = await sql<{ id: string }>`
    SELECT id
    FROM audit_logs
    WHERE tenant_id = ${user.tenantId}
      AND actor_id = ${user.id}
      AND action = 'sync.download.allowed'
      AND target_type = 'file'
      AND target_id = ${fileRow.id}
      AND metadata_json->>'fileVersion' = ${fileVersion}
      AND created_at >= now() - interval '60 seconds'
    LIMIT 1
  `.execute(tx);
  if (existingAudit.rows.length === 0) {
    const operationId = crypto.randomUUID();
    const scopeSnapshot = scopeForFile(
      user.tenantId,
      fileRow.id,
      user.id,
      fileRow.classification
    );
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: input.actorIp,
      action: 'sync.download.allowed',
      targetType: 'file',
      targetId: fileRow.id,
      status: 'allowed',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        fileVersion,
        totalSizeBytes,
        offset: input.offset,
        length: bytes.byteLength,
        sha256: objRow.content_sha256.toLowerCase(),
        inspectionRequired: requiresInspection,
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId,
        eventType: 'sync.file.downloaded',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: user.id,
          fileId: fileRow.id,
          fileVersion,
          totalSizeBytes,
          status: 'allowed',
          stage: 'sync_download',
        },
      },
      boss,
      { capacityPolicy: input.auditCapacityPolicy }
    );
  }

  return {
    bytes,
    totalSizeBytes,
    fileVersion,
    fileSha256: objRow.content_sha256.toLowerCase(),
    chunkSha256: sha256Hex(bytes),
    mimeType: fileRow.mime_type,
  };
}

export async function rebindSyncUploadSessionInTx(
  tx: Transaction<OltpDatabase>,
  params: {
    tenantId: string;
    sessionId: string;
    apiTokenId: string | null;
    authzEpoch: string;
    updatedAt: Date;
    actorId?: string;
    operationId?: string;
    requireOpen?: boolean;
    onlyIfTokenDistinct?: boolean;
  }
): Promise<void> {
  let query = tx
    .updateTable('sync_upload_sessions')
    .set({
      api_token_id: params.apiTokenId,
      authz_epoch: params.authzEpoch,
      updated_at: params.updatedAt,
    })
    .where('tenant_id', '=', params.tenantId)
    .where('id', '=', params.sessionId);

  if (params.actorId !== undefined) {
    query = query.where('actor_id', '=', params.actorId);
  }
  if (params.operationId !== undefined) {
    query = query.where('operation_id', '=', params.operationId);
  }
  if (params.requireOpen) {
    query = query.where('status', '=', 'open');
  }
  if (params.onlyIfTokenDistinct) {
    query = query.where(sql<boolean>`api_token_id IS DISTINCT FROM ${params.apiTokenId}`);
  }

  await query.execute();
}
