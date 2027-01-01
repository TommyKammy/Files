import crypto from 'node:crypto';
import type { PgBoss } from 'pg-boss';
import { sql, type Kysely, type Transaction } from 'kysely';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import {
  can,
  type Capability,
  type ClassificationLabel,
  type ResourceRole,
} from '../domain/capabilities.js';
import { buildCasBlobObjectKey } from '../domain/cas.js';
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
import {
  defaultDeliveryIoLimiter,
  type DeliveryIoLimiter,
} from '../security/delivery-io-limiter.js';
import { ingestSourceActivityEvent } from './timeline-repository.js';
import {
  cleanupPrewrittenOrphanObject,
  enqueueSessionChunksForDeletionInTx,
  markPrewriteBlobDeletionPendingInTx,
  registerOrReusePrewrittenCasBlobInTx,
  releasePrewriteBlobDeletionInTx,
  reservePrewriteBlobDeletionInTx,
  verifyPrewriteOrphanAfterAmbiguousCommit,
} from './cas-repository.js';
import { verifyApiTokenLiveInTx } from './api-token-repository.js';
import {
  cleanupExpiredUploadOperations,
  loadLiveUserAndEpochInTx,
  lockUploadOperationInTx,
  markUploadOperationFailedInTx,
  projectUploadOperationDto,
  type UploadOperationDto,
  type UploadOperationRow,
} from './upload-operation-repository.js';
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

export function buildDlpPolicyFingerprint(
  dlpRules: ReadonlyArray<{ id: string; name: string; pattern: string; action: string }>
): string {
  const canonicalRules = [...dlpRules]
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((r) => [r.id, r.name, r.pattern, r.action]);
  return crypto.createHash('sha256').update(JSON.stringify(canonicalRules)).digest('hex');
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
  now?: Date,
  options?: { boss?: PgBoss; outChunkKeys?: string[] }
): Promise<string[]> {
  const safeLimit = Math.min(Math.max(Math.floor(limit), 1), 128);
  const effectiveNow = now ?? (await readDbClockTimestampInTx(tx));
  const expiredRows = await tx
    .selectFrom('sync_upload_sessions')
    .select(['id', 'uploaded_chunks_json'])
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

  const expiredChunks = expiredRows.flatMap((r) => Object.values(r.uploaded_chunks_json ?? {}));
  if (expiredChunks.length > 0) {
    const queued = await enqueueSessionChunksForDeletionInTx(
      tx,
      { tenantId, chunks: expiredChunks },
      options?.boss
    );
    if (options?.outChunkKeys) {
      for (const key of queued) {
        options.outChunkKeys.push(key);
      }
    }
  }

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

async function lockAndVerifyChunkSessionInTx(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    sessionId: string;
    chunkIndex: number;
    bytes: Uint8Array;
    chunkSha256: string;
  },
  opts: { forUpdate: boolean }
): Promise<{
  user: OltpAuthUser;
  session: {
    id: string;
    uploaded_chunks_json: Record<string, { chunkKey: string; sha256: string; sizeBytes: number }> | null;
  };
  actualHash: string;
  existingChunk: { chunkKey: string; sha256: string; sizeBytes: number } | undefined;
}> {
  const user = await ensureActiveUser(tx, caller);
  // Global lock order (C-1): always lock `upload_operations` BEFORE `sync_upload_sessions`
  // to prevent AB-BA deadlocks with `upload-init` replay / `upload-complete`.
  if (opts.forUpdate) {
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
  }
  const sessionQuery = tx
    .selectFrom('sync_upload_sessions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.sessionId);
  const session = await (opts.forUpdate ? sessionQuery.forUpdate() : sessionQuery).executeTakeFirst();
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
  if (opts.forUpdate) {
    await lockTenantFolderHierarchy(tx, user.tenantId);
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
      return { user, session, actualHash, existingChunk };
    }
    throw new OltpDomainError(
      'CHUNK_CONFLICT',
      409,
      `Chunk ${input.chunkIndex} was already uploaded with different content`
    );
  }

  return { user, session, actualHash, existingChunk: undefined };
}

/**
 * Three-phase outside-transaction chunk upload (`C-07a` / Issue #44):
 * - Phase 1 (short TX): validate session, authz, freshness, chunk bounds & SHA-256.
 * - Phase 2 (NO TX): write chunk to an attempt-scoped object-store prefix.
 * - Phase 3 (short TX): re-lock, re-verify session/authz/epoch/idempotency, persist chunk key.
 */
export async function uploadSyncChunk(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  store: SyncObjectStore,
  input: {
    sessionId: string;
    chunkIndex: number;
    bytes: Uint8Array;
    chunkSha256: string;
  },
  boss?: PgBoss
): Promise<{ chunkIndex: number; sha256: string; sizeBytes: number }> {
  // Phase 1: short read/validation tx + durable chunk pre-write lease (zero store I/O).
  const pre = await withTenantTransaction(db, caller.tenantId, async (tx) => {
    const checked = await lockAndVerifyChunkSessionInTx(tx, caller, input, { forUpdate: false });
    if (checked.existingChunk) {
      return {
        ...checked,
        attemptSessionKey: null as string | null,
        expectedChunkKey: null as string | null,
        leaseToken: null as string | null,
      };
    }
    const attemptSessionKey = `${checked.user.tenantId}/${checked.session.id}/c-${input.chunkIndex}-${crypto.randomUUID()}`;
    const expectedChunkKey = `_chunks/${attemptSessionKey}/${input.chunkIndex}.part`;
    const leaseToken = crypto.randomUUID();
    await reservePrewriteBlobDeletionInTx(
      tx,
      {
        tenantId: checked.user.tenantId,
        storeKind: 'sync',
        sha256: checked.actualHash,
        objectKey: expectedChunkKey,
        sizeBytes: input.bytes.byteLength,
        leaseToken,
      },
      boss
    );
    return {
      ...checked,
      attemptSessionKey,
      expectedChunkKey,
      leaseToken,
    };
  });
  if (pre.existingChunk || !pre.attemptSessionKey || !pre.expectedChunkKey || !pre.leaseToken) {
    return {
      chunkIndex: input.chunkIndex,
      sha256: pre.actualHash,
      sizeBytes: input.bytes.byteLength,
    };
  }
  const { attemptSessionKey, expectedChunkKey, leaseToken } = pre;

  // Phase 2: write chunk strictly OUTSIDE any DB transaction to an attempt-scoped key.
  let chunkKey: string;
  try {
    chunkKey = await store.putChunk(attemptSessionKey, input.chunkIndex, input.bytes);
  } catch (err) {
    await store.deleteSessionChunks(attemptSessionKey).catch(() => undefined);
    await cleanupPrewrittenOrphanObject(db, {
      tenantId: pre.user.tenantId,
      storeKind: 'sync',
      objectKey: expectedChunkKey,
      leaseToken,
      syncStore: store,
      boss,
      keepLeasePending: true,
    });
    throw err;
  }

  // Phase 3: short commit tx re-acquiring locks, re-verifying session/authz, and releasing lease.
  let txCallbackCompleted = false;
  try {
    const committed = await withTenantTransaction(db, caller.tenantId, async (tx) => {
      const checked = await lockAndVerifyChunkSessionInTx(tx, caller, input, { forUpdate: true });
      if (checked.existingChunk) {
        await markPrewriteBlobDeletionPendingInTx(tx, {
          tenantId: checked.user.tenantId,
          objectKey: expectedChunkKey,
          leaseToken,
          storeKind: 'sync',
        });
        txCallbackCompleted = true;
        return { replay: true as const, actualHash: checked.actualHash };
      }
      const released = await releasePrewriteBlobDeletionInTx(tx, {
        tenantId: checked.user.tenantId,
        objectKey: expectedChunkKey,
        leaseToken,
      });
      if (!released) {
        throw new OltpDomainError(
          'UPLOAD_PREWRITE_EXPIRED',
          409,
          'Pre-written chunk lease expired; retry chunk upload'
        );
      }
      const updatedChunks = {
        ...(checked.session.uploaded_chunks_json ?? {}),
        [String(input.chunkIndex)]: {
          chunkKey,
          sha256: checked.actualHash,
          sizeBytes: input.bytes.byteLength,
        },
      };
      await tx
        .updateTable('sync_upload_sessions')
        .set({
          uploaded_chunks_json: updatedChunks,
          updated_at: new Date(),
        })
        .where('tenant_id', '=', checked.user.tenantId)
        .where('id', '=', checked.session.id)
        .execute();
      txCallbackCompleted = true;
      return { replay: false as const, actualHash: checked.actualHash };
    });
    if (committed.replay) {
      await cleanupPrewrittenOrphanObject(db, {
        tenantId: pre.user.tenantId,
        storeKind: 'sync',
        objectKey: expectedChunkKey,
        leaseToken,
        syncStore: store,
        boss,
      });
      await store.deleteSessionChunks(attemptSessionKey).catch(() => undefined);
    }
    return {
      chunkIndex: input.chunkIndex,
      sha256: committed.actualHash,
      sizeBytes: input.bytes.byteLength,
    };
  } catch (err) {
    let safeToDelete = !txCallbackCompleted;
    if (txCallbackCompleted) {
      // Ambiguous COMMIT (e.g. lost ack): serialize on the session row before deciding
      // whether this attempt's chunk object was adopted. Keep on any lookup error/timeout.
      try {
        safeToDelete = await withTenantTransaction(db, caller.tenantId, async (tx) => {
          await sql`SET LOCAL lock_timeout = '2000ms'`.execute(tx);
          const sessionRow = await tx
            .selectFrom('sync_upload_sessions')
            .select('uploaded_chunks_json')
            .where('tenant_id', '=', pre.user.tenantId)
            .where('id', '=', pre.session.id)
            .forUpdate()
            .executeTakeFirst();
          if (!sessionRow) {
            return true;
          }
          const persisted = sessionRow.uploaded_chunks_json?.[String(input.chunkIndex)];
          return persisted?.chunkKey !== chunkKey;
        });
      } catch {
        safeToDelete = false;
      }
    }
    if (safeToDelete) {
      await cleanupPrewrittenOrphanObject(db, {
        tenantId: pre.user.tenantId,
        storeKind: 'sync',
        objectKey: expectedChunkKey,
        leaseToken,
        syncStore: store,
        boss,
      });
      await store.deleteSessionChunks(attemptSessionKey).catch(() => undefined);
    }
    throw err;
  }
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

interface CommitPhase1Snapshot {
  user: OltpAuthUser;
  sessionId: string;
  expectedSha256: string;
  totalSize: number;
  chunkCount: number;
  chunkEntries: Array<{ index: number; chunkKey: string; sha256: string; sizeBytes: number }>;
  hasExistingBlob: boolean;
  cleanupSessionKey: string;
}

interface PrewrittenCandidate {
  objectKey: string;
  leaseToken: string;
}

export interface CommitSyncUploadOutput {
  result: CommitSyncUploadResult;
  cleanupSessionKey: string | null;
  cleanupChunkKeys?: string[];
  writtenObjectKey?: string;
  orphanObjectKey?: string;
  aiJobToSchedule?: AiClassifyQueuePayload | null;
  webSnapshot?: {
    fileRow: WebUploadFileRowSnapshot;
    fileAccess?: { effectiveRole: ResourceRole | null; capabilities: Capability[] };
    operationRow?: UploadOperationRow;
    postCommitEpoch?: string;
  };
}

/**
 * Three-phase outside-transaction upload commit (`C-07a` / Issue #44):
 * - Phase 1 (short TX): validate active user, session, authz, freshness, chunk list,
 *   audit capacity, and whether a tenant-scoped CAS blob already exists. Does NOT lock
 *   `files FOR UPDATE` so concurrent lock-waiters still serialize cleanly in Phase 3.
 * - Phase 2a (NO TX): read chunks from object store, assemble bytes, verify size & SHA-256.
 * - Phase 2b (short reserve TX + NO TX putObject): if CAS miss, reserve a crash-safe
 *   `storage_blob_deletions` processing lease and write candidate object outside TX.
 * - Phase 3 (short TX, zero store I/O): acquire global locks, re-verify session/chunks/
 *   authz/epoch/version/policy, commit DB rows + audit + outbox + timeline + release lease.
 * - Phase 4 (NO TX): delete session chunks on committed/conflict, clean up any orphan object,
 *   and schedule AI classification queue job.
 */
async function verifySyncCommitSessionAndFolderInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  session: {
    actor_id: string;
    api_token_id: string | null;
    status: string;
    folder_id: string;
    file_id: string | null;
    mime_type: string;
    authz_epoch: string;
    expires_at: Date;
  },
  opts: {
    asOf: Date;
    requireDownloadCapability?: boolean;
    skipTokenCheck?: boolean;
    skipFreshnessCheck?: boolean;
  }
): Promise<void> {
  if (session.actor_id !== user.id) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another user');
  }
  if (!opts.skipTokenCheck && user.apiToken && session.api_token_id !== user.apiToken.id) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Upload session belongs to another credential');
  }
  if (session.status !== 'open') {
    throw new OltpDomainError('UPLOAD_SESSION_CLOSED', 409, 'Upload session is no longer open');
  }
  if (!opts.skipTokenCheck && user.apiToken) {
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
  if (!opts.skipFreshnessCheck) {
    await assertSyncSessionFreshInTx(tx, user, session, opts.asOf);
  } else if (session.expires_at.getTime() <= opts.asOf.getTime()) {
    throw new OltpDomainError('UPLOAD_SESSION_EXPIRED', 409, 'Sync upload session expired');
  }

  const folderRow = await tx
    .selectFrom('folders')
    .select(['id', 'deleted_at'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', session.folder_id)
    .executeTakeFirst();
  if (!folderRow || folderRow.deleted_at !== null) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder no longer exists');
  }
  const folderAccess = await resolveTargetAccess(tx, user, 'folder', session.folder_id, {
    asOf: opts.asOf,
  });
  if (!folderAccess || !folderAccess.exists || folderAccess.deletedAt !== null) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder no longer exists');
  }
  const requiredCommitFolderCap = session.file_id ? 'item.upload_version' : 'item.upload_new';
  const requireDownload = opts.requireDownloadCapability !== false && !user.apiToken;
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
  if (session.mime_type === FILES_NOTE_MIME_TYPE) {
    throw new OltpDomainError(
      'NOTE_BINARY_SYNC_UNSUPPORTED',
      409,
      'Native note MIME type cannot be committed via binary sync'
    );
  }
}

async function verifyRebindApiTokenForOpInTx(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  rebindSpec: { folderId: string; targetFileId: string | null },
  asOf: Date
): Promise<void> {
  if (!user.apiToken) return;
  const requiredScope = rebindSpec.targetFileId ? 'files:version:create' : 'files:create';
  const liveToken = await verifyApiTokenLiveInTx(tx, {
    tenantId: user.tenantId,
    tokenId: user.apiToken.id,
    userId: user.id,
    requiredScope,
    folderId: rebindSpec.folderId,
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
  const rebindFolderAccess = await resolveTargetAccess(
    tx,
    user,
    'folder',
    rebindSpec.folderId,
    { asOf }
  );
  const requiredRebindCap = rebindSpec.targetFileId
    ? 'item.upload_version'
    : 'item.upload_new';
  if (
    !rebindFolderAccess ||
    !rebindFolderAccess.exists ||
    rebindFolderAccess.deletedAt !== null ||
    rebindFolderAccess.accessMode !== 'full' ||
    !can(rebindFolderAccess.capabilities, requiredRebindCap)
  ) {
    throw new OltpDomainError('FORBIDDEN', 403, `Forbidden: ${requiredRebindCap} required`);
  }
  if (rebindSpec.targetFileId) {
    const rebindFileAccess = await resolveTargetAccess(
      tx,
      user,
      'file',
      rebindSpec.targetFileId,
      { asOf }
    );
    if (
      !rebindFileAccess ||
      !rebindFileAccess.exists ||
      rebindFileAccess.deletedAt !== null ||
      rebindFileAccess.accessMode !== 'full' ||
      !can(rebindFileAccess.capabilities, 'item.upload_version')
    ) {
      throw new OltpDomainError(
        'FORBIDDEN',
        403,
        'Forbidden: item.upload_version required on target file'
      );
    }
    if (await isFileQuarantinedInTx(tx, user.tenantId, rebindSpec.targetFileId)) {
      throw new OltpDomainError('FILE_QUARANTINED', 403, 'File is quarantined');
    }
  }
}

export async function commitSyncUpload(
  db: Kysely<OltpDatabase>,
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
    includeWebSnapshot?: boolean;
    rebindApiTokenForOp?: {
      operationId: string;
      folderId: string;
      targetFileId: string | null;
      onRebound?: (previousTokenId: string | null) => void;
    };
  }
): Promise<CommitSyncUploadOutput> {
  // Phase 1: short validation & snapshot tx (zero store I/O, no `files FOR UPDATE` lock).
  const snap = await withTenantTransaction(
    db,
    caller.tenantId,
    async (tx): Promise<CommitPhase1Snapshot> => {
      const user = await ensureActiveUser(tx, caller);
      const phase1Now = await readDbClockTimestampInTx(tx);
      if (input.rebindApiTokenForOp && user.apiToken) {
        await verifyRebindApiTokenForOpInTx(tx, user, input.rebindApiTokenForOp, phase1Now);
      }
      const session = await tx
        .selectFrom('sync_upload_sessions')
        .selectAll()
        .where('tenant_id', '=', user.tenantId)
        .where('id', '=', input.sessionId)
        .executeTakeFirst();
      if (!session) {
        throw new OltpDomainError('UPLOAD_SESSION_NOT_FOUND', 404, 'Sync upload session not found');
      }
      if (
        input.rebindApiTokenForOp &&
        user.apiToken &&
        session.actor_id === user.id &&
        session.operation_id === input.rebindApiTokenForOp.operationId &&
        session.api_token_id !== user.apiToken.id
      ) {
        // Record the pre-rotation token before Phase 2 so a Phase 2 validation error
        // (e.g. CHUNK_HASH_MISMATCH) still transitions the operation to failed/retryable (`R4-P2-02`).
        input.rebindApiTokenForOp.onRebound?.(session.api_token_id);
      }
      await verifySyncCommitSessionAndFolderInTx(tx, user, session, {
        asOf: phase1Now,
        requireDownloadCapability: input.requireDownloadCapability,
        skipTokenCheck: Boolean(input.rebindApiTokenForOp),
        skipFreshnessCheck: Boolean(
          input.rebindApiTokenForOp &&
            user.apiToken &&
            session.api_token_id !== user.apiToken.id
        ),
      });

      const chunksMap = session.uploaded_chunks_json ?? {};
      const chunkEntries: Array<{
        index: number;
        chunkKey: string;
        sha256: string;
        sizeBytes: number;
      }> = [];
      for (let i = 0; i < session.chunk_count; i++) {
        const entry = chunksMap[String(i)];
        if (!entry) {
          throw new OltpDomainError('MISSING_CHUNK', 400, `Chunk ${i} has not been uploaded`);
        }
        chunkEntries.push({
          index: i,
          chunkKey: entry.chunkKey,
          sha256: entry.sha256,
          sizeBytes: entry.sizeBytes,
        });
      }

      await assertAuditCapacityAvailable(tx, user.tenantId, input.auditCapacityPolicy);

      const expectedSha = session.expected_sha256.trim().toLowerCase();
      let hasExistingBlob = false;
      if (SHA256_LOWER_RE.test(expectedSha)) {
        const existingBlob = await tx
          .selectFrom('storage_blobs')
          .select('sha256')
          .where('tenant_id', '=', user.tenantId)
          .where('sha256', '=', expectedSha)
          .executeTakeFirst();
        hasExistingBlob = Boolean(existingBlob);
      }

      return {
        user,
        sessionId: session.id,
        expectedSha256: session.expected_sha256,
        totalSize: Number(session.total_size_bytes),
        chunkCount: session.chunk_count,
        chunkEntries,
        hasExistingBlob,
        cleanupSessionKey: `${user.tenantId}/${session.id}`,
      };
    }
  );

  // Phase 2a: read chunks & verify integrity strictly OUTSIDE any DB transaction.
  const chunkParts: Uint8Array[] = [];
  let assembledLen = 0;
  for (const entry of snap.chunkEntries) {
    const bytes = await store.getChunk(entry.chunkKey);
    if (!bytes) {
      throw new OltpDomainError('MISSING_CHUNK', 409, `Chunk ${entry.index} storage object missing`);
    }
    if (!sha256EqualsConstantTime(sha256Hex(bytes), entry.sha256)) {
      throw new OltpDomainError(
        'CHUNK_HASH_MISMATCH',
        422,
        `Stored chunk ${entry.index} failed integrity check`
      );
    }
    chunkParts.push(bytes);
    assembledLen += bytes.byteLength;
  }

  const totalSize = snap.totalSize;
  if (assembledLen !== totalSize) {
    throw new OltpDomainError(
      'FILE_SIZE_MISMATCH',
      422,
      'Assembled size does not match session totalSizeBytes'
    );
  }

  const assembled = Buffer.concat(
    chunkParts.map((p) => Buffer.from(p.buffer, p.byteOffset, p.byteLength)),
    totalSize
  );
  const actualSha = sha256Hex(assembled);
  if (!sha256EqualsConstantTime(actualSha, snap.expectedSha256)) {
    throw new OltpDomainError('FILE_HASH_MISMATCH', 422, 'Assembled file SHA-256 mismatch');
  }

  // Phase 2b helper: reserve crash-safe tombstone lease in short tx, then putObject OUTSIDE tx.
  const prewriteCandidateBlob = async (): Promise<PrewrittenCandidate> => {
    const objectKey = buildCasBlobObjectKey(snap.user.tenantId, actualSha, crypto.randomUUID());
    const leaseToken = crypto.randomUUID();
    await withTenantTransaction(db, snap.user.tenantId, (tx) =>
      reservePrewriteBlobDeletionInTx(
        tx,
        {
          tenantId: snap.user.tenantId,
          storeKind: 'sync',
          sha256: actualSha,
          objectKey,
          sizeBytes: totalSize,
          leaseToken,
        },
        boss
      )
    );
    try {
      await store.putObject(objectKey, assembled);
    } catch (err) {
      await cleanupPrewrittenOrphanObject(db, {
        tenantId: snap.user.tenantId,
        storeKind: 'sync',
        objectKey,
        leaseToken,
        syncStore: store,
        boss,
        keepLeasePending: true,
      });
      throw err;
    }
    return { objectKey, leaseToken };
  };

  let prewritten: PrewrittenCandidate | undefined;
  if (!snap.hasExistingBlob) {
    prewritten = await prewriteCandidateBlob();
  }

  // Phase 3: short commit TX (ZERO object-store I/O). Retries at most once if concurrent GC
  // evicted an existing CAS blob between Phase 1 and Phase 3 (`needs_prewrite`).
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let txCallbackCompleted = false;
    let phase3Out:
      | { kind: 'needs_prewrite' }
      | { kind: 'done'; output: CommitSyncUploadOutput };
    try {
      phase3Out = await withTenantTransaction(db, caller.tenantId, async (tx) => {
        const user = await ensureActiveUser(tx, caller);
        // Global lock order (C-1): always lock `upload_operations` BEFORE `sync_upload_sessions`
        // to prevent AB-BA deadlocks with `upload-init` replay / `upload-complete`.
        const sessionPeek = await tx
          .selectFrom('sync_upload_sessions')
          .select(['actor_id', 'operation_id'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', input.sessionId)
          .executeTakeFirst();
        let lockedOp: { id: string; session_id: string | null; status: string } | undefined;
        if (sessionPeek?.operation_id) {
          await lockUploadOperationInTx(
            tx,
            user.tenantId,
            sessionPeek.actor_id,
            sessionPeek.operation_id
          );
          lockedOp = await tx
            .selectFrom('upload_operations')
            .select(['id', 'session_id', 'status'])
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
        if (session.operation_id) {
          if (
            !lockedOp ||
            lockedOp.session_id !== session.id ||
            (lockedOp.status !== 'pending' && lockedOp.status !== 'verifying')
          ) {
            throw new OltpDomainError(
              'UPLOAD_SESSION_CLOSED',
              409,
              'Upload operation is no longer bound to this open session'
            );
          }
        }
        // Serialize upload epoch validation and destination classification read with concurrent
        // subtree moves (`moveFolderSubtree` / `createFilesNote`) until commit.
        await lockTenantFolderHierarchy(tx, user.tenantId);

        let tokenAlreadyChecked = false;
        if (input.rebindApiTokenForOp && user.apiToken) {
          const rebindSpec = input.rebindApiTokenForOp;
          const rebindNow = await readDbClockTimestampInTx(tx);
          await verifyRebindApiTokenForOpInTx(tx, user, rebindSpec, rebindNow);
          const rebindEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id, {
            asOf: rebindNow,
          });
          if (
            session.actor_id === user.id &&
            session.operation_id === rebindSpec.operationId &&
            session.api_token_id !== user.apiToken.id
          ) {
            rebindSpec.onRebound?.(session.api_token_id);
          }
          const rebound = await rebindSyncUploadSessionInTx(tx, {
            tenantId: user.tenantId,
            sessionId: session.id,
            apiTokenId: user.apiToken.id,
            authzEpoch: rebindEpoch,
            updatedAt: rebindNow,
            actorId: user.id,
            operationId: rebindSpec.operationId,
            requireOpen: true,
            onlyIfTokenDistinct: true,
          });
          if (rebound) {
            session.api_token_id = user.apiToken.id;
            session.authz_epoch = rebindEpoch;
          }
          tokenAlreadyChecked = true;
        }

        const postLockNow = await readDbClockTimestampInTx(tx);
        await verifySyncCommitSessionAndFolderInTx(tx, user, session, {
          asOf: postLockNow,
          requireDownloadCapability: input.requireDownloadCapability,
          skipTokenCheck: tokenAlreadyChecked,
        });

        // Ensure chunks / expected digest / size did not change between Phase 1 and Phase 3.
        const currentChunksMap = session.uploaded_chunks_json ?? {};
        const sessionUnchanged =
          session.chunk_count === snap.chunkCount &&
          Number(session.total_size_bytes) === snap.totalSize &&
          session.expected_sha256.trim().toLowerCase() ===
            snap.expectedSha256.trim().toLowerCase() &&
          snap.chunkEntries.every((expected) => {
            const actual = currentChunksMap[String(expected.index)];
            return (
              Boolean(actual) &&
              actual.chunkKey === expected.chunkKey &&
              actual.sizeBytes === expected.sizeBytes &&
              sha256EqualsConstantTime(actual.sha256, expected.sha256)
            );
          });
        if (!sessionUnchanged) {
          throw new OltpDomainError(
            'UPLOAD_SESSION_CHANGED',
            409,
            'Upload session changed during verification; retry commit'
          );
        }

        let now = postLockNow;
        const cleanupSessionKey = `${user.tenantId}/${session.id}`;

        const failLinkedOperationOnConflict = async (
          reason: string,
          eventNow: Date = now
        ): Promise<void> => {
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
              .select([
                'id',
                'folder_id',
                'name',
                'version',
                'classification',
                'mime_type',
                'deleted_at',
                'upload_state',
              ])
              .where('tenant_id', '=', user.tenantId)
              .where('id', '=', session.file_id)
              .forUpdate()
              .executeTakeFirst()
          : await tx
              .selectFrom('files')
              .select([
                'id',
                'folder_id',
                'name',
                'version',
                'classification',
                'mime_type',
                'deleted_at',
                'upload_state',
              ])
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
            for (let renameAttempt = 0; renameAttempt < 8; renameAttempt += 1) {
              const candidate = buildConflictRenamedFileName(session.file_name);
              const candidateLockKey = `${user.tenantId}:${session.folder_id}:${candidate}`;
              await sql`SELECT pg_advisory_xact_lock(hashtextextended(${candidateLockKey}, 0))`.execute(
                tx
              );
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
        if (
          currentFile &&
          (currentFile.deleted_at !== null || currentFile.upload_state !== 'active')
        ) {
          throw new OltpDomainError('FILE_VERSION_MISMATCH', 409, 'Target file is no longer active');
        }
        if (
          session.file_id &&
          currentFile &&
          (currentFile.folder_id !== session.folder_id || currentFile.name !== session.file_name)
        ) {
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
          const cleanupChunkKeys = await enqueueSessionChunksForDeletionInTx(
            tx,
            { tenantId: user.tenantId, chunks: Object.values(currentChunksMap) },
            boss
          );
          await failLinkedOperationOnConflict('target_moved_or_renamed', conflictNow);
          txCallbackCompleted = true;
          return {
            kind: 'done' as const,
            output: {
              result: {
                status: 'conflict',
                fileId: conflictTarget.id,
                currentVersion: String(conflictTarget.version),
                currentSha256: conflictObj?.content_sha256?.toLowerCase() ?? null,
              },
              cleanupSessionKey,
              cleanupChunkKeys,
            },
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
          await assertNotNativeNoteTargetInTx(
            tx,
            user.tenantId,
            currentFile.id,
            currentFile.mime_type
          );
          const fileAccess = await resolveTargetAccess(tx, user, 'file', currentFile.id, {
            asOf: now,
          });
          if (!fileAccess || !fileAccess.exists || fileAccess.deletedAt !== null) {
            throw new OltpDomainError(
              'FILE_VERSION_MISMATCH',
              409,
              'Target file is no longer active'
            );
          }
          if (
            fileAccess.accessMode !== 'full' ||
            !can(fileAccess.capabilities, 'item.upload_version')
          ) {
            throw new OltpDomainError(
              'FORBIDDEN',
              403,
              'Forbidden: item.upload_version capability revoked on file'
            );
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
            const cleanupChunkKeys = await enqueueSessionChunksForDeletionInTx(
              tx,
              { tenantId: user.tenantId, chunks: Object.values(currentChunksMap) },
              boss
            );
            await failLinkedOperationOnConflict('version_conflict');
            txCallbackCompleted = true;
            return {
              kind: 'done' as const,
              output: {
                result: {
                  status: 'conflict',
                  fileId: currentFile.id,
                  currentVersion: String(currentFile.version),
                  currentSha256: currentObj?.content_sha256?.toLowerCase() ?? null,
                },
                cleanupSessionKey,
                cleanupChunkKeys,
              },
            };
          }
        } else if (session.expected_version !== null) {
          throw new OltpDomainError('FILE_VERSION_MISMATCH', 409, 'Target file no longer exists');
        }

        // Fail closed on audit capacity BEFORE committing DB rows.
        await assertAuditCapacityAvailable(tx, user.tenantId, input.auditCapacityPolicy);

        const fileId = currentFile?.id ?? crypto.randomUUID();
        const nextVersion = currentFile ? (BigInt(currentFile.version) + 1n).toString() : '1';
        const versionId = crypto.randomUUID();

        // Re-evaluate live folder AI policy + full ancestor floor on commit.
        const livePolicyRes = await resolveEffectiveFolderAiPolicyInTx(
          tx,
          user.tenantId,
          session.folder_id
        );
        if (!livePolicyRes.ok) {
          throw new OltpDomainError(
            'FOLDER_NOT_FOUND',
            404,
            'Target folder or ancestor is deleted'
          );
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
        const classification: ClassificationLabel =
          commitClassificationEval.effectiveClassification;

        // Pure-DB tenant-scoped CAS registration/reuse (zero store I/O inside tx).
        const cas = await registerOrReusePrewrittenCasBlobInTx(tx, {
          tenantId: user.tenantId,
          sha256: actualSha,
          sizeBytes: totalSize,
          candidateObjectKey: prewritten?.objectKey,
          prewriteLeaseToken: prewritten?.leaseToken,
        });
        if (cas.status === 'needs_prewrite') {
          txCallbackCompleted = true;
          return { kind: 'needs_prewrite' as const };
        }
        const objectKey = cas.objectKey;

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
        const cleanupChunkKeys = await enqueueSessionChunksForDeletionInTx(
          tx,
          { tenantId: user.tenantId, chunks: Object.values(currentChunksMap) },
          boss
        );

        if (session.operation_id) {
          const updatedOp = await tx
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
            .where('session_id', '=', session.id)
            .where('status', 'in', ['pending', 'verifying'])
            .returning('id')
            .executeTakeFirst();
          if (!updatedOp) {
            throw new OltpDomainError(
              'UPLOAD_SESSION_CLOSED',
              409,
              'Upload operation is no longer bound to this open session'
            );
          }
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

        let webSnapshot: CommitSyncUploadOutput['webSnapshot'];
        if (input.includeWebSnapshot) {
          const snapFileRow = await tx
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
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', fileId)
            .executeTakeFirstOrThrow();
          const snapAccess = await resolveTargetAccess(tx, user, 'file', fileId, { asOf: now });
          let snapOpRow: UploadOperationRow | undefined;
          let snapEpoch: string | undefined;
          if (session.operation_id) {
            snapOpRow = (await tx
              .selectFrom('upload_operations')
              .selectAll()
              .where('tenant_id', '=', user.tenantId)
              .where('actor_id', '=', user.id)
              .where('operation_id', '=', session.operation_id)
              .executeTakeFirst()) as unknown as UploadOperationRow | undefined;
            if (snapOpRow) {
              snapEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id, { asOf: now });
            }
          }
          webSnapshot = {
            fileRow: snapFileRow,
            fileAccess: snapAccess
              ? {
                  effectiveRole: snapAccess.effectiveRole ?? 'viewer',
                  capabilities: [...snapAccess.capabilities],
                }
              : undefined,
            operationRow: snapOpRow,
            postCommitEpoch: snapEpoch,
          };
        }

        txCallbackCompleted = true;
        return {
          kind: 'done' as const,
          output: {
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
            cleanupChunkKeys,
            writtenObjectKey: cas.newlyWrittenObjectKey,
            orphanObjectKey: cas.orphanObjectKey,
            aiJobToSchedule,
            webSnapshot,
          },
        };
      });
    } catch (err) {
      if (prewritten) {
        const safeToDelete = txCallbackCompleted
          ? await verifyPrewriteOrphanAfterAmbiguousCommit(db, {
              tenantId: snap.user.tenantId,
              storeKind: 'sync',
              objectKey: prewritten.objectKey,
              leaseToken: prewritten.leaseToken,
            })
          : true;
        if (safeToDelete) {
          await cleanupPrewrittenOrphanObject(db, {
            tenantId: snap.user.tenantId,
            storeKind: 'sync',
            objectKey: prewritten.objectKey,
            leaseToken: prewritten.leaseToken,
            syncStore: store,
            boss,
          });
        }
      }
      throw err;
    }

    if (phase3Out.kind === 'needs_prewrite') {
      if (attempt === 0 && !prewritten) {
        prewritten = await prewriteCandidateBlob();
        continue;
      }
      throw new OltpDomainError(
        'UPLOAD_PREWRITE_EXPIRED',
        409,
        'Concurrent storage reclamation occurred; retry commit'
      );
    }

    // Phase 4: post-commit/conflict cleanup strictly OUTSIDE DB transactions.
    const out = phase3Out.output;
    if (out.cleanupChunkKeys && out.cleanupChunkKeys.length > 0) {
      for (const chunkKey of out.cleanupChunkKeys) {
        await cleanupPrewrittenOrphanObject(db, {
          tenantId: snap.user.tenantId,
          storeKind: 'sync',
          objectKey: chunkKey,
          syncStore: store,
          boss,
        });
      }
    }
    if (out.cleanupSessionKey) {
      await store.deleteSessionChunks(out.cleanupSessionKey).catch(() => undefined);
    }
    if (out.result.status === 'conflict' && prewritten) {
      await cleanupPrewrittenOrphanObject(db, {
        tenantId: snap.user.tenantId,
        storeKind: 'sync',
        objectKey: prewritten.objectKey,
        leaseToken: prewritten.leaseToken,
        syncStore: store,
        boss,
      });
    } else if (out.orphanObjectKey) {
      await cleanupPrewrittenOrphanObject(db, {
        tenantId: snap.user.tenantId,
        storeKind: 'sync',
        objectKey: out.orphanObjectKey,
        leaseToken:
          prewritten && prewritten.objectKey === out.orphanObjectKey
            ? prewritten.leaseToken
            : undefined,
        syncStore: store,
        boss,
      });
    }
    return out;
  }

  throw new OltpDomainError(
    'UPLOAD_PREWRITE_EXPIRED',
    409,
    'Concurrent storage reclamation occurred; retry commit'
  );
}

/**
 * Handles post-error session abort & expired-session reclamation for OLTP chunk upload.
 * Keeps DB writes and object-store cleanup out of the HTTP entry layer (`C-02b`).
 */
export async function handleSyncChunkUploadError(
  db: Kysely<OltpDatabase>,
  store: SyncObjectStore,
  user: OltpAuthUser,
  sessionId: string,
  err: OltpDomainError,
  boss?: PgBoss
): Promise<void> {
  if (err.code === 'UPLOAD_SESSION_EXPIRED') {
    const reclaimed = await withTenantTransaction(db, user.tenantId, async (tx) => {
      const chunkKeys: string[] = [];
      const sessionKeys = await cleanupExpiredSyncUploadSessions(tx, user.tenantId, 32, undefined, {
        boss,
        outChunkKeys: chunkKeys,
      });
      await cleanupExpiredUploadOperations(tx, user.tenantId);
      return { sessionKeys, chunkKeys };
    }).catch(() => ({ sessionKeys: [] as string[], chunkKeys: [] as string[] }));
    for (const chunkKey of reclaimed.chunkKeys) {
      await cleanupPrewrittenOrphanObject(db, {
        tenantId: user.tenantId,
        storeKind: 'sync',
        objectKey: chunkKey,
        syncStore: store,
        boss,
      });
    }
    for (const key of reclaimed.sessionKeys) {
      await store.deleteSessionChunks(key).catch(() => undefined);
    }
    return;
  }
  if (
    err.code === 'TOKEN_EXPIRED_OR_REVOKED' ||
    err.code === 'TOKEN_SCOPE_INSUFFICIENT' ||
    err.code === 'TOKEN_FOLDER_OUT_OF_SCOPE' ||
    err.code === 'TOKEN_INVALID_SCOPE' ||
    err.code === 'AUTHZ_EPOCH_STALE' ||
    err.code === 'FORBIDDEN'
  ) {
    const abortedResult = await withTenantTransaction(db, user.tenantId, async (tx) => {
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
      const aborted = await abortQuery
        .returning(['id', 'uploaded_chunks_json'])
        .executeTakeFirst();
      if (!aborted) return null;
      const chunkKeys = await enqueueSessionChunksForDeletionInTx(
        tx,
        {
          tenantId: user.tenantId,
          chunks: Object.values(aborted.uploaded_chunks_json ?? {}),
        },
        boss
      );
      return { sessionKey: `${user.tenantId}/${sessionId}`, chunkKeys };
    }).catch(() => null);
    if (abortedResult) {
      for (const chunkKey of abortedResult.chunkKeys) {
        await cleanupPrewrittenOrphanObject(db, {
          tenantId: user.tenantId,
          storeKind: 'sync',
          objectKey: chunkKey,
          syncStore: store,
          boss,
        });
      }
      await store.deleteSessionChunks(abortedResult.sessionKey).catch(() => undefined);
    }
  }
}

/**
 * Handles post-error session abort, classification rejection audit, and expired-session
 * reclamation for OLTP sync commit. Keeps DB/store writes out of the HTTP entry layer (`C-02b`).
 */
export async function handleSyncCommitError(
  db: Kysely<OltpDatabase>,
  store: SyncObjectStore,
  boss: PgBoss | undefined,
  input: {
    user: OltpAuthUser;
    sessionId: string;
    err: OltpDomainError;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  }
): Promise<void> {
  const { user, sessionId, err } = input;
  if (err.code === 'UPLOAD_SESSION_EXPIRED') {
    const reclaimed = await withTenantTransaction(db, user.tenantId, async (tx) => {
      const chunkKeys: string[] = [];
      const sessionKeys = await cleanupExpiredSyncUploadSessions(tx, user.tenantId, 32, undefined, {
        boss,
        outChunkKeys: chunkKeys,
      });
      await cleanupExpiredUploadOperations(tx, user.tenantId);
      return { sessionKeys, chunkKeys };
    }).catch(() => ({ sessionKeys: [] as string[], chunkKeys: [] as string[] }));
    for (const chunkKey of reclaimed.chunkKeys) {
      await cleanupPrewrittenOrphanObject(db, {
        tenantId: user.tenantId,
        storeKind: 'sync',
        objectKey: chunkKey,
        syncStore: store,
        boss,
      });
    }
    for (const key of reclaimed.sessionKeys) {
      await store.deleteSessionChunks(key).catch(() => undefined);
    }
    return;
  }
  if (
    err.code === 'CLASSIFICATION_REQUIRED' ||
    err.code === 'CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION' ||
    err.code === 'TOKEN_EXPIRED_OR_REVOKED' ||
    err.code === 'TOKEN_SCOPE_INSUFFICIENT' ||
    err.code === 'TOKEN_FOLDER_OUT_OF_SCOPE' ||
    err.code === 'TOKEN_INVALID_SCOPE' ||
    err.code === 'AUTHZ_EPOCH_STALE' ||
    err.code === 'FORBIDDEN'
  ) {
    // TX 1 (R7-P2-01 / R8-P2-01): persist classification rejection audit + outbox independently
    // so a subsequent GC enqueue failure can never roll back the 422 rejection audit, and do NOT
    // abort the session / delete chunks if audit persistence itself failed.
    if (err instanceof UploadClassificationRejectedError) {
      const auditCommitted = await withTenantTransaction(db, user.tenantId, async (tx) => {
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
          actorIp: input.actorIp,
          action: 'upload.classification_rejected',
          targetType: 'folder',
          targetId: err.folderId,
          status: 'blocked',
          scopeSnapshot: clsScope,
          correlationId: input.correlationId ?? null,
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
          { capacityPolicy: input.auditCapacityPolicy }
        );
        return true;
      }).catch(() => false);
      if (!auditCommitted) {
        return;
      }
    }
    // TX 2: atomically abort the open session, insert pending chunk tombstones, and enqueue GC.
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
      const aborted = await abortQuery
        .returning(['id', 'uploaded_chunks_json'])
        .executeTakeFirst();
      if (!aborted) return null;
      const chunkKeys = await enqueueSessionChunksForDeletionInTx(
        tx,
        {
          tenantId: user.tenantId,
          chunks: Object.values(aborted.uploaded_chunks_json ?? {}),
        },
        boss
      );
      return { sessionKey: `${user.tenantId}/${sessionId}`, chunkKeys };
    }).catch(() => null);
    if (abortedKey) {
      for (const chunkKey of abortedKey.chunkKeys) {
        await cleanupPrewrittenOrphanObject(db, {
          tenantId: user.tenantId,
          storeKind: 'sync',
          objectKey: chunkKey,
          syncStore: store,
          boss,
        });
      }
      await store.deleteSessionChunks(abortedKey.sessionKey).catch(() => undefined);
    }
  }
}

export interface WebUploadFileRowSnapshot {
  id: string;
  folder_id: string | null;
  name: string;
  extension: string | null;
  mime_type: string;
  size_bytes: string;
  version: string;
  current_version_id: string | null;
  classification: ClassificationLabel;
  upload_state: 'active' | 'pending' | 'failed';
  updated_at: Date;
}

export type CompleteWebUploadResult =
  | {
      status: 'replayed';
      fileRow: WebUploadFileRowSnapshot | null;
      fileAccess?: { effectiveRole: ResourceRole | null; capabilities: Capability[] };
      classificationStatus: string;
      classificationJobId: string | null;
      operation: UploadOperationDto;
    }
  | {
      status: 'committed';
      fileRow: WebUploadFileRowSnapshot;
      fileAccess?: { effectiveRole: ResourceRole | null; capabilities: Capability[] };
      classificationStatus: UploadClassificationStatus;
      classificationDecision: UploadClassificationDecision;
      classificationJobId: string | null;
      operation?: UploadOperationDto;
      aiJobToSchedule: AiClassifyQueuePayload | null;
    }
  | { status: 'conflict' };

async function buildCompletedUploadReplayInTx(
  tx: Transaction<OltpDatabase>,
  effectiveUser: OltpAuthUser,
  liveUser: OltpAuthUser,
  opRow: UploadOperationRow,
  sessionId: string
): Promise<Extract<CompleteWebUploadResult, { status: 'replayed' }>> {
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
  const replayNow = await readDbClockTimestampInTx(tx);
  const folderAccess = await resolveTargetAccess(tx, effectiveUser, 'folder', opRow.folder_id, {
    asOf: replayNow,
  });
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
    .where('id', '=', opRow.file_id!)
    .executeTakeFirst();
  let projectedRow: WebUploadFileRowSnapshot | null = null;
  let fileAccess: { effectiveRole: ResourceRole | null; capabilities: Capability[] } | undefined;
  if (fileRow && fileRow.deleted_at === null && fileRow.folder_id === opRow.folder_id) {
    const access = await resolveTargetAccess(tx, effectiveUser, 'file', fileRow.id, {
      asOf: replayNow,
    });
    if (access && access.exists && access.deletedAt === null && access.accessMode === 'full') {
      projectedRow = {
        id: fileRow.id,
        folder_id: fileRow.folder_id,
        name: fileRow.name,
        extension: fileRow.extension,
        mime_type: fileRow.mime_type,
        size_bytes: fileRow.size_bytes,
        version: fileRow.version,
        current_version_id: fileRow.current_version_id,
        classification: fileRow.classification,
        upload_state: fileRow.upload_state,
        updated_at: fileRow.updated_at,
      };
      fileAccess = {
        effectiveRole: access.effectiveRole ?? 'viewer',
        capabilities: [...access.capabilities],
      };
    }
  }
  const replayEpoch = await resolveAuthzEpoch(tx, effectiveUser.tenantId, effectiveUser.id, {
    asOf: replayNow,
  });
  const dto = projectUploadOperationDto(liveUser, replayEpoch, opRow);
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
    fileRow: projectedRow,
    fileAccess,
    classificationStatus: replayStatus,
    classificationJobId: replayJobId,
    operation: dto,
  };
}

/**
 * Orchestrates Web BFF `POST /api/files/upload-complete` across short transactions and
 * outside-transaction storage I/O (`C-07a` / Issue #44, `C-02b` / Issue #69).
 */
export async function completeWebUploadWithStore(
  db: Kysely<OltpDatabase>,
  syncObjectStore: SyncObjectStore,
  boss: PgBoss | undefined,
  input: {
    user: OltpAuthUser;
    displayName?: string;
    ipAddress?: string;
    correlationId?: string;
    sessionId: string;
    operationId: string | null;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  }
): Promise<CompleteWebUploadResult> {
  const { user, ipAddress, sessionId, operationId, auditCapacityPolicy } = input;
  let reboundFromTokenId: string | null | undefined = undefined;
  let resolvedOperationId: string | null = operationId;
  let resolvedSessionId = '';

  try {
    // Phase 0 (short tx): resolve linked operationId, handle completed replay, and
    // snapshot effectiveUser + effectiveSessionId.
    const initCheck = await withTenantTransaction(db, user.tenantId, async (tx) => {
      const { user: liveUser } = await loadLiveUserAndEpochInTx(tx, user.tenantId, user.id);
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
          throw new OltpDomainError('UPLOAD_OPERATION_NOT_FOUND', 404, 'Upload operation not found');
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
        return buildCompletedUploadReplayInTx(tx, effectiveUser, liveUser, opRow, sessionId);
      }

      if (opRow && effectiveUser.apiToken) {
        // Check token scope/ACL/quarantine BEFORE session mismatch checks so out-of-scope
        // tokens receive oracle-free 404 UPLOAD_OPERATION_NOT_FOUND consistently (`P2-05`).
        const phase0Now = await readDbClockTimestampInTx(tx);
        await verifyRebindApiTokenForOpInTx(
          tx,
          effectiveUser,
          { folderId: opRow.folder_id, targetFileId: opRow.target_file_id },
          phase0Now
        );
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

      return {
        status: 'proceed' as const,
        effectiveUser,
        liveUser,
        effectiveSessionId,
        opRow,
      };
    });

    if (initCheck.status === 'replayed') {
      return initCheck;
    }

    const { effectiveUser, liveUser, effectiveSessionId, opRow } = initCheck;
    let outcome: CommitSyncUploadOutput;
    try {
      outcome = await commitSyncUpload(db, effectiveUser, syncObjectStore, boss, {
        sessionId: effectiveSessionId,
        actorDisplayName: input.displayName,
        correlationId: input.correlationId,
        actorIp: ipAddress,
        auditCapacityPolicy,
        requireDownloadCapability: false,
        includeWebSnapshot: true,
        rebindApiTokenForOp:
          resolvedOperationId && opRow && effectiveUser.apiToken
            ? {
                operationId: opRow.operation_id,
                folderId: opRow.folder_id,
                targetFileId: opRow.target_file_id,
                onRebound: (prev) => {
                  reboundFromTokenId = prev;
                },
              }
            : undefined,
      });
    } catch (commitErr) {
      if (
        resolvedOperationId &&
        commitErr instanceof OltpDomainError &&
        (commitErr.code === 'UPLOAD_SESSION_CLOSED' || commitErr.code === 'MISSING_CHUNK')
      ) {
        // Concurrent request with the same operationId may have committed between Phase 0
        // and Phase 2/3. Re-read under operation lock and converge to completed replay (`P2-04`).
        const convergedReplay = await withTenantTransaction(db, effectiveUser.tenantId, async (tx) => {
          await lockUploadOperationInTx(tx, effectiveUser.tenantId, effectiveUser.id, resolvedOperationId!);
          const latestOp = (await tx
            .selectFrom('upload_operations')
            .selectAll()
            .where('tenant_id', '=', effectiveUser.tenantId)
            .where('actor_id', '=', effectiveUser.id)
            .where('operation_id', '=', resolvedOperationId!)
            .forUpdate()
            .executeTakeFirst()) as unknown as UploadOperationRow | undefined;
          if (latestOp && latestOp.status === 'completed' && latestOp.file_id) {
            // Re-load live actor status/role inside the convergence tx so a user suspended
            // while this request waited never receives a stale replay snapshot (`R2-P1-02`).
            const { user: freshLiveUser } = await loadLiveUserAndEpochInTx(
              tx,
              user.tenantId,
              user.id
            );
            const freshEffectiveUser: OltpAuthUser = user.apiToken
              ? { ...freshLiveUser, apiToken: user.apiToken }
              : freshLiveUser;
            return buildCompletedUploadReplayInTx(
              tx,
              freshEffectiveUser,
              freshLiveUser,
              latestOp,
              sessionId
            );
          }
          return null;
        });
        if (convergedReplay) {
          return convergedReplay;
        }
      }
      throw commitErr;
    }

    if (outcome.result.status !== 'committed') {
      return { status: 'conflict' };
    }

    if (!outcome.webSnapshot) {
      throw new Error('commitSyncUpload omitted requested webSnapshot');
    }
    const { fileRow, fileAccess, operationRow, postCommitEpoch } = outcome.webSnapshot;
    const operationDto =
      operationRow && postCommitEpoch
        ? projectUploadOperationDto(liveUser, postCommitEpoch, operationRow)
        : undefined;

    return {
      status: 'committed',
      fileRow,
      fileAccess,
      classificationStatus: outcome.result.classificationStatus,
      classificationDecision: outcome.result.classificationDecision,
      classificationJobId: outcome.result.classificationJobId,
      operation: operationDto,
      aiJobToSchedule: outcome.aiJobToSchedule ?? null,
    };
  } catch (err) {
    if (err instanceof OltpDomainError) {
      if (err.code === 'UPLOAD_SESSION_EXPIRED') {
        const reclaimed = await withTenantTransaction(db, user.tenantId, async (tx) => {
          const chunkKeys: string[] = [];
          const sessionKeys = await cleanupExpiredSyncUploadSessions(
            tx,
            user.tenantId,
            32,
            undefined,
            {
              boss,
              outChunkKeys: chunkKeys,
            }
          );
          await cleanupExpiredUploadOperations(tx, user.tenantId);
          return { sessionKeys, chunkKeys };
        }).catch(() => ({ sessionKeys: [] as string[], chunkKeys: [] as string[] }));
        for (const chunkKey of reclaimed.chunkKeys) {
          await cleanupPrewrittenOrphanObject(db, {
            tenantId: user.tenantId,
            storeKind: 'sync',
            objectKey: chunkKey,
            syncStore: syncObjectStore,
            boss,
          });
        }
        for (const key of reclaimed.sessionKeys) {
          await syncObjectStore.deleteSessionChunks(key).catch(() => undefined);
        }
        if (resolvedOperationId && resolvedSessionId) {
          await withTenantTransaction(db, user.tenantId, async (tx) => {
            await lockUploadOperationInTx(tx, user.tenantId, user.id, resolvedOperationId!);
            const now = await readDbClockTimestampInTx(tx);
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
          // TX 1 (R7-P2-01): durably persist rejection / operation-failure audit & outbox
          // independently of GC job enqueue so a GC queue failure can never drop 422 audits.
          const auditOutcome = await withTenantTransaction(db, user.tenantId, async (tx) => {
            if (resolvedOperationId) {
              await lockUploadOperationInTx(tx, user.tenantId, user.id, resolvedOperationId);
            }
            let matchedSessionTokenId: string | null = callerTokenId;
            if (resolvedSessionId) {
              let sessQuery = tx
                .selectFrom('sync_upload_sessions')
                .select(['id', 'api_token_id', 'status'])
                .where('tenant_id', '=', user.tenantId)
                .where('id', '=', resolvedSessionId)
                .where('actor_id', '=', user.id);
              if (resolvedOperationId) {
                sessQuery = sessQuery.where('operation_id', '=', resolvedOperationId);
              }
              const currentSession = await sessQuery.forUpdate().executeTakeFirst();
              const matchesCallerOrRolledBackRebind =
                currentSession &&
                (currentSession.api_token_id === callerTokenId ||
                  (reboundFromTokenId !== undefined &&
                    currentSession.api_token_id === reboundFromTokenId));
              if (
                !currentSession ||
                currentSession.status !== 'open' ||
                !matchesCallerOrRolledBackRebind
              ) {
                return null;
              }
              matchedSessionTokenId = currentSession.api_token_id;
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
                correlationId: input.correlationId ?? null,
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
                  correlationId: input.correlationId ?? null,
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
            return { matchedSessionTokenId };
          }).catch(() => null);
          // TX 2: atomically abort the open session, insert pending chunk tombstones, and enqueue GC.
          const abortedResult = auditOutcome
            ? await withTenantTransaction(db, user.tenantId, async (tx) => {
                if (!resolvedSessionId) return null;
                let abortQuery = tx
                  .updateTable('sync_upload_sessions')
                  .set({ status: 'aborted', updated_at: new Date() })
                  .where('tenant_id', '=', user.tenantId)
                  .where('id', '=', resolvedSessionId)
                  .where('actor_id', '=', user.id)
                  .where('status', '=', 'open');
                if (resolvedOperationId) {
                  abortQuery = abortQuery.where('operation_id', '=', resolvedOperationId);
                }
                abortQuery =
                  auditOutcome.matchedSessionTokenId !== null
                    ? abortQuery.where('api_token_id', '=', auditOutcome.matchedSessionTokenId)
                    : abortQuery.where('api_token_id', 'is', null);
                const aborted = await abortQuery
                  .returning(['id', 'uploaded_chunks_json'])
                  .executeTakeFirst();
                if (!aborted) return null;
                const chunkKeys = await enqueueSessionChunksForDeletionInTx(
                  tx,
                  {
                    tenantId: user.tenantId,
                    chunks: Object.values(aborted.uploaded_chunks_json ?? {}),
                  },
                  boss
                );
                return { sessionKey: `${user.tenantId}/${resolvedSessionId}`, chunkKeys };
              }).catch(() => null)
            : null;
          if (abortedResult) {
            for (const chunkKey of abortedResult.chunkKeys) {
              await cleanupPrewrittenOrphanObject(db, {
                tenantId: user.tenantId,
                storeKind: 'sync',
                objectKey: chunkKey,
                syncStore: syncObjectStore,
                boss,
              });
            }
            await syncObjectStore.deleteSessionChunks(abortedResult.sessionKey).catch(() => undefined);
          }
        }
      }
    }
    throw err;
  }
}

async function authorizeSyncDownloadInTx(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    fileId: string;
    expectedVersion?: string;
    offset: number;
    length: number;
    contentInspector?: SyncContentInspector;
    skipRangeCheck?: boolean;
  }
) {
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

  // Re-verify API token live under `FOR SHARE` lock so concurrent `revokeApiToken`/`rotateApiToken`
  // (`FOR UPDATE`) cannot complete during Phase 1 or Phase 3 authorization & audit commit.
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
  if (!input.skipRangeCheck) {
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
  }

  return {
    user,
    fileRow,
    objRow,
    totalSizeBytes,
    activeDlpRows,
    requiresInspection,
    dlpPolicyFingerprint: buildDlpPolicyFingerprint(activeDlpRows),
    fileVersion: String(fileRow.version),
  };
}

export async function downloadSyncChunk(
  db: Kysely<OltpDatabase>,
  caller: OltpAuthUser,
  store: SyncObjectStore,
  input: {
    fileId: string;
    expectedVersion?: string;
    offset: number;
    length: number;
    contentInspector?: SyncContentInspector;
    deliveryIoLimiter?: DeliveryIoLimiter;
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
  // Phase 1 (short read TX): authorize, snapshot file/object/DLP state, and fail closed on
  // audit backlog capacity BEFORE any storage read or external content inspection (`C-07a`).
  const phase1 = await withTenantTransaction(db, caller.tenantId, async (tx) => {
    const authz = await authorizeSyncDownloadInTx(tx, caller, input);
    await assertAuditCapacityAvailable(
      tx,
      authz.user.tenantId,
      input.auditCapacityPolicy,
      'retraced'
    );
    return authz;
  });

  // Phase 2 + Phase 3 guarded by bounded outside-transaction delivery concurrency & byte budget.
  const { user, fileRow, objRow, totalSizeBytes, activeDlpRows, requiresInspection } = phase1;
  const baseMime = (fileRow.mime_type.split(';')[0] ?? '').trim().toLowerCase();
  const delegateByObjectKey =
    requiresInspection &&
    Boolean(input.contentInspector?.prefersObjectKey) &&
    OBJECT_KEY_EXTRACTOR_MIMES.has(baseMime) &&
    totalSizeBytes > 0;
  const estimatedBytes =
    requiresInspection && !delegateByObjectKey
      ? totalSizeBytes
      : Math.min(input.length, totalSizeBytes - input.offset);
  const limiter = input.deliveryIoLimiter ?? defaultDeliveryIoLimiter;
  const releaseIoPermit = await limiter.acquire(estimatedBytes);

  let bytes: Uint8Array;
  let phase3Meta: {
    totalSizeBytes: number;
    fileVersion: string;
    fileSha256: string;
    mimeType: string;
  };
  let chunkSha256: string;
  try {
    // Phase 2 (outside TX — zero DB connections held): read bytes & run required inspection.
    if (requiresInspection) {
      const inspector = input.contentInspector!;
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
              fileVersion: phase1.fileVersion,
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

  chunkSha256 = sha256Hex(bytes);

  // Phase 3 (short final re-authorization + audit/outbox TX — BEFORE returning bytes).
  phase3Meta = await withTenantTransaction(db, caller.tenantId, async (tx) => {
    const phase3 = await authorizeSyncDownloadInTx(tx, caller, {
      ...input,
      expectedVersion: phase1.fileVersion,
      skipRangeCheck: true,
    });
    if (
      phase3.objRow.object_key !== phase1.objRow.object_key ||
      phase3.objRow.content_sha256.toLowerCase() !== phase1.objRow.content_sha256.toLowerCase() ||
      phase3.totalSizeBytes !== phase1.totalSizeBytes
    ) {
      throw new OltpDomainError(
        'FILE_VERSION_MISMATCH',
        409,
        'File object changed during download; retry sync download'
      );
    }
    if (
      phase3.requiresInspection !== phase1.requiresInspection ||
      phase3.dlpPolicyFingerprint !== phase1.dlpPolicyFingerprint ||
      phase3.fileRow.classification !== phase1.fileRow.classification ||
      phase3.fileRow.name !== phase1.fileRow.name ||
      phase3.fileRow.mime_type !== phase1.fileRow.mime_type
    ) {
      throw new OltpDomainError(
        'OBJECT_VERSION_CHANGED',
        409,
        'Content inspection policy changed during download; retry sync download'
      );
    }

    // Always enforce the tenant's audit backlog capacity policy before exposing sync bytes,
    // even when chunk-level audit emission is deduplicated within the short window below.
    await assertAuditCapacityAvailable(
      tx,
      phase3.user.tenantId,
      input.auditCapacityPolicy,
      'retraced'
    );

    const fileVersion = phase3.fileVersion;
    const auditDedupKey = `sync-dl-audit:${phase3.user.tenantId}:${phase3.user.id}:${phase3.fileRow.id}:${fileVersion}`;
    await sql`SELECT pg_advisory_xact_lock(hashtextextended(${auditDedupKey}, 0))`.execute(tx);
    const existingAudit = await sql<{ id: string }>`
      SELECT id
      FROM audit_logs
      WHERE tenant_id = ${phase3.user.tenantId}
        AND actor_id = ${phase3.user.id}
        AND action = 'sync.download.allowed'
        AND target_type = 'file'
        AND target_id = ${phase3.fileRow.id}
        AND metadata_json->>'fileVersion' = ${fileVersion}
        AND created_at >= now() - interval '60 seconds'
      LIMIT 1
    `.execute(tx);
    if (existingAudit.rows.length === 0) {
      const operationId = crypto.randomUUID();
      const scopeSnapshot = scopeForFile(
        phase3.user.tenantId,
        phase3.fileRow.id,
        phase3.user.id,
        phase3.fileRow.classification
      );
      await recordAuditLog(tx, {
        tenantId: phase3.user.tenantId,
        operationId,
        actorId: phase3.user.id,
        actorEmail: phase3.user.email,
        actorIp: input.actorIp,
        action: 'sync.download.allowed',
        targetType: 'file',
        targetId: phase3.fileRow.id,
        status: 'allowed',
        scopeSnapshot,
        correlationId: input.correlationId ?? null,
        metadata: {
          fileVersion,
          totalSizeBytes: phase3.totalSizeBytes,
          offset: input.offset,
          length: bytes.byteLength,
          sha256: phase3.objRow.content_sha256.toLowerCase(),
          inspectionRequired: phase3.requiresInspection,
        },
      });
      await enqueueOutboxEvent(
        tx,
        {
          tenantId: phase3.user.tenantId,
          operationId,
          eventType: 'sync.file.downloaded',
          sink: 'retraced',
          scopeSnapshot,
          payload: {
            actorId: phase3.user.id,
            fileId: phase3.fileRow.id,
            fileVersion,
            totalSizeBytes: phase3.totalSizeBytes,
            status: 'allowed',
            stage: 'sync_download',
          },
        },
        boss,
        { capacityPolicy: input.auditCapacityPolicy }
      );
    }

    return {
      totalSizeBytes: phase3.totalSizeBytes,
      fileVersion: phase3.fileVersion,
      fileSha256: phase3.objRow.content_sha256.toLowerCase(),
      mimeType: phase3.fileRow.mime_type,
    };
  });
  } finally {
    releaseIoPermit();
  }

  return {
    bytes,
    ...phase3Meta,
    chunkSha256,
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
): Promise<boolean> {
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

  const rows = await query.returning('id').execute();
  return rows.length > 0;
}
