import crypto from 'node:crypto';
import type { PgBoss } from 'pg-boss';
import { sql, type Kysely, type Transaction } from 'kysely';
import { withTenantTransaction } from '../db/connection.js';
import type { Doc } from '@nobita/core';
import type { OltpDatabase } from '../db/types.js';
import {
  can,
  pickStricterClassification,
  type Capability,
  type ClassificationLabel,
  type ResourceRole,
} from '../domain/capabilities.js';
import {
  ALLOWED_ATTACHMENT_MIME_TYPES,
  createInitialNoteDoc,
  deriveTitleFromNoteFileName,
  detectImageMagicMime,
  FILES_NOTE_MIME_TYPE,
  MAX_ATTACHMENT_BYTES,
  normalizeAttachmentFileName,
  normalizeNoteFileName,
  SUPPORTED_NOTE_DOC_VERSION,
  validateAndNormalizeNoteDoc,
} from '../domain/nobita-note.js';
import {
  assertAuditCapacityAvailable,
  type AuditScopeSnapshot,
  enqueueOutboxEvent,
  type OutboxCapacityPolicy,
  recordAuditLog,
} from '../outbox/outbox-service.js';
import {
  readDbClockTimestampInTx,
  resolveAuthzEpoch,
  resolveTargetAccess,
  type OltpAuthUser,
} from './authorization-repository.js';
import { canonicalIdempotencyPayloadHash } from '../security/idempotency.js';
import {
  lockIdempotencyKey,
  lockTenantFolderHierarchy,
  lockTenantSyncFeed,
  lookupIdempotentOperation,
  OltpDomainError,
} from './folder-repository.js';
import {
  assertIdempotencyRecordMatches,
  insertIdempotencyRecordInTx,
  readIdempotencyRecordInTx,
} from './idempotency-repository.js';
import {
  cleanupPrewrittenOrphanObject,
  releasePrewriteBlobDeletionInTx,
  reservePrewriteBlobDeletionInTx,
  verifyPrewriteOrphanAfterAmbiguousCommit,
} from './cas-repository.js';
import { ingestSourceActivityEvent } from './timeline-repository.js';

export class NoteVersionConflictError extends Error {
  readonly code = 'VERSION_CONFLICT';
  readonly status = 409;

  constructor(
    message: string,
    readonly details: {
      currentVersionNum: number;
      currentDoc: Record<string, unknown>;
      currentUpdatedAt: string;
      currentUpdatedBy: string;
    }
  ) {
    super(message);
    this.name = 'NoteVersionConflictError';
  }
}

export interface NotePermissionsSummary {
  effectiveRole: ResourceRole | null;
  capabilities: Capability[];
  canEdit: boolean;
  canUploadAttachment: boolean;
  canDelete: boolean;
}

export interface FilesNoteSnapshot {
  file: {
    id: string;
    tenantId: string;
    folderId: string | null;
    name: string;
    mimeType: string;
    sizeBytes: number;
    classification: ClassificationLabel;
    version: string;
    currentVersionNum: number;
    createdAt: string;
    updatedAt: string;
  };
  note: {
    fileId: string;
    docSchemaVersion: number;
    currentVersionNum: number;
    doc: Record<string, unknown>;
    contentSha256: string;
    plainTextExcerpt: string;
    sizeBytes: number;
    unsupportedVersion: boolean;
    updatedBy: string;
    updatedAt: string;
  };
  permissions: NotePermissionsSummary;
  accessVersion: string;
  replayed?: boolean;
}

export interface NoteVersionSummary {
  id: string;
  versionNum: number;
  docSchemaVersion: number;
  contentSha256: string;
  sizeBytes: number;
  comment: string | null;
  createdBy: string;
  createdAt: string;
}

export interface NoteAttachmentRecord {
  id: string;
  fileId: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  contentSha256: string;
  objectKey: string;
  url: string;
  createdAt: string;
  replayed?: boolean;
}

function parseTopLevelDocInput(rawDoc: unknown): unknown {
  if (typeof rawDoc === 'string') {
    const trimmed = rawDoc.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        return JSON.parse(trimmed);
      } catch {
        return rawDoc;
      }
    }
  }
  return rawDoc;
}

function canonicalizeForHash(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeForHash(item));
  }
  if (value && typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const entry = (value as Record<string, unknown>)[key];
      if (entry !== undefined) {
        sorted[key] = canonicalizeForHash(entry);
      }
    }
    return sorted;
  }
  return value;
}

function hashPayload(payload: unknown): string {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(payload))
    .digest('hex');
}

function toIso(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function buildPermissionsSummary(
  effectiveRole: ResourceRole | null,
  capabilities: Capability[],
  unsupportedVersion: boolean
): NotePermissionsSummary {
  const canEdit = !unsupportedVersion && can(capabilities, 'item.edit_content');
  return {
    effectiveRole,
    capabilities,
    canEdit,
    canUploadAttachment: canEdit,
    canDelete: can(capabilities, 'item.delete'),
  };
}

async function computeInheritedFolderClassification(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string,
  requested?: ClassificationLabel
): Promise<ClassificationLabel> {
  const res = await tx
    .selectFrom('folder_closures as fc')
    .innerJoin('folders as anc', (join) =>
      join
        .onRef('anc.tenant_id', '=', 'fc.tenant_id')
        .onRef('anc.id', '=', 'fc.ancestor_id')
    )
    .select(['anc.classification'])
    .where('fc.tenant_id', '=', tenantId)
    .where('fc.descendant_id', '=', folderId)
    .where('anc.deleted_at', 'is', null)
    .execute();

  let effective: ClassificationLabel = requested ?? 'unset';
  for (const row of res) {
    effective = pickStricterClassification(effective, row.classification);
  }
  return effective;
}

export interface NoteDeniedResult {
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
  };
}

async function reauthorizeIdempotentNoteReplay(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'status'>,
  cached: FilesNoteSnapshot,
  mode: 'create' | 'save'
): Promise<FilesNoteSnapshot | NoteDeniedResult> {
  const replayNow = await readDbClockTimestampInTx(tx);
  const access = await resolveTargetAccess(tx, user, 'file', cached.file.id, {
    asOf: replayNow,
  });
  if (!access || !access.exists || access.deletedAt !== null || access.uploadState !== 'active') {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }
  const requiredCap: Capability = mode === 'save' ? 'item.edit_content' : 'item.preview';
  if (access.accessMode !== 'full' || !can(access.capabilities, requiredCap)) {
    return {
      denied: {
        action: mode === 'create' ? 'note.create.denied' : 'note.update.denied',
        targetType: 'file',
        targetId: cached.file.id,
        reason: 'access revoked before idempotent replay',
        message: 'Forbidden: access to note has been revoked',
      },
    };
  }
  const liveFile = await tx
    .selectFrom('files')
    .select('version')
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', cached.file.id)
    .where('deleted_at', 'is', null)
    .executeTakeFirst();
  if (!liveFile) {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }
  const authzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id, { asOf: replayNow });
  return {
    ...cached,
    permissions: buildPermissionsSummary(
      access.effectiveRole,
      access.capabilities,
      cached.note.unsupportedVersion
    ),
    accessVersion: `v1:${authzEpoch}:${access.effectiveRole ?? 'none'}:${liveFile.version}`,
    replayed: true,
  };
}

export async function createFilesNote(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'status'>,
  input: {
    folderId: string;
    name: string;
    doc?: unknown;
    classification?: ClassificationLabel;
    idempotencyKey?: string;
    actorDisplayName?: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<FilesNoteSnapshot | NoteDeniedResult> {
  const normalizedName = normalizeNoteFileName(input.name);
  const fileId = crypto.randomUUID();
  const title = deriveTitleFromNoteFileName(normalizedName);

  const initialRaw =
    input.doc !== undefined ? input.doc : createInitialNoteDoc(title, fileId);
  const validated = validateAndNormalizeNoteDoc(initialRaw, {
    fileId,
    expectedTitle: title,
  });

  const payloadHash = hashPayload({
    folderId: input.folderId,
    name: normalizedName,
    classification: input.classification ?? null,
    explicitDocHash:
      input.doc !== undefined
        ? hashPayload(canonicalizeForHash(parseTopLevelDocInput(input.doc)))
        : null,
  });

  if (input.idempotencyKey) {
    const replay = await lookupIdempotentOperation<FilesNoteSnapshot>(tx, {
      tenantId: user.tenantId,
      actorId: user.id,
      idempotencyKey: input.idempotencyKey,
      action: 'note.create',
      payloadHash,
    });
    if (replay) {
      return reauthorizeIdempotentNoteReplay(tx, user, replay.replay, 'create');
    }
  }

  await lockTenantFolderHierarchy(tx, user.tenantId);
  await tx
    .selectFrom('folders')
    .select('id')
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.folderId)
    .forKeyShare()
    .executeTakeFirst();
  const postLockNow = await readDbClockTimestampInTx(tx);

  const folderAccess = await resolveTargetAccess(tx, user, 'folder', input.folderId, {
    asOf: postLockNow,
  });
  if (!folderAccess || folderAccess.deletedAt !== null) {
    throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder not found');
  }
  if (!can(folderAccess.capabilities, 'item.upload_new')) {
    return {
      denied: {
        action: 'note.create.denied',
        targetType: 'folder',
        targetId: input.folderId,
        reason: 'missing item.upload_new capability',
        message: 'Forbidden: missing item.upload_new capability on parent folder',
      },
    };
  }

  const duplicate = await tx
    .selectFrom('files')
    .select('id')
    .where('tenant_id', '=', user.tenantId)
    .where('folder_id', '=', input.folderId)
    .where('name', '=', normalizedName)
    .where('deleted_at', 'is', null)
    .where('upload_state', '=', 'active')
    .executeTakeFirst();

  if (duplicate) {
    throw new OltpDomainError(
      'NAME_CONFLICT',
      409,
      `Note "${normalizedName}" already exists in this folder`
    );
  }

  const effectiveClassification = await computeInheritedFolderClassification(
    tx,
    user.tenantId,
    input.folderId,
    input.classification
  );

  // Align embedded Doc.id to persistent host fileId unless caller explicitly bound one.
  const boundDoc: Doc = { ...validated.doc, id: fileId };
  const boundValidated = validateAndNormalizeNoteDoc(boundDoc, {
    fileId,
    expectedTitle: title,
  });
  const docJsonRecord = boundValidated.doc as unknown as Record<string, unknown>;
  const now = postLockNow;
  const versionId = crypto.randomUUID();
  const operationId = crypto.randomUUID();

  await tx
    .insertInto('files')
    .values({
      id: fileId,
      tenant_id: user.tenantId,
      folder_id: input.folderId,
      name: normalizedName,
      extension: 'nobita.json',
      mime_type: FILES_NOTE_MIME_TYPE,
      size_bytes: String(boundValidated.sizeBytes),
      upload_state: 'active',
      classification: effectiveClassification,
      current_version_id: versionId,
      version: '1',
      created_by: user.id,
      updated_by: user.id,
      deleted_at: null,
      created_at: now,
      updated_at: now,
    })
    .execute();

  await tx
    .insertInto('note_documents')
    .values({
      tenant_id: user.tenantId,
      file_id: fileId,
      doc_schema_version: SUPPORTED_NOTE_DOC_VERSION,
      current_version_num: 1,
      doc_json: docJsonRecord,
      content_sha256: boundValidated.contentSha256,
      plain_text_excerpt: boundValidated.plainTextExcerpt,
      size_bytes: String(boundValidated.sizeBytes),
      updated_by: user.id,
      created_at: now,
      updated_at: now,
    })
    .execute();

  await tx
    .insertInto('note_versions')
    .values({
      id: versionId,
      tenant_id: user.tenantId,
      file_id: fileId,
      version_num: 1,
      doc_schema_version: SUPPORTED_NOTE_DOC_VERSION,
      doc_json: docJsonRecord,
      content_sha256: boundValidated.contentSha256,
      size_bytes: String(boundValidated.sizeBytes),
      comment: 'Initial note created',
      created_by: user.id,
      created_at: now,
    })
    .execute();

  const scopeSnapshot: AuditScopeSnapshot = {
    tenantId: user.tenantId,
    targetType: 'file',
    targetId: fileId,
    actorId: user.id,
    classification: effectiveClassification,
    capturedAt: now.toISOString(),
  };

  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'note.create',
    targetType: 'file',
    targetId: fileId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      folderId: input.folderId,
      name: normalizedName,
      versionNum: 1,
      classification: effectiveClassification,
      sizeBytes: boundValidated.sizeBytes,
    },
  });

  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'note.created',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        fileId,
        folderId: input.folderId,
        name: normalizedName,
        versionNum: 1,
        classification: effectiveClassification,
        actorId: user.id,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  await ingestSourceActivityEvent(tx, {
    tenantId: user.tenantId,
    itemType: 'file',
    itemId: fileId,
    family: 'activity',
    eventType: 'note.created',
    audience: 'participants',
    actorKind: 'user',
    actorId: user.id,
    actorLabel: input.actorDisplayName?.trim() || user.email,
    summary: `Files ノート「${normalizedName}」を作成しました`,
    sourceName: 'files-host',
    sourceEventId: operationId,
    occurredAt: now,
  });

  await lockTenantSyncFeed(tx, user.tenantId);
  await tx
    .insertInto('sync_changes')
    .values({
      tenant_id: user.tenantId,
      entity_type: 'file',
      entity_id: fileId,
      folder_id: input.folderId,
      action: 'file.synced',
      payload_json: {
        version: '1',
        name: normalizedName,
        classification: effectiveClassification,
        sizeBytes: boundValidated.sizeBytes,
      },
    })
    .execute();

  const fileAccess = await resolveTargetAccess(tx, user, 'file', fileId, {
    asOf: postLockNow,
  });
  const authzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id, { asOf: postLockNow });
  const effectiveRole = fileAccess?.effectiveRole ?? folderAccess.effectiveRole;
  const capabilities = fileAccess?.capabilities ?? folderAccess.capabilities;

  const snapshot: FilesNoteSnapshot = {
    file: {
      id: fileId,
      tenantId: user.tenantId,
      folderId: input.folderId,
      name: normalizedName,
      mimeType: FILES_NOTE_MIME_TYPE,
      sizeBytes: boundValidated.sizeBytes,
      classification: effectiveClassification,
      version: '1',
      currentVersionNum: 1,
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
    },
    note: {
      fileId,
      docSchemaVersion: SUPPORTED_NOTE_DOC_VERSION,
      currentVersionNum: 1,
      doc: docJsonRecord,
      contentSha256: boundValidated.contentSha256,
      plainTextExcerpt: boundValidated.plainTextExcerpt,
      sizeBytes: boundValidated.sizeBytes,
      unsupportedVersion: false,
      updatedBy: user.id,
      updatedAt: now.toISOString(),
    },
    permissions: buildPermissionsSummary(effectiveRole, capabilities, false),
    accessVersion: `v1:${authzEpoch}:${effectiveRole ?? 'none'}:1`,
  };

  if (input.idempotencyKey) {
    await tx
      .insertInto('operation_idempotency')
      .values({
        tenant_id: user.tenantId,
        idempotency_key: input.idempotencyKey,
        actor_id: user.id,
        operation_id: operationId,
        action: 'note.create',
        payload_hash: payloadHash,
        result_json: snapshot as unknown as Record<string, unknown>,
      })
      .execute();
  }

  return snapshot;
}

async function assertNoteNotQuarantined(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  fileId: string
): Promise<void> {
  const row = await tx
    .selectFrom('file_tags')
    .select('tag')
    .where('tenant_id', '=', tenantId)
    .where('file_id', '=', fileId)
    .where('tag', '=', 'quarantined')
    .executeTakeFirst();
  if (row) {
    throw new OltpDomainError('FILE_QUARANTINED', 403, 'Quarantined files cannot be accessed or modified');
  }
}

export async function getFilesNote(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status'>,
  fileId: string
): Promise<FilesNoteSnapshot | NoteDeniedResult> {
  const access = await resolveTargetAccess(tx, user, 'file', fileId);
  if (!access || !access.exists || access.deletedAt !== null || access.uploadState !== 'active') {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }
  await assertNoteNotQuarantined(tx, user.tenantId, fileId);
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.preview')) {
    return {
      denied: {
        action: 'note.read.denied',
        targetType: 'file',
        targetId: fileId,
        reason: 'missing item.preview capability',
        message: 'Forbidden: item.preview capability required',
      },
    };
  }

  const row = await tx
    .selectFrom('files as f')
    .innerJoin('note_documents as nd', (join) =>
      join
        .onRef('nd.tenant_id', '=', 'f.tenant_id')
        .onRef('nd.file_id', '=', 'f.id')
    )
    .select([
      'f.id',
      'f.tenant_id',
      'f.folder_id',
      'f.name',
      'f.mime_type',
      'f.size_bytes',
      'f.classification',
      'f.version',
      'f.created_at',
      'f.updated_at',
      'nd.doc_schema_version',
      'nd.current_version_num',
      'nd.doc_json',
      'nd.content_sha256',
      'nd.plain_text_excerpt',
      'nd.size_bytes as note_size_bytes',
      'nd.updated_by as note_updated_by',
      'nd.updated_at as note_updated_at',
    ])
    .where('f.tenant_id', '=', user.tenantId)
    .where('f.id', '=', fileId)
    .where('f.deleted_at', 'is', null)
    .executeTakeFirst();

  if (!row) {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }

  const unsupportedVersion = row.doc_schema_version > SUPPORTED_NOTE_DOC_VERSION;
  const authzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id);

  return {
    file: {
      id: row.id,
      tenantId: row.tenant_id,
      folderId: row.folder_id,
      name: row.name,
      mimeType: row.mime_type,
      sizeBytes: Number.parseInt(row.size_bytes, 10) || 0,
      classification: row.classification,
      version: String(row.version),
      currentVersionNum: row.current_version_num,
      createdAt: toIso(row.created_at),
      updatedAt: toIso(row.updated_at),
    },
    note: {
      fileId: row.id,
      docSchemaVersion: row.doc_schema_version,
      currentVersionNum: row.current_version_num,
      doc: row.doc_json,
      contentSha256: row.content_sha256,
      plainTextExcerpt: row.plain_text_excerpt,
      sizeBytes: Number.parseInt(row.note_size_bytes, 10) || 0,
      unsupportedVersion,
      updatedBy: row.note_updated_by,
      updatedAt: toIso(row.note_updated_at),
    },
    permissions: buildPermissionsSummary(
      access.effectiveRole,
      access.capabilities,
      unsupportedVersion
    ),
    accessVersion: `v1:${authzEpoch}:${access.effectiveRole ?? 'none'}:${row.version}`,
  };
}

export async function saveFilesNote(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'status'>,
  input: {
    fileId: string;
    doc: unknown;
    expectedVersion?: number;
    requireExpectedVersion?: boolean;
    comment?: string;
    idempotencyKey?: string;
    actorDisplayName?: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<FilesNoteSnapshot | NoteDeniedResult> {
  const validated = validateAndNormalizeNoteDoc(input.doc, {
    fileId: input.fileId,
  });

  const payloadHash = hashPayload({
    fileId: input.fileId,
    expectedVersion: input.expectedVersion ?? null,
    rawDocHash: hashPayload(canonicalizeForHash(parseTopLevelDocInput(input.doc))),
    comment: input.comment ?? null,
  });

  if (input.idempotencyKey) {
    const replay = await lookupIdempotentOperation<FilesNoteSnapshot>(tx, {
      tenantId: user.tenantId,
      actorId: user.id,
      idempotencyKey: input.idempotencyKey,
      action: 'note.save',
      payloadHash,
    });
    if (replay) {
      return reauthorizeIdempotentNoteReplay(tx, user, replay.replay, 'save');
    }
  }

  const fileRow = await tx
    .selectFrom('files')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.fileId)
    .forUpdate()
    .executeTakeFirst();

  const noteRow = await tx
    .selectFrom('note_documents')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', input.fileId)
    .forUpdate()
    .executeTakeFirst();

  if (!fileRow || !noteRow) {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }

  const postLockNow = await readDbClockTimestampInTx(tx);
  const access = await resolveTargetAccess(tx, user, 'file', input.fileId, {
    asOf: postLockNow,
  });
  if (!access || !access.exists || access.deletedAt !== null || access.uploadState !== 'active') {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }
  await assertNoteNotQuarantined(tx, user.tenantId, input.fileId);
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.edit_content')) {
    return {
      denied: {
        action: 'note.update.denied',
        targetType: 'file',
        targetId: input.fileId,
        reason: 'missing item.edit_content capability',
        message: 'Forbidden: item.edit_content capability required to save note',
      },
    };
  }

  if (noteRow.doc_schema_version > SUPPORTED_NOTE_DOC_VERSION) {
    throw new OltpDomainError(
      'UNSUPPORTED_DOC_VERSION',
      422,
      'Stored note uses a newer schema version and cannot be modified by this host'
    );
  }

  if (input.requireExpectedVersion && input.expectedVersion === undefined) {
    throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
  }
  if (
    input.expectedVersion !== undefined &&
    input.expectedVersion !== noteRow.current_version_num
  ) {
    throw new NoteVersionConflictError(
      `Note version conflict: expected v${input.expectedVersion}, current is v${noteRow.current_version_num}`,
      {
        currentVersionNum: noteRow.current_version_num,
        currentDoc: noteRow.doc_json,
        currentUpdatedAt: toIso(noteRow.updated_at),
        currentUpdatedBy: noteRow.updated_by,
      }
    );
  }

  const nextVersionNum = noteRow.current_version_num + 1;
  const nextFileVersion = String(Number.parseInt(String(fileRow.version), 10) + 1);
  const now = postLockNow;
  const nextVersionId = crypto.randomUUID();
  const boundDoc: Doc = { ...validated.doc, id: input.fileId };
  const docJsonRecord = boundDoc as unknown as Record<string, unknown>;
  const normalizedSize = Buffer.byteLength(JSON.stringify(docJsonRecord), 'utf8');
  const normalizedSha = crypto
    .createHash('sha256')
    .update(JSON.stringify(docJsonRecord))
    .digest('hex');

  await tx
    .insertInto('note_versions')
    .values({
      id: nextVersionId,
      tenant_id: user.tenantId,
      file_id: input.fileId,
      version_num: nextVersionNum,
      doc_schema_version: SUPPORTED_NOTE_DOC_VERSION,
      doc_json: docJsonRecord,
      content_sha256: normalizedSha,
      size_bytes: String(normalizedSize),
      comment: input.comment?.trim() ? input.comment.trim().slice(0, 500) : null,
      created_by: user.id,
      created_at: now,
    })
    .execute();

  await tx
    .updateTable('note_documents')
    .set({
      current_version_num: nextVersionNum,
      doc_json: docJsonRecord,
      content_sha256: normalizedSha,
      plain_text_excerpt: validated.plainTextExcerpt,
      size_bytes: String(normalizedSize),
      updated_by: user.id,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', input.fileId)
    .execute();

  await tx
    .updateTable('files')
    .set({
      size_bytes: String(normalizedSize),
      current_version_id: nextVersionId,
      version: sql<string>`version + 1`,
      updated_by: user.id,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.fileId)
    .execute();

  const operationId = crypto.randomUUID();
  const scopeSnapshot: AuditScopeSnapshot = {
    tenantId: user.tenantId,
    targetType: 'file',
    targetId: input.fileId,
    actorId: user.id,
    classification: fileRow.classification,
    capturedAt: now.toISOString(),
  };

  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'note.update',
    targetType: 'file',
    targetId: input.fileId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      previousVersionNum: noteRow.current_version_num,
      versionNum: nextVersionNum,
      sizeBytes: normalizedSize,
      contentSha256: normalizedSha,
    },
  });

  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'note.updated',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        fileId: input.fileId,
        previousVersionNum: noteRow.current_version_num,
        versionNum: nextVersionNum,
        actorId: user.id,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  await ingestSourceActivityEvent(tx, {
    tenantId: user.tenantId,
    itemType: 'file',
    itemId: input.fileId,
    family: 'change',
    eventType: 'note.updated',
    audience: 'participants',
    actorKind: 'user',
    actorId: user.id,
    actorLabel: input.actorDisplayName?.trim() || user.email,
    summary: `Files ノートを v${nextVersionNum} へ保存しました`,
    changes: [
      {
        fieldId: 'version',
        label: 'バージョン',
        before: { state: 'value', value: `v${noteRow.current_version_num}` },
        after: { state: 'value', value: `v${nextVersionNum}` },
      },
    ],
    sourceName: 'files-host',
    sourceEventId: operationId,
    occurredAt: now,
  });

  await lockTenantSyncFeed(tx, user.tenantId);
  await tx
    .insertInto('sync_changes')
    .values({
      tenant_id: user.tenantId,
      entity_type: 'file',
      entity_id: input.fileId,
      folder_id: fileRow.folder_id,
      action: 'file.version_finalized',
      payload_json: {
        folderId: fileRow.folder_id,
        name: fileRow.name,
        mimeType: fileRow.mime_type,
        sizeBytes: normalizedSize,
        classification: fileRow.classification,
        currentVersionNum: nextVersionNum,
        metaVersion: Number(nextFileVersion),
        updatedAt: now.toISOString(),
      },
    })
    .execute();

  const authzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id, { asOf: postLockNow });
  const snapshot: FilesNoteSnapshot = {
    file: {
      id: fileRow.id,
      tenantId: fileRow.tenant_id,
      folderId: fileRow.folder_id,
      name: fileRow.name,
      mimeType: fileRow.mime_type,
      sizeBytes: normalizedSize,
      classification: fileRow.classification,
      version: nextFileVersion,
      currentVersionNum: nextVersionNum,
      createdAt: toIso(fileRow.created_at),
      updatedAt: now.toISOString(),
    },
    note: {
      fileId: fileRow.id,
      docSchemaVersion: SUPPORTED_NOTE_DOC_VERSION,
      currentVersionNum: nextVersionNum,
      doc: docJsonRecord,
      contentSha256: normalizedSha,
      plainTextExcerpt: validated.plainTextExcerpt,
      sizeBytes: normalizedSize,
      unsupportedVersion: false,
      updatedBy: user.id,
      updatedAt: now.toISOString(),
    },
    permissions: buildPermissionsSummary(access.effectiveRole, access.capabilities, false),
    accessVersion: `v1:${authzEpoch}:${access.effectiveRole ?? 'none'}:${nextFileVersion}`,
  };

  if (input.idempotencyKey) {
    await tx
      .insertInto('operation_idempotency')
      .values({
        tenant_id: user.tenantId,
        idempotency_key: input.idempotencyKey,
        actor_id: user.id,
        operation_id: operationId,
        action: 'note.save',
        payload_hash: payloadHash,
        result_json: snapshot as unknown as Record<string, unknown>,
      })
      .execute();
  }

  return snapshot;
}

export async function listNoteVersions(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status'>,
  fileId: string
): Promise<NoteVersionSummary[] | NoteDeniedResult> {
  const access = await resolveTargetAccess(tx, user, 'file', fileId);
  if (!access || !access.exists || access.deletedAt !== null || access.uploadState !== 'active') {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }
  await assertNoteNotQuarantined(tx, user.tenantId, fileId);
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.preview')) {
    return {
      denied: {
        action: 'note.read.denied',
        targetType: 'file',
        targetId: fileId,
        reason: 'missing item.preview capability',
        message: 'Forbidden: item.preview required',
      },
    };
  }

  const noteDoc = await tx
    .selectFrom('note_documents')
    .select('file_id')
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', fileId)
    .executeTakeFirst();
  if (!noteDoc) {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }

  const rows = await tx
    .selectFrom('note_versions')
    .select([
      'id',
      'version_num',
      'doc_schema_version',
      'content_sha256',
      'size_bytes',
      'comment',
      'created_by',
      'created_at',
    ])
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', fileId)
    .orderBy('version_num', 'desc')
    .execute();

  return rows.map((row) => ({
    id: row.id,
    versionNum: row.version_num,
    docSchemaVersion: row.doc_schema_version,
    contentSha256: row.content_sha256,
    sizeBytes: Number.parseInt(row.size_bytes, 10) || 0,
    comment: row.comment,
    createdBy: row.created_by,
    createdAt: toIso(row.created_at),
  }));
}

export async function restoreNoteVersion(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'status'>,
  input: {
    fileId: string;
    targetVersionNum: number;
    expectedVersion?: number;
    requireExpectedVersion?: boolean;
    idempotencyKey?: string;
    actorDisplayName?: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<FilesNoteSnapshot | NoteDeniedResult> {
  // Authorize and confirm note existence BEFORE reading note_versions to prevent existence/version oracles.
  const asOfNow = await readDbClockTimestampInTx(tx);
  const access = await resolveTargetAccess(tx, user, 'file', input.fileId, { asOf: asOfNow });
  if (!access || !access.exists || access.deletedAt !== null || access.uploadState !== 'active') {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }
  await assertNoteNotQuarantined(tx, user.tenantId, input.fileId);
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.edit_content')) {
    return {
      denied: {
        action: 'note.restore.denied',
        targetType: 'file',
        targetId: input.fileId,
        reason: 'missing item.edit_content capability',
        message: 'Forbidden: item.edit_content capability required to restore note version',
      },
    };
  }

  const noteDoc = await tx
    .selectFrom('note_documents')
    .select('file_id')
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', input.fileId)
    .executeTakeFirst();
  if (!noteDoc) {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }

  const versionRow = await tx
    .selectFrom('note_versions')
    .select(['version_num', 'doc_json', 'doc_schema_version'])
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', input.fileId)
    .where('version_num', '=', input.targetVersionNum)
    .executeTakeFirst();

  if (!versionRow) {
    throw new OltpDomainError('VERSION_NOT_FOUND', 404, 'Requested note version not found');
  }
  if (versionRow.doc_schema_version > SUPPORTED_NOTE_DOC_VERSION) {
    throw new OltpDomainError(
      'UNSUPPORTED_DOC_VERSION',
      422,
      'Historical version uses unsupported schema version'
    );
  }

  return saveFilesNote(
    tx,
    user,
    {
      fileId: input.fileId,
      doc: versionRow.doc_json,
      expectedVersion: input.expectedVersion,
      requireExpectedVersion: input.requireExpectedVersion,
      comment: `Restored from v${input.targetVersionNum}`,
      idempotencyKey: input.idempotencyKey,
      actorDisplayName: input.actorDisplayName,
      actorIp: input.actorIp,
      correlationId: input.correlationId,
      auditCapacityPolicy: input.auditCapacityPolicy,
    },
    boss
  );
}

export async function softDeleteFilesNote(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'status'>,
  input: {
    fileId: string;
    expectedVersion?: number;
    requireExpectedVersion?: boolean;
    actorDisplayName?: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<{ ok: true; fileId: string; deletedAt: string } | NoteDeniedResult> {
  const fileRow = await tx
    .selectFrom('files')
    .select(['id', 'folder_id', 'mime_type', 'classification', 'deleted_at'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.fileId)
    .forUpdate()
    .executeTakeFirst();

  const noteDoc = await tx
    .selectFrom('note_documents')
    .select(['file_id', 'current_version_num'])
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', input.fileId)
    .forUpdate()
    .executeTakeFirst();

  const postLockNow = await readDbClockTimestampInTx(tx);
  const access = await resolveTargetAccess(tx, user, 'file', input.fileId, {
    asOf: postLockNow,
  });
  if (
    !fileRow ||
    !noteDoc ||
    fileRow.mime_type !== FILES_NOTE_MIME_TYPE ||
    !access ||
    !access.exists ||
    access.deletedAt !== null
  ) {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }
  await assertNoteNotQuarantined(tx, user.tenantId, input.fileId);
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.delete')) {
    return {
      denied: {
        action: 'note.delete.denied',
        targetType: 'file',
        targetId: input.fileId,
        reason: 'missing item.delete capability',
        message: 'Forbidden: item.delete capability required',
      },
    };
  }
  if (input.requireExpectedVersion && input.expectedVersion === undefined) {
    throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
  }
  if (
    input.expectedVersion !== undefined &&
    noteDoc.current_version_num !== input.expectedVersion
  ) {
    throw new OltpDomainError(
      'VERSION_CONFLICT',
      409,
      `Note version conflict: expected v${input.expectedVersion}, current is v${noteDoc.current_version_num}`,
      {
        details: {
          currentVersion: noteDoc.current_version_num,
          currentVersionNum: noteDoc.current_version_num,
        },
      }
    );
  }

  const now = postLockNow;
  await tx
    .updateTable('files')
    .set({
      deleted_at: now,
      updated_by: user.id,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.fileId)
    .execute();

  const operationId = crypto.randomUUID();
  const scopeSnapshot: AuditScopeSnapshot = {
    tenantId: user.tenantId,
    targetType: 'file',
    targetId: input.fileId,
    actorId: user.id,
    classification: fileRow.classification,
    capturedAt: now.toISOString(),
  };

  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'note.delete',
    targetType: 'file',
    targetId: input.fileId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: { softDeleted: true },
  });

  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'note.deleted',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        fileId: input.fileId,
        actorId: user.id,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  await lockTenantSyncFeed(tx, user.tenantId);
  await tx
    .insertInto('sync_changes')
    .values({
      tenant_id: user.tenantId,
      entity_type: 'file',
      entity_id: input.fileId,
      folder_id: fileRow.folder_id,
      action: 'file.deleted',
      payload_json: {},
    })
    .execute();

  return { ok: true, fileId: input.fileId, deletedAt: now.toISOString() };
}

export interface PrewrittenNoteAttachment {
  attachmentId: string;
  objectKey: string;
  prewriteLeaseToken: string;
}

async function authorizeAndCheckNoteAttachmentInTx(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'status'>,
  input: {
    fileId: string;
    requireIdempotencyKey?: boolean;
  },
  opts: {
    lockRows: boolean;
    idempotencyKey?: string;
    payloadHash: string;
  }
): Promise<
  | { kind: 'denied'; denied: NoteDeniedResult['denied'] }
  | { kind: 'replayed'; record: NoteAttachmentRecord }
  | {
      kind: 'proceed';
      activeUser: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'status'>;
      asOfNow: Date;
      classification: ClassificationLabel;
    }
> {
  // Global lock order: oltp_idempotency -> users (FOR SHARE) -> files/note_documents FOR KEY SHARE.
  if (opts.idempotencyKey) {
    await lockIdempotencyKey(tx, user.tenantId, opts.idempotencyKey);
  }
  const liveActor = await tx
    .selectFrom('users')
    .select(['id', 'tenant_id', 'email', 'status'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', user.id)
    .forShare()
    .executeTakeFirst();
  if (!liveActor || liveActor.status !== 'active') {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'Active user account required to upload note attachment'
    );
  }
  const activeUser = {
    ...user,
    email: liveActor.email,
    status: liveActor.status,
  };

  if (opts.lockRows) {
    await tx
      .selectFrom('files')
      .select('id')
      .where('tenant_id', '=', activeUser.tenantId)
      .where('id', '=', input.fileId)
      .forKeyShare()
      .executeTakeFirst();
    await tx
      .selectFrom('note_documents')
      .select('file_id')
      .where('tenant_id', '=', activeUser.tenantId)
      .where('file_id', '=', input.fileId)
      .forKeyShare()
      .executeTakeFirst();
  }

  const asOfNow = await readDbClockTimestampInTx(tx);
  const access = await resolveTargetAccess(tx, activeUser, 'file', input.fileId, { asOf: asOfNow });
  if (!access || !access.exists || access.deletedAt !== null || access.uploadState !== 'active') {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }
  await assertNoteNotQuarantined(tx, user.tenantId, input.fileId);
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.edit_content')) {
    return {
      kind: 'denied',
      denied: {
        action: 'note.attachment_upload.denied',
        targetType: 'file',
        targetId: input.fileId,
        reason: 'missing item.edit_content capability',
        message: 'Forbidden: item.edit_content required to upload note attachment',
      },
    };
  }

  const noteDoc = await tx
    .selectFrom('note_documents')
    .select('file_id')
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', input.fileId)
    .executeTakeFirst();
  if (!noteDoc) {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }

  if (input.requireIdempotencyKey && !opts.idempotencyKey) {
    throw new OltpDomainError(
      'IDEMPOTENCY_KEY_REQUIRED',
      400,
      'Idempotency-Key header is required'
    );
  }

  if (opts.idempotencyKey) {
    const existingIdem = await readIdempotencyRecordInTx(tx, user.tenantId, opts.idempotencyKey);
    if (existingIdem) {
      assertIdempotencyRecordMatches(existingIdem, {
        actorId: user.id,
        action: 'note.attachment.upload',
        payloadHash: opts.payloadHash,
      });
      const replayAttachmentId =
        typeof existingIdem.result_json.attachmentId === 'string'
          ? existingIdem.result_json.attachmentId
          : '';
      const liveRow = replayAttachmentId
        ? await tx
            .selectFrom('note_attachments')
            .selectAll()
            .where('tenant_id', '=', user.tenantId)
            .where('file_id', '=', input.fileId)
            .where('id', '=', replayAttachmentId)
            .where('deleted_at', 'is', null)
            .executeTakeFirst()
        : undefined;
      if (!liveRow) {
        throw new OltpDomainError('ATTACHMENT_NOT_FOUND', 404, 'Note attachment not found');
      }
      return {
        kind: 'replayed',
        record: {
          id: liveRow.id,
          fileId: liveRow.file_id,
          fileName: liveRow.file_name,
          mimeType: liveRow.mime_type,
          sizeBytes: Number.parseInt(liveRow.size_bytes, 10) || 0,
          contentSha256: liveRow.content_sha256,
          objectKey: liveRow.object_key,
          url: `/v1/oltp/notes/${liveRow.file_id}/attachments/${liveRow.id}`,
          createdAt: toIso(liveRow.created_at),
          replayed: true,
        },
      };
    }
  }

  return {
    kind: 'proceed',
    activeUser,
    asOfNow,
    classification: access.classification,
  };
}

export async function registerNoteAttachment(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'status'>,
  input: {
    fileId: string;
    fileName: string;
    declaredMimeType: string;
    bytes: Uint8Array;
    idempotencyKey?: string;
    requireIdempotencyKey?: boolean;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    prewrittenAttachment?: PrewrittenNoteAttachment;
  },
  boss?: PgBoss
): Promise<NoteAttachmentRecord | NoteDeniedResult> {
  const normalizedDeclaredMime = input.declaredMimeType.split(';')[0]?.trim().toLowerCase() ?? '';
  if (!ALLOWED_ATTACHMENT_MIME_TYPES.has(normalizedDeclaredMime)) {
    throw new OltpDomainError(
      'UNSUPPORTED_MEDIA_TYPE',
      415,
      'Unsupported attachment MIME type; only PNG, JPEG, WebP, and GIF images are allowed'
    );
  }
  if (input.bytes.byteLength === 0 || input.bytes.byteLength > MAX_ATTACHMENT_BYTES) {
    throw new OltpDomainError(
      'PAYLOAD_TOO_LARGE',
      413,
      `Attachment size must be 1..${MAX_ATTACHMENT_BYTES} bytes`
    );
  }

  const detectedMime = detectImageMagicMime(input.bytes);
  if (!detectedMime || detectedMime !== normalizedDeclaredMime) {
    throw new OltpDomainError(
      'MIME_MISMATCH',
      415,
      'Attachment content does not match declared image MIME type'
    );
  }

  const idempotencyKey = input.idempotencyKey?.trim() || undefined;
  const safeName = normalizeAttachmentFileName(input.fileName);
  const sha256 = crypto.createHash('sha256').update(input.bytes).digest('hex');
  const payloadHash = canonicalIdempotencyPayloadHash({
    fileId: input.fileId,
    fileName: safeName,
    mimeType: detectedMime,
    sizeBytes: input.bytes.byteLength,
    contentSha256: sha256,
  });

  const authz = await authorizeAndCheckNoteAttachmentInTx(tx, user, input, {
    lockRows: true,
    idempotencyKey,
    payloadHash,
  });
  if (authz.kind === 'denied') {
    return { denied: authz.denied };
  }
  if (authz.kind === 'replayed') {
    return authz.record;
  }
  const { activeUser, asOfNow, classification } = authz;

  const attachmentId = input.prewrittenAttachment?.attachmentId ?? crypto.randomUUID();
  const objectKey =
    input.prewrittenAttachment?.objectKey ??
    `tenants/${user.tenantId}/note-attachments/${input.fileId}/${attachmentId}`;
  const now = asOfNow;

  if (input.prewrittenAttachment) {
    const leaseReleased = await releasePrewriteBlobDeletionInTx(tx, {
      tenantId: user.tenantId,
      objectKey,
      leaseToken: input.prewrittenAttachment.prewriteLeaseToken,
    });
    if (!leaseReleased) {
      throw new OltpDomainError(
        'ATTACHMENT_PREWRITE_EXPIRED',
        409,
        'Pre-written attachment lease expired; retry upload'
      );
    }
  }

  await tx
    .insertInto('note_attachments')
    .values({
      id: attachmentId,
      tenant_id: user.tenantId,
      file_id: input.fileId,
      file_name: safeName,
      mime_type: detectedMime,
      size_bytes: String(input.bytes.byteLength),
      content_sha256: sha256,
      object_key: objectKey,
      uploaded_by: user.id,
      deleted_at: null,
      created_at: now,
    })
    .execute();

  const operationId = crypto.randomUUID();
  const scopeSnapshot: AuditScopeSnapshot = {
    tenantId: user.tenantId,
    targetType: 'file',
    targetId: input.fileId,
    actorId: user.id,
    classification,
    capturedAt: now.toISOString(),
  };

  await recordAuditLog(tx, {
    tenantId: activeUser.tenantId,
    operationId,
    actorId: activeUser.id,
    actorEmail: activeUser.email,
    actorIp: input.actorIp,
    action: 'note.attachment_upload',
    targetType: 'file',
    targetId: input.fileId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      attachmentId,
      mimeType: detectedMime,
      sizeBytes: input.bytes.byteLength,
    },
  });

  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'note.attachment_uploaded',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        fileId: input.fileId,
        attachmentId,
        mimeType: detectedMime,
        sizeBytes: input.bytes.byteLength,
        actorId: user.id,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  if (idempotencyKey) {
    await insertIdempotencyRecordInTx(tx, {
      tenantId: user.tenantId,
      idempotencyKey,
      actorId: user.id,
      operationId,
      action: 'note.attachment.upload',
      payloadHash,
      resultJson: { attachmentId, fileId: input.fileId },
    });
  }

  return {
    id: attachmentId,
    fileId: input.fileId,
    fileName: safeName,
    mimeType: detectedMime,
    sizeBytes: input.bytes.byteLength,
    contentSha256: sha256,
    objectKey,
    url: `/v1/oltp/notes/${input.fileId}/attachments/${attachmentId}`,
    createdAt: now.toISOString(),
    replayed: false,
  };
}

export interface NoteAttachmentObjectStore {
  putObject(objectKey: string, bytes: Uint8Array, mimeType: string): Promise<void>;
  deleteObject?(objectKey: string): Promise<void>;
}

/**
 * Three-phase outside-transaction note attachment upload (`C-07a` / Issue #44):
 * - Phase 1 (short TX): validate actor/access/quarantine/idempotency/audit capacity and
 *   reserve a crash-safe `storage_blob_deletions` lease (`store_kind = 'note_attachment'`).
 * - Phase 2 (NO TX): write attachment bytes via `noteAttachmentStore.putObject`.
 * - Phase 3 (short TX): re-lock, re-verify actor/access/quarantine/idempotency, release lease,
 *   insert `note_attachments`, audit, outbox, and idempotency record.
 * - Phase 4 (NO TX): best-effort delete orphan object on replay/denied/rollback (with
 *   ambiguous-COMMIT lock-serialized verification before deleting).
 */
const inFlightNoteAttachmentUploads = new Map<string, Promise<unknown>>();

export async function uploadNoteAttachmentWithStore(
  db: Kysely<OltpDatabase>,
  noteAttachmentStore: NoteAttachmentObjectStore,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'status'>,
  input: Parameters<typeof registerNoteAttachment>[2],
  boss?: PgBoss
): Promise<NoteAttachmentRecord | NoteDeniedResult> {
  const idempotencyKey = input.idempotencyKey?.trim() || undefined;
  const run = async (): Promise<NoteAttachmentRecord | NoteDeniedResult> => {
    const normalizedDeclaredMime = input.declaredMimeType.split(';')[0]?.trim().toLowerCase() ?? '';
    if (!ALLOWED_ATTACHMENT_MIME_TYPES.has(normalizedDeclaredMime)) {
      throw new OltpDomainError(
        'UNSUPPORTED_MEDIA_TYPE',
        415,
        'Unsupported attachment MIME type; only PNG, JPEG, WebP, and GIF images are allowed'
      );
    }
    if (input.bytes.byteLength === 0 || input.bytes.byteLength > MAX_ATTACHMENT_BYTES) {
      throw new OltpDomainError(
        'PAYLOAD_TOO_LARGE',
        413,
        `Attachment size must be 1..${MAX_ATTACHMENT_BYTES} bytes`
      );
    }
    const detectedMime = detectImageMagicMime(input.bytes);
    if (!detectedMime || detectedMime !== normalizedDeclaredMime) {
      throw new OltpDomainError(
        'MIME_MISMATCH',
        415,
        'Attachment content does not match declared image MIME type'
      );
    }

    const safeName = normalizeAttachmentFileName(input.fileName);
    const sha256 = crypto.createHash('sha256').update(input.bytes).digest('hex');
    const payloadHash = canonicalIdempotencyPayloadHash({
      fileId: input.fileId,
      fileName: safeName,
      mimeType: detectedMime,
      sizeBytes: input.bytes.byteLength,
      contentSha256: sha256,
    });

    // Phase 1: short validation & pre-write lease reservation tx (zero store I/O).
    // Holds `FOR KEY SHARE` on `files`/`note_documents` so concurrent revocation/expiry
    // serializes cleanly before any object bytes are written.
    const phase1 = await withTenantTransaction(db, user.tenantId, async (tx) => {
      const authz = await authorizeAndCheckNoteAttachmentInTx(tx, user, input, {
        lockRows: true,
        idempotencyKey,
        payloadHash,
      });
      if (authz.kind === 'denied') {
        return { kind: 'denied' as const, denied: authz.denied };
      }
      if (authz.kind === 'replayed') {
        return { kind: 'replayed' as const, record: authz.record };
      }

      await assertAuditCapacityAvailable(tx, user.tenantId, input.auditCapacityPolicy);

      const attachmentId = crypto.randomUUID();
      const objectKey = `tenants/${user.tenantId}/note-attachments/${input.fileId}/${attachmentId}`;
      const prewriteLeaseToken = crypto.randomUUID();
      await reservePrewriteBlobDeletionInTx(
        tx,
        {
          tenantId: user.tenantId,
          storeKind: 'note_attachment',
          sha256,
          objectKey,
          sizeBytes: input.bytes.byteLength,
          leaseToken: prewriteLeaseToken,
        },
        boss
      );

      return {
        kind: 'proceed' as const,
        prewritten: { attachmentId, objectKey, prewriteLeaseToken } satisfies PrewrittenNoteAttachment,
      };
    });

    if (phase1.kind === 'denied') {
      return { denied: phase1.denied };
    }
    if (phase1.kind === 'replayed') {
      return phase1.record;
    }

    const { prewritten } = phase1;

    // Phase 2: write object strictly OUTSIDE any PostgreSQL transaction.
    try {
      await noteAttachmentStore.putObject(prewritten.objectKey, input.bytes, detectedMime);
    } catch (err) {
      await cleanupPrewrittenOrphanObject(db, {
        tenantId: user.tenantId,
        storeKind: 'note_attachment',
        objectKey: prewritten.objectKey,
        leaseToken: prewritten.prewriteLeaseToken,
        noteAttachmentStore,
        boss,
        keepLeasePending: true,
      });
      throw err;
    }

    // Phase 3: short commit TX re-verifying actor/access/quarantine/idempotency & releasing lease.
    let txCallbackCompleted = false;
    try {
      const created = await withTenantTransaction(db, user.tenantId, async (tx) => {
        const out = await registerNoteAttachment(
          tx,
          user,
          {
            ...input,
            prewrittenAttachment: prewritten,
          },
          boss
        );
        txCallbackCompleted = true;
        return out;
      });
      if ('denied' in created || created.replayed) {
        await cleanupPrewrittenOrphanObject(db, {
          tenantId: user.tenantId,
          storeKind: 'note_attachment',
          objectKey: prewritten.objectKey,
          leaseToken: prewritten.prewriteLeaseToken,
          noteAttachmentStore,
          boss,
        });
      }
      return created;
    } catch (err) {
      if (!txCallbackCompleted) {
        // Error occurred inside the transaction callback before PostgreSQL COMMIT.
        await cleanupPrewrittenOrphanObject(db, {
          tenantId: user.tenantId,
          storeKind: 'note_attachment',
          objectKey: prewritten.objectKey,
          leaseToken: prewritten.prewriteLeaseToken,
          noteAttachmentStore,
          boss,
        });
      } else {
        // Transaction callback completed; COMMIT outcome is ambiguous (e.g. lost response).
        // Serialize on the idempotency lock (if present) and pre-write lease row (`FOR UPDATE`)
        // with bounded lock_timeout so an in-flight COMMIT can never be misclassified as rolled back.
        const safeToDelete = await verifyPrewriteOrphanAfterAmbiguousCommit(db, {
          tenantId: user.tenantId,
          storeKind: 'note_attachment',
          objectKey: prewritten.objectKey,
          leaseToken: prewritten.prewriteLeaseToken,
          beforeLock: idempotencyKey
            ? async (tx) => {
                await lockIdempotencyKey(tx, user.tenantId, idempotencyKey);
              }
            : undefined,
        });
        if (safeToDelete) {
          await cleanupPrewrittenOrphanObject(db, {
            tenantId: user.tenantId,
            storeKind: 'note_attachment',
            objectKey: prewritten.objectKey,
            leaseToken: prewritten.prewriteLeaseToken,
            noteAttachmentStore,
            boss,
          });
        }
      }
      throw err;
    }
  };

  if (!idempotencyKey) {
    return run();
  }
  // Serialize concurrent in-process requests sharing the same `(tenantId, idempotencyKey)`
  // without holding a DB transaction open across `putObject`, so duplicate concurrent calls
  // execute `putObject` at most once and the follower replays/conflicts cleanly in Phase 1.
  const singleflightKey = `${user.tenantId}:${idempotencyKey}`;
  while (true) {
    const existing = inFlightNoteAttachmentUploads.get(singleflightKey);
    if (!existing) break;
    await existing.catch(() => undefined);
  }
  const current = run();
  inFlightNoteAttachmentUploads.set(singleflightKey, current);
  try {
    return await current;
  } finally {
    if (inFlightNoteAttachmentUploads.get(singleflightKey) === current) {
      inFlightNoteAttachmentUploads.delete(singleflightKey);
    }
  }
}

export async function getAuthorizedNoteAttachment(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'status'>,
  fileId: string,
  attachmentId: string
): Promise<NoteAttachmentRecord | NoteDeniedResult> {
  const access = await resolveTargetAccess(tx, user, 'file', fileId);
  if (!access || !access.exists || access.deletedAt !== null || access.uploadState !== 'active') {
    throw new OltpDomainError('NOTE_NOT_FOUND', 404, 'Files note not found');
  }
  await assertNoteNotQuarantined(tx, user.tenantId, fileId);
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.preview')) {
    return {
      denied: {
        action: 'note.attachment_read.denied',
        targetType: 'file',
        targetId: fileId,
        reason: 'missing item.preview capability',
        message: 'Forbidden: item.preview required',
      },
    };
  }

  const row = await tx
    .selectFrom('note_attachments')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', fileId)
    .where('id', '=', attachmentId)
    .where('deleted_at', 'is', null)
    .executeTakeFirst();

  if (!row) {
    throw new OltpDomainError('ATTACHMENT_NOT_FOUND', 404, 'Note attachment not found');
  }

  return {
    id: row.id,
    fileId: row.file_id,
    fileName: row.file_name,
    mimeType: row.mime_type,
    sizeBytes: Number.parseInt(row.size_bytes, 10) || 0,
    contentSha256: row.content_sha256,
    objectKey: row.object_key,
    url: `/v1/oltp/notes/${row.file_id}/attachments/${row.id}`,
    createdAt: toIso(row.created_at),
  };
}
