import { Hono } from 'hono';
import { sessionAuthMiddleware } from '../middleware/session-auth';
import { buildAuditLogStmt } from '../services/audit';
import type { ConditionalWriteGuard } from '../services/statement-guard';
import {
  getAuthenticatedUser,
  resolveTargetAccess,
} from '../services/authorization';
import { can } from '../services/capabilities';
import { assertFileNotLocked, FileLockedError } from '../services/file-lock';
import {
  buildR2ObjectKey,
  type FileRow,
  getTenantQuotaStatus,
} from '../services/file-upload-common';
import {
  ContentEngineError,
  resolveContentEngineDlpProfile,
  type InspectionProfile,
} from '../services/content-engine-client';
import { inspectBufferedDeliveryContentWithDlp } from '../services/file-content-access';
import {
  ALLOWED_ATTACHMENT_MIME_TYPES,
  createInitialNoteDoc,
  deriveTitleFromNoteFileName,
  detectImageMagicMime,
  EdgeNoteValidationError,
  FILES_NOTE_MIME_TYPE,
  MAX_EDGE_ATTACHMENT_BYTES,
  MAX_NOTE_DOC_BYTES,
  normalizeNoteFileName,
  SUPPORTED_NOTE_DOC_VERSION,
  validateAndNormalizeNoteDoc,
} from '../services/nobita-note';
import { buildRootFolderDeltaByFolderStmts } from '../services/root-folder-stats';
import { buildSyncChangeStmt } from '../services/sync-changes';
import { emitTenantSyncSignal, extractLastSyncSeq } from '../services/sync-notifier';
import { recordItemTimelineActivity } from '../services/timeline-projection';
import {
  buildUserStorageDeltaStmt,
  getUserStorageQuotaStatus,
} from '../services/user-storage-stats';
import type { ClassificationLabel } from '../types/api';
import type { OidcHonoEnv } from '../types/oidc';
import {
  pickStricterClassification,
  VALID_CLASSIFICATIONS,
} from '../utils/classification';

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

export const noteRoutes = new Hono<OidcHonoEnv>();

noteRoutes.use('*', sessionAuthMiddleware({ required: true }));

function handleNoteError(
  c: {
    json: (
      body: unknown,
      status: 400 | 403 | 404 | 409 | 413 | 415 | 422
    ) => Response;
  },
  err: unknown
): Response {
  if (err instanceof FileLockedError) {
    return c.json(
      { error: 'File is locked', code: err.code, lock: err.lock },
      409
    );
  }
  if (err instanceof EdgeNoteValidationError) {
    return c.json({ error: err.message, code: err.code }, err.status);
  }
  throw err;
}

async function checkStorageQuotaForPositiveDelta(
  db: D1Database,
  tenantId: string,
  ownerUserId: string,
  deltaBytes: number
): Promise<
  | { ok: true }
  | { ok: false; status: 413; body: { error: string; code: 'QUOTA_EXCEEDED' | 'USER_QUOTA_EXCEEDED' } }
> {
  if (deltaBytes <= 0) {
    return { ok: true };
  }
  const quota = await getTenantQuotaStatus(db, tenantId);
  if (quota.usedBytes + deltaBytes > quota.quotaBytes) {
    return {
      ok: false,
      status: 413,
      body: {
        error: `Tenant storage quota exceeded (remaining ${quota.remainingBytes} bytes)`,
        code: 'QUOTA_EXCEEDED',
      },
    };
  }
  const userQuota = await getUserStorageQuotaStatus(db, tenantId, ownerUserId);
  if (
    userQuota.quotaBytes !== null &&
    userQuota.usedBytes + deltaBytes > userQuota.quotaBytes
  ) {
    const remainingBytes = Math.max(0, userQuota.quotaBytes - userQuota.usedBytes);
    return {
      ok: false,
      status: 413,
      body: {
        error: `Personal storage quota exceeded (remaining ${remainingBytes} bytes)`,
        code: 'USER_QUOTA_EXCEEDED',
      },
    };
  }
  return { ok: true };
}

function buildStorageDeltaStatements(
  db: D1Database,
  input: {
    tenantId: string;
    ownerUserId: string;
    folderId: string | null;
    classification: ClassificationLabel;
    deltaBytes: number;
    nowIso: string;
  },
  guard?: ConditionalWriteGuard
): D1PreparedStatement[] {
  const tenantStatsStmt = guard
    ? db
        .prepare(
          `INSERT INTO tenant_storage_stats (tenant_id, classification, file_count, total_bytes, updated_at)
           SELECT ?, ?, 0, MAX(0, ?), ?
            WHERE ${guard.sql}
           ON CONFLICT (tenant_id, classification)
           DO UPDATE SET total_bytes = MAX(0, total_bytes + ?),
                         updated_at = excluded.updated_at`
        )
        .bind(
          input.tenantId,
          input.classification,
          input.deltaBytes,
          input.nowIso,
          ...(guard.bindings ?? []),
          input.deltaBytes
        )
    : db
        .prepare(
          `INSERT INTO tenant_storage_stats (tenant_id, classification, file_count, total_bytes, updated_at)
           VALUES (?, ?, 0, ?, ?)
           ON CONFLICT (tenant_id, classification)
           DO UPDATE SET total_bytes = MAX(0, total_bytes + ?),
                         updated_at = excluded.updated_at`
        )
        .bind(
          input.tenantId,
          input.classification,
          Math.max(0, input.deltaBytes),
          input.nowIso,
          input.deltaBytes
        );

  return [
    tenantStatsStmt,
    buildUserStorageDeltaStmt(
      db,
      {
        tenantId: input.tenantId,
        userId: input.ownerUserId,
        countDelta: 0,
        bytesDelta: input.deltaBytes,
        nowIso: input.nowIso,
      },
      guard
    ),
    ...(input.folderId
      ? buildRootFolderDeltaByFolderStmts(
          db,
          {
            tenantId: input.tenantId,
            folderId: input.folderId,
            countDelta: 0,
            bytesDelta: input.deltaBytes,
            nowIso: input.nowIso,
          },
          guard
        )
      : []),
  ];
}

async function resolveNoteWatermarkPolicy(
  db: D1Database,
  tenantId: string,
  userEmail: string,
  capabilities: readonly string[],
  classification: ClassificationLabel,
  nowIso: string
): Promise<{ requireWatermark: boolean; watermarkText: string | null }> {
  const canDownload = capabilities.includes('item.download');
  const policyRow = await db
    .prepare(
      `SELECT COALESCE(require_watermark_confidential, 1) AS require_wm
         FROM tenant_policies
        WHERE tenant_id = ?`
    )
    .bind(tenantId)
    .first<{ require_wm: number }>();
  const requireWmConfidential = (policyRow?.require_wm ?? 1) === 1;
  const requireWatermark =
    !canDownload || (requireWmConfidential && classification === 'confidential');
  return {
    requireWatermark,
    watermarkText: requireWatermark ? `${userEmail} • ${nowIso}` : null,
  };
}

async function inspectStoredNoteForDelivery(
  env: OidcHonoEnv['Bindings'],
  user: ReturnType<typeof getAuthenticatedUser>,
  fileRow: Pick<FileRow, 'id' | 'name' | 'mime_type' | 'classification'>,
  payload: { rawBytes: Uint8Array },
  nowIso: string
) {
  const profileCheck = await resolveNoteDeliveryDlpProfile(
    env,
    user,
    fileRow.id,
    nowIso
  );
  if (!profileCheck.ok) {
    return profileCheck;
  }
  return inspectBufferedDeliveryContentWithDlp({
    env,
    tenantId: user.tenantId,
    actor: user,
    fileId: fileRow.id,
    intent: 'preview',
    fileName: fileRow.name,
    contentType: fileRow.mime_type,
    classification: fileRow.classification,
    profile: profileCheck.profile,
    nowIso,
    bytes: payload.rawBytes,
    knownByteLength: payload.rawBytes.byteLength,
  });
}

async function resolveNoteDeliveryDlpProfile(
  env: OidcHonoEnv['Bindings'],
  user: ReturnType<typeof getAuthenticatedUser>,
  fileId: string,
  nowIso: string
): Promise<
  | { ok: true; profile: InspectionProfile }
  | { ok: false; status: 500; body: { error: string; code: string } }
> {
  try {
    return {
      ok: true,
      profile: resolveContentEngineDlpProfile(
        env.CONTENT_ENGINE_DLP_PROFILE,
        'not-required'
      ),
    };
  } catch (err) {
    const normalized =
      err instanceof ContentEngineError
        ? err
        : new ContentEngineError('INVALID_CONFIG', 500, 'invalid DLP profile configuration');
    await env.DB.batch([
      buildAuditLogStmt(env.DB, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: user.ipAddress,
        action: 'file.content_delivery_blocked',
        targetType: 'file',
        targetId: fileId,
        status: 'blocked',
        metadata: {
          intent: 'preview',
          reason: 'dlp_invalid_config',
          errorCode: normalized.code,
        },
        nowIso,
      }),
    ]);
    return {
      ok: false,
      status: 500,
      body: { error: normalized.message, code: normalized.code },
    };
  }
}

async function readR2NotePayload(
  bucket: R2Bucket,
  r2ObjectKey: string
): Promise<{
  rawBytes: Uint8Array;
  rawText: string;
  doc: Record<string, unknown>;
  docSchemaVersion: number;
  unsupportedVersion: boolean;
}> {
  const obj = await bucket.get(r2ObjectKey);
  if (!obj) {
    throw new EdgeNoteValidationError(
      404,
      'NOTE_CONTENT_MISSING',
      'Stored note content not found'
    );
  }
  const rawBytes = new Uint8Array(await obj.arrayBuffer());
  const rawText = utf8Decoder.decode(rawBytes);
  let parsedRaw: Record<string, unknown>;
  try {
    parsedRaw = JSON.parse(rawText) as Record<string, unknown>;
  } catch {
    throw new EdgeNoteValidationError(
      422,
      'CORRUPT_NOTE_JSON',
      'Stored note content is not valid JSON'
    );
  }
  const rawVer =
    typeof parsedRaw?.version === 'number' && Number.isFinite(parsedRaw.version)
      ? parsedRaw.version
      : SUPPORTED_NOTE_DOC_VERSION;
  const unsupportedVersion = rawVer > SUPPORTED_NOTE_DOC_VERSION;
  return {
    rawBytes,
    rawText,
    doc: parsedRaw,
    docSchemaVersion: rawVer,
    unsupportedVersion,
  };
}

/** POST /api/notes — Create a new `.nobita.json` Files Note in D1 + R2 */
noteRoutes.post('/', async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const user = getAuthenticatedUser(c);
  const rawText = await c.req.text();
  if (utf8Encoder.encode(rawText).byteLength > MAX_NOTE_DOC_BYTES + 16_384) {
    return c.json({ error: 'Note request body too large', code: 'NOTE_TOO_LARGE' }, 413);
  }

  let body: {
    folderId?: unknown;
    name?: unknown;
    doc?: unknown;
    classification?: unknown;
  } | null;
  try {
    body = JSON.parse(rawText) as {
      folderId?: unknown;
      name?: unknown;
      doc?: unknown;
      classification?: unknown;
    } | null;
  } catch {
    body = null;
  }

  if (!body || typeof body.folderId !== 'string' || !body.folderId.trim()) {
    return c.json(
      { error: 'Target folderId is required', code: 'FOLDER_ID_REQUIRED' },
      400
    );
  }
  const folderId = body.folderId.trim();

  let requestedClassification: ClassificationLabel | undefined;
  if (body.classification !== undefined) {
    if (
      typeof body.classification !== 'string' ||
      !VALID_CLASSIFICATIONS.has(body.classification as ClassificationLabel)
    ) {
      return c.json({ error: 'Invalid classification', code: 'INVALID_REQUEST' }, 400);
    }
    requestedClassification = body.classification as ClassificationLabel;
  }

  try {
    const name = normalizeNoteFileName(body.name);
    const title = deriveTitleFromNoteFileName(name);
    const folderAccess = await resolveTargetAccess(
      c.env.DB,
      user,
      'folder',
      folderId
    );
    if (!folderAccess || folderAccess.deletedAt !== null) {
      return c.json({ error: 'Target folder not found', code: 'FOLDER_NOT_FOUND' }, 404);
    }
    if (!can(folderAccess.capabilities, 'item.upload_new')) {
      return c.json({ error: 'Forbidden', code: 'FORBIDDEN' }, 403);
    }

    let classification = requestedClassification
      ? pickStricterClassification(folderAccess.classification, requestedClassification)
      : folderAccess.classification;

    const ancClassRow = await c.env.DB.prepare(
      `SELECT MAX(CASE f.classification
         WHEN 'confidential' THEN 3
         WHEN 'internal' THEN 2
         WHEN 'public' THEN 1
         ELSE 0
       END) AS max_cls
         FROM folder_closures fc
         JOIN folders f ON f.id = fc.ancestor_id
        WHERE fc.tenant_id = ? AND fc.descendant_id = ?`
    )
      .bind(user.tenantId, folderId)
      .first<{ max_cls: number | null }>();
    const mapCls: Record<number, ClassificationLabel> = {
      0: 'unset',
      1: 'public',
      2: 'internal',
      3: 'confidential',
    };
    const ancLabel = ancClassRow?.max_cls
      ? (mapCls[ancClassRow.max_cls] ?? 'unset')
      : 'unset';
    classification = pickStricterClassification(classification, ancLabel);

    const existing = await c.env.DB.prepare(
      `SELECT id
         FROM files
        WHERE tenant_id = ?
          AND folder_id = ?
          AND name = ?
          AND deleted_at IS NULL
          AND upload_state = 'active'`
    )
      .bind(user.tenantId, folderId, name)
      .first<{ id: string }>();

    if (existing) {
      return c.json(
        {
          error: `File "${name}" already exists in this folder`,
          code: 'NAME_CONFLICT',
        },
        409
      );
    }

    const fileId = crypto.randomUUID();
    const versionId = crypto.randomUUID();
    const initialRaw =
      body.doc !== undefined ? body.doc : createInitialNoteDoc(title, fileId);
    const validated = await validateAndNormalizeNoteDoc(initialRaw, {
      fileId,
      expectedTitle: title,
    });

    const sizeBytes = validated.sizeBytes;
    const quotaCheck = await checkStorageQuotaForPositiveDelta(
      c.env.DB,
      user.tenantId,
      user.id,
      sizeBytes
    );
    if (!quotaCheck.ok) {
      return c.json(quotaCheck.body, quotaCheck.status);
    }

    const nowIso = new Date().toISOString();
    const r2ObjectKey = buildR2ObjectKey(user.tenantId, fileId, 1);

    await c.env.BUCKET.put(r2ObjectKey, validated.serializedJson, {
      httpMetadata: { contentType: FILES_NOTE_MIME_TYPE },
      customMetadata: {
        tenantId: user.tenantId,
        fileId,
        versionNum: '1',
        contentSha256: validated.contentSha256,
      },
    });

    const statements: D1PreparedStatement[] = [
      c.env.DB.prepare(
        `INSERT INTO files (
           id, tenant_id, folder_id, name, extension, mime_type, size_bytes,
           upload_state, current_version_id, current_version_num, classification,
           content_excerpt, created_by, updated_by, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, 1, ?, ?, ?, ?, ?, ?)`
      ).bind(
        fileId,
        user.tenantId,
        folderId,
        name,
        'nobita.json',
        FILES_NOTE_MIME_TYPE,
        sizeBytes,
        versionId,
        classification,
        validated.plainTextExcerpt,
        user.id,
        user.id,
        nowIso,
        nowIso
      ),
      c.env.DB.prepare(
        `INSERT INTO file_versions (
           id, tenant_id, file_id, version_num, r2_object_key, r2_upload_id,
           size_bytes, mime_type, upload_status, uploaded_by, created_at
         ) VALUES (?, ?, ?, 1, ?, NULL, ?, ?, 'completed', ?, ?)`
      ).bind(
        versionId,
        user.tenantId,
        fileId,
        r2ObjectKey,
        sizeBytes,
        FILES_NOTE_MIME_TYPE,
        user.id,
        nowIso
      ),
      c.env.DB.prepare(
        `INSERT INTO files_fts (file_id, tenant_id, classification, name, extension, ai_reason, content_excerpt)
         VALUES (?, ?, ?, ?, ?, '', ?)`
      ).bind(
        fileId,
        user.tenantId,
        classification,
        name,
        'nobita.json',
        validated.plainTextExcerpt
      ),
      c.env.DB.prepare(
        `INSERT INTO tenant_storage_stats (tenant_id, classification, file_count, total_bytes, updated_at)
         VALUES (?, ?, 1, ?, ?)
         ON CONFLICT (tenant_id, classification)
         DO UPDATE SET file_count = file_count + 1,
                       total_bytes = total_bytes + ?,
                       updated_at = excluded.updated_at`
      ).bind(user.tenantId, classification, sizeBytes, nowIso, sizeBytes),
      buildUserStorageDeltaStmt(c.env.DB, {
        tenantId: user.tenantId,
        userId: user.id,
        countDelta: 1,
        bytesDelta: sizeBytes,
        nowIso,
      }),
      ...buildRootFolderDeltaByFolderStmts(c.env.DB, {
        tenantId: user.tenantId,
        folderId,
        countDelta: 1,
        bytesDelta: sizeBytes,
        nowIso,
      }),
      buildAuditLogStmt(c.env.DB, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: user.ipAddress,
        action: 'note.create',
        targetType: 'file',
        targetId: fileId,
        classificationSnapshot: classification,
        metadata: {
          name,
          folderId,
          sizeBytes,
          contentSha256: validated.contentSha256,
        },
        nowIso,
      }),
      buildSyncChangeStmt(c.env.DB, {
        tenantId: user.tenantId,
        entityType: 'file',
        entityId: fileId,
        folderId,
        action: 'file.upload_complete',
        payload: {
          name,
          extension: 'nobita.json',
          folderId,
          sizeBytes,
          mimeType: FILES_NOTE_MIME_TYPE,
          currentVersionNum: 1,
          metaVersion: 1,
          classification,
          updatedAt: nowIso,
        },
        nowIso,
      }),
    ];

    let batchResults: D1Result[];
    try {
      batchResults = await c.env.DB.batch(statements);
    } catch (err) {
      await c.env.BUCKET.delete(r2ObjectKey).catch(() => {});
      if (((err as Error).message ?? '').includes('UNIQUE constraint failed')) {
        return c.json(
          {
            error: `File "${name}" already exists in this folder`,
            code: 'NAME_CONFLICT',
          },
          409
        );
      }
      throw err;
    }

    await emitTenantSyncSignal(c, {
      tenantId: user.tenantId,
      seq: extractLastSyncSeq(batchResults),
      eventKind: 'note.create',
      scopeFolderIds: [folderId],
    });

    await recordItemTimelineActivity(c.env.DB, {
      tenantId: user.tenantId,
      itemType: 'file',
      itemId: fileId,
      eventType: 'note.create',
      actorKind: 'user',
      actorId: user.id,
      actorLabel: user.displayName ?? user.email,
      summary: `Files ノート「${name}」を作成しました`,
      metadata: { fileName: name },
      sourceEventId: `note.create:${fileId}`,
      nowIso,
    }).catch((err) => {
      console.warn('[notes] failed to project timeline activity:', err);
    });

    const createdFile = await c.env.DB.prepare(
      'SELECT * FROM files WHERE tenant_id = ? AND id = ?'
    )
      .bind(user.tenantId, fileId)
      .first<FileRow>();
    const watermark = await resolveNoteWatermarkPolicy(
      c.env.DB,
      user.tenantId,
      user.email,
      folderAccess.capabilities,
      classification,
      nowIso
    );

    return c.json(
      {
        file: createdFile,
        note: {
          fileId,
          docSchemaVersion: SUPPORTED_NOTE_DOC_VERSION,
          currentVersionNum: 1,
          doc: validated.doc,
          contentSha256: validated.contentSha256,
          sizeBytes,
          unsupportedVersion: false,
          rawBytesPreserved: false,
          updatedBy: user.id,
          updatedAt: nowIso,
        },
        permissions: {
          effectiveRole: folderAccess.effectiveRole,
          capabilities: folderAccess.capabilities,
          canEdit: can(folderAccess.capabilities, 'item.edit_content'),
          canUploadAttachment: can(folderAccess.capabilities, 'item.edit_content'),
          canDelete: can(folderAccess.capabilities, 'item.delete'),
        },
        requireWatermark: watermark.requireWatermark,
        watermarkText: watermark.watermarkText,
      },
      201
    );
  } catch (err) {
    return handleNoteError(c, err);
  }
});

/** GET /api/notes/:fileId — Load current note document & host permissions */
noteRoutes.get('/:fileId', async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const user = getAuthenticatedUser(c);
  const fileId = c.req.param('fileId');

  const access = await resolveTargetAccess(c.env.DB, user, 'file', fileId);
  if (
    !access ||
    !access.exists ||
    access.deletedAt !== null ||
    access.uploadState !== 'active'
  ) {
    return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
  }
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.preview')) {
    return c.json({ error: 'Forbidden', code: 'FORBIDDEN' }, 403);
  }

  const fileRow = await c.env.DB.prepare(
    `SELECT f.*, v.r2_object_key
       FROM files f
       LEFT JOIN file_versions v
         ON v.tenant_id = f.tenant_id
        AND v.id = f.current_version_id
      WHERE f.tenant_id = ? AND f.id = ? AND f.deleted_at IS NULL AND f.mime_type = ?`
  )
    .bind(user.tenantId, fileId, FILES_NOTE_MIME_TYPE)
    .first<FileRow & { r2_object_key: string | null }>();

  if (!fileRow || !fileRow.r2_object_key) {
    return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
  }

  const nowIso = new Date().toISOString();

  try {
    const payload = await readR2NotePayload(c.env.BUCKET, fileRow.r2_object_key);
    const dlpCheck = await inspectStoredNoteForDelivery(
      c.env,
      user,
      fileRow,
      payload,
      nowIso
    );
    if (!dlpCheck.ok) {
      return c.json(dlpCheck.body, dlpCheck.status);
    }

    const canEdit =
      !payload.unsupportedVersion && can(access.capabilities, 'item.edit_content');
    const returnedFile =
      dlpCheck.classification === fileRow.classification
        ? fileRow
        : { ...fileRow, classification: dlpCheck.classification };
    const watermark = await resolveNoteWatermarkPolicy(
      c.env.DB,
      user.tenantId,
      user.email,
      access.capabilities,
      returnedFile.classification,
      nowIso
    );

    return c.json({
      file: returnedFile,
      note: {
        fileId: fileRow.id,
        docSchemaVersion: payload.docSchemaVersion,
        currentVersionNum: fileRow.current_version_num,
        doc: payload.doc,
        sizeBytes: fileRow.size_bytes,
        unsupportedVersion: payload.unsupportedVersion,
        rawBytesPreserved: payload.unsupportedVersion,
        updatedBy: fileRow.updated_by,
        updatedAt: fileRow.updated_at,
      },
      permissions: {
        effectiveRole: access.effectiveRole,
        capabilities: access.capabilities,
        canEdit,
        canUploadAttachment: canEdit,
        canDelete: can(access.capabilities, 'item.delete'),
      },
      requireWatermark: watermark.requireWatermark,
      watermarkText: watermark.watermarkText,
    });
  } catch (err) {
    return handleNoteError(c, err);
  }
});

/** PUT /api/notes/:fileId — Save a new version of a Files Note with optimistic concurrency */
noteRoutes.put('/:fileId', async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const user = getAuthenticatedUser(c);
  const fileId = c.req.param('fileId');

  const rawText = await c.req.text();
  if (utf8Encoder.encode(rawText).byteLength > MAX_NOTE_DOC_BYTES + 16_384) {
    return c.json({ error: 'Note request body too large', code: 'NOTE_TOO_LARGE' }, 413);
  }

  let body: { doc?: unknown; expectedVersion?: unknown } | null;
  try {
    body = JSON.parse(rawText) as {
      doc?: unknown;
      expectedVersion?: unknown;
    } | null;
  } catch {
    body = null;
  }
  if (!body || body.doc === undefined) {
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

  const access = await resolveTargetAccess(c.env.DB, user, 'file', fileId);
  if (
    !access ||
    !access.exists ||
    access.deletedAt !== null ||
    access.uploadState !== 'active'
  ) {
    return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
  }
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.edit_content')) {
    await c.env.DB.batch([
      buildAuditLogStmt(c.env.DB, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: user.ipAddress,
        action: 'note.update.denied',
        targetType: 'file',
        targetId: fileId,
        classificationSnapshot: access.classification,
        status: 'blocked',
        metadata: { reason: 'missing item.edit_content' },
        nowIso: new Date().toISOString(),
      }),
    ]).catch(() => {});
    return c.json({ error: 'Forbidden', code: 'FORBIDDEN' }, 403);
  }
  let activeAccess = access;

  try {
    await assertFileNotLocked(c.env, fileId);

    const fileRow = await c.env.DB.prepare(
      `SELECT f.*, v.r2_object_key, v.size_bytes AS current_version_size_bytes
         FROM files f
         LEFT JOIN file_versions v
           ON v.tenant_id = f.tenant_id
          AND v.id = f.current_version_id
        WHERE f.tenant_id = ? AND f.id = ? AND f.deleted_at IS NULL AND f.mime_type = ?`
    )
      .bind(user.tenantId, fileId, FILES_NOTE_MIME_TYPE)
      .first<
        FileRow & {
          r2_object_key: string | null;
          current_version_size_bytes: number | null;
        }
      >();

    if (!fileRow || !fileRow.r2_object_key) {
      return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
    }

    const currentPayload = await readR2NotePayload(c.env.BUCKET, fileRow.r2_object_key);
    if (currentPayload.unsupportedVersion) {
      return c.json(
        {
          error: 'Stored note uses a newer schema version and cannot be overwritten',
          code: 'UNSUPPORTED_DOC_VERSION',
        },
        422
      );
    }

    if (
      expectedVersion !== undefined &&
      expectedVersion !== fileRow.current_version_num
    ) {
      const dlpCheck = await inspectStoredNoteForDelivery(
        c.env,
        user,
        fileRow,
        currentPayload,
        new Date().toISOString()
      );
      if (!dlpCheck.ok) {
        return c.json(dlpCheck.body, dlpCheck.status);
      }
      return c.json(
        {
          error: `Version conflict: expected v${expectedVersion}, current is v${fileRow.current_version_num}`,
          code: 'VERSION_CONFLICT',
          currentVersionNum: fileRow.current_version_num,
          currentDoc: currentPayload.doc,
          currentUpdatedAt: fileRow.updated_at,
          currentUpdatedBy: fileRow.updated_by,
        },
        409
      );
    }

    const validated = await validateAndNormalizeNoteDoc(body.doc, {
      fileId,
      expectedTitle: deriveTitleFromNoteFileName(fileRow.name),
    });

    const newSizeBytes = validated.sizeBytes;
    const prevJsonSizeBytes = fileRow.current_version_size_bytes ?? fileRow.size_bytes;
    const netDeltaBytes = newSizeBytes - prevJsonSizeBytes;
    const nextTotalFileSizeBytes = Math.max(
      newSizeBytes,
      fileRow.size_bytes + netDeltaBytes
    );
    const quotaCheck = await checkStorageQuotaForPositiveDelta(
      c.env.DB,
      user.tenantId,
      fileRow.created_by,
      netDeltaBytes
    );
    if (!quotaCheck.ok) {
      return c.json(quotaCheck.body, quotaCheck.status);
    }

    const prevVersionNum = fileRow.current_version_num;
    const nextVersionNum = prevVersionNum + 1;
    const nextVersionId = crypto.randomUUID();
    const nextR2Key = `tenants/${user.tenantId}/objects/${fileId}/v${nextVersionNum}-${nextVersionId}`;
    const nowIso = new Date().toISOString();

    await c.env.BUCKET.put(nextR2Key, validated.serializedJson, {
      httpMetadata: { contentType: FILES_NOTE_MIME_TYPE },
      customMetadata: {
        tenantId: user.tenantId,
        fileId,
        versionNum: String(nextVersionNum),
        contentSha256: validated.contentSha256,
      },
    });

    const savedVersionGuard: ConditionalWriteGuard = {
      sql: 'EXISTS (SELECT 1 FROM file_versions WHERE id = ?)',
      bindings: [nextVersionId],
    };

    const buildSaveStatements = (
      row: FileRow & { r2_object_key?: string | null; current_version_size_bytes?: number | null }
    ): D1PreparedStatement[] => {
      const nextMetaVersion = row.meta_version + 1;
      const rowTotalSizeBytes = Math.max(
        newSizeBytes,
        row.size_bytes + netDeltaBytes
      );
      return [
        c.env.DB.prepare(
          `UPDATE files
              SET size_bytes = MAX(?, size_bytes + ?),
                  current_version_id = ?,
                  current_version_num = ?,
                  content_excerpt = ?,
                  meta_version = meta_version + 1,
                  updated_by = ?,
                  updated_at = ?
            WHERE tenant_id = ?
              AND id = ?
              AND current_version_num = ?
              AND meta_version = ?
              AND deleted_at IS NULL`
        ).bind(
          newSizeBytes,
          netDeltaBytes,
          nextVersionId,
          nextVersionNum,
          validated.plainTextExcerpt,
          user.id,
          nowIso,
          user.tenantId,
          fileId,
          prevVersionNum,
          row.meta_version
        ),
        c.env.DB.prepare(
          `INSERT INTO file_versions (
             id, tenant_id, file_id, version_num, r2_object_key, r2_upload_id,
             size_bytes, mime_type, upload_status, uploaded_by, created_at
           )
           SELECT ?, ?, ?, ?, ?, NULL, ?, ?, 'completed', ?, ?
             FROM files
            WHERE tenant_id = ?
              AND id = ?
              AND deleted_at IS NULL
              AND upload_state = 'active'
              AND current_version_id = ?
              AND current_version_num = ?
              AND meta_version = ?`
        ).bind(
          nextVersionId,
          user.tenantId,
          fileId,
          nextVersionNum,
          nextR2Key,
          newSizeBytes,
          FILES_NOTE_MIME_TYPE,
          user.id,
          nowIso,
          user.tenantId,
          fileId,
          nextVersionId,
          nextVersionNum,
          nextMetaVersion
        ),
        c.env.DB.prepare(
          `DELETE FROM files_fts
            WHERE file_id = ? AND EXISTS (SELECT 1 FROM file_versions WHERE id = ?)`
        ).bind(fileId, nextVersionId),
        c.env.DB.prepare(
          `INSERT INTO files_fts (file_id, tenant_id, classification, name, extension, ai_reason, content_excerpt)
           SELECT ?, ?, ?, ?, ?, ?, ?
            WHERE EXISTS (SELECT 1 FROM file_versions WHERE id = ?)`
        ).bind(
          fileId,
          user.tenantId,
          row.classification,
          row.name,
          row.extension ?? 'nobita.json',
          row.ai_reason ?? '',
          validated.plainTextExcerpt,
          nextVersionId
        ),
        ...buildStorageDeltaStatements(
          c.env.DB,
          {
            tenantId: user.tenantId,
            ownerUserId: row.created_by,
            folderId: row.folder_id,
            classification: row.classification,
            deltaBytes: netDeltaBytes,
            nowIso,
          },
          savedVersionGuard
        ),
        buildAuditLogStmt(
          c.env.DB,
          {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: user.ipAddress,
            action: 'note.update',
            targetType: 'file',
            targetId: fileId,
            classificationSnapshot: row.classification,
            metadata: {
              previousVersionNum: prevVersionNum,
              versionNum: nextVersionNum,
              sizeBytes: newSizeBytes,
              totalSizeBytes: rowTotalSizeBytes,
              contentSha256: validated.contentSha256,
            },
            nowIso,
          },
          savedVersionGuard
        ),
        buildSyncChangeStmt(
          c.env.DB,
          {
            tenantId: user.tenantId,
            entityType: 'file',
            entityId: fileId,
            folderId: row.folder_id,
            action: 'file.version_finalized',
            payload: {
              name: row.name,
              mimeType: FILES_NOTE_MIME_TYPE,
              versionId: nextVersionId,
              sizeBytes: rowTotalSizeBytes,
              currentVersionNum: nextVersionNum,
              metaVersion: nextMetaVersion,
              updatedAt: nowIso,
            },
            nowIso,
          },
          savedVersionGuard
        ),
      ];
    };

    const respondSaveConflictOrNotFound = async () => {
      const refreshedAccess = await resolveTargetAccess(c.env.DB, user, 'file', fileId);
      if (
        !refreshedAccess ||
        !refreshedAccess.exists ||
        refreshedAccess.deletedAt !== null ||
        refreshedAccess.uploadState !== 'active'
      ) {
        return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
      }
      if (
        refreshedAccess.accessMode !== 'full' ||
        !can(refreshedAccess.capabilities, 'item.preview') ||
        !can(refreshedAccess.capabilities, 'item.edit_content')
      ) {
        await c.env.DB.batch([
          buildAuditLogStmt(c.env.DB, {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: user.ipAddress,
            action: 'note.update.denied',
            targetType: 'file',
            targetId: fileId,
            classificationSnapshot: refreshedAccess.classification,
            status: 'blocked',
            metadata: {
              reason: !can(refreshedAccess.capabilities, 'item.preview')
                ? 'missing item.preview'
                : 'missing item.edit_content',
            },
            nowIso: new Date().toISOString(),
          }),
        ]).catch(() => {});
        return c.json({ error: 'Forbidden', code: 'FORBIDDEN' }, 403);
      }

      const latestFile = await c.env.DB.prepare(
        `SELECT f.*, v.r2_object_key
           FROM files f
           LEFT JOIN file_versions v
             ON v.tenant_id = f.tenant_id
            AND v.id = f.current_version_id
          WHERE f.tenant_id = ? AND f.id = ? AND f.mime_type = ?`
      )
        .bind(user.tenantId, fileId, FILES_NOTE_MIME_TYPE)
        .first<FileRow & { r2_object_key: string | null }>();
      if (
        !latestFile ||
        latestFile.deleted_at !== null ||
        latestFile.upload_state !== 'active'
      ) {
        return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
      }
      const latestPayload = latestFile.r2_object_key
        ? await readR2NotePayload(c.env.BUCKET, latestFile.r2_object_key).catch(
            () => null
          )
        : null;
      const deliveredPayload = latestPayload ?? currentPayload;
      const dlpCheck = await inspectStoredNoteForDelivery(
        c.env,
        user,
        latestFile,
        deliveredPayload,
        new Date().toISOString()
      );
      if (!dlpCheck.ok) {
        return c.json(dlpCheck.body, dlpCheck.status);
      }
      return c.json(
        {
          error: 'Version conflict during save',
          code: 'VERSION_CONFLICT',
          currentVersionNum: latestFile.current_version_num,
          currentDoc: deliveredPayload.doc,
          currentUpdatedAt: latestFile.updated_at,
          currentUpdatedBy: latestFile.updated_by,
        },
        409
      );
    };

    const MAX_META_RETRIES = 2;
    let activeFileRow: FileRow & {
      r2_object_key: string | null;
      current_version_size_bytes: number | null;
    } = fileRow;
    let batchResults: D1Result[] = [];
    let saved = false;

    for (let attempt = 0; attempt <= MAX_META_RETRIES; attempt += 1) {
      try {
        batchResults = await c.env.DB.batch(buildSaveStatements(activeFileRow));
      } catch (err) {
        await c.env.BUCKET.delete(nextR2Key).catch(() => {});
        const errMessage = err instanceof Error ? err.message : String(err);
        if (/UNIQUE constraint failed/i.test(errMessage)) {
          const latestState = await c.env.DB.prepare(
            `SELECT current_version_num, deleted_at
               FROM files
              WHERE tenant_id = ? AND id = ?`
          )
            .bind(user.tenantId, fileId)
            .first<{ current_version_num: number; deleted_at: string | null }>();
          if (
            !latestState ||
            latestState.deleted_at !== null ||
            latestState.current_version_num !== prevVersionNum
          ) {
            return respondSaveConflictOrNotFound();
          }
        }
        throw err;
      }

      if ((batchResults[0]?.meta?.changes ?? 0) > 0) {
        saved = true;
        break;
      }

      if (attempt < MAX_META_RETRIES) {
        const latestMeta = await c.env.DB.prepare(
          `SELECT f.*, v.r2_object_key, v.size_bytes AS current_version_size_bytes
             FROM files f
             LEFT JOIN file_versions v
               ON v.tenant_id = f.tenant_id
              AND v.id = f.current_version_id
            WHERE f.tenant_id = ? AND f.id = ? AND f.mime_type = ?`
        )
          .bind(user.tenantId, fileId, FILES_NOTE_MIME_TYPE)
          .first<
            FileRow & {
              r2_object_key: string | null;
              current_version_size_bytes: number | null;
            }
          >();
        if (
          latestMeta &&
          latestMeta.deleted_at === null &&
          latestMeta.upload_state === 'active' &&
          latestMeta.current_version_num === prevVersionNum &&
          latestMeta.meta_version !== activeFileRow.meta_version
        ) {
          const refreshedAccess = await resolveTargetAccess(c.env.DB, user, 'file', fileId);
          if (
            !refreshedAccess ||
            !refreshedAccess.exists ||
            refreshedAccess.deletedAt !== null ||
            refreshedAccess.uploadState !== 'active'
          ) {
            await c.env.BUCKET.delete(nextR2Key).catch(() => {});
            return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
          }
          if (
            refreshedAccess.accessMode !== 'full' ||
            !can(refreshedAccess.capabilities, 'item.edit_content')
          ) {
            await c.env.BUCKET.delete(nextR2Key).catch(() => {});
            await c.env.DB.batch([
              buildAuditLogStmt(c.env.DB, {
                tenantId: user.tenantId,
                actorId: user.id,
                actorEmail: user.email,
                actorIp: user.ipAddress,
                action: 'note.update.denied',
                targetType: 'file',
                targetId: fileId,
                classificationSnapshot: refreshedAccess.classification,
                status: 'blocked',
                metadata: { reason: 'missing item.edit_content' },
                nowIso: new Date().toISOString(),
              }),
            ]).catch(() => {});
            return c.json({ error: 'Forbidden', code: 'FORBIDDEN' }, 403);
          }
          activeAccess = refreshedAccess;
          activeFileRow = latestMeta;
          continue;
        }
      }
      break;
    }

    if (!saved) {
      await c.env.BUCKET.delete(nextR2Key).catch(() => {});
      return respondSaveConflictOrNotFound();
    }

    await emitTenantSyncSignal(c, {
      tenantId: user.tenantId,
      seq: extractLastSyncSeq(batchResults),
      eventKind: 'note.update',
      scopeFolderIds: activeFileRow.folder_id ? [activeFileRow.folder_id] : undefined,
    });

    await recordItemTimelineActivity(c.env.DB, {
      tenantId: user.tenantId,
      itemType: 'file',
      itemId: fileId,
      eventType: 'note.update',
      actorKind: 'user',
      actorId: user.id,
      actorLabel: user.displayName ?? user.email,
      summary: `Files ノートを v${nextVersionNum} へ保存しました`,
      metadata: {
        previousVersionNum: prevVersionNum,
        versionNum: nextVersionNum,
      },
      sourceEventId: `note.update:${fileId}:v${nextVersionNum}`,
      nowIso,
    }).catch((err) => {
      console.warn('[notes] failed to project note update activity:', err);
    });

    const refreshedFile = await c.env.DB.prepare(
      'SELECT * FROM files WHERE tenant_id = ? AND id = ?'
    )
      .bind(user.tenantId, fileId)
      .first<FileRow>();
    const watermark = await resolveNoteWatermarkPolicy(
      c.env.DB,
      user.tenantId,
      user.email,
      activeAccess.capabilities,
      refreshedFile?.classification ?? activeFileRow.classification,
      nowIso
    );

    return c.json({
      file: refreshedFile,
      note: {
        fileId,
        docSchemaVersion: SUPPORTED_NOTE_DOC_VERSION,
        currentVersionNum: nextVersionNum,
        doc: validated.doc,
        contentSha256: validated.contentSha256,
        sizeBytes: newSizeBytes,
        unsupportedVersion: false,
        rawBytesPreserved: false,
        updatedBy: user.id,
        updatedAt: nowIso,
      },
      permissions: {
        effectiveRole: activeAccess.effectiveRole,
        capabilities: activeAccess.capabilities,
        canEdit: true,
        canUploadAttachment: true,
        canDelete: can(activeAccess.capabilities, 'item.delete'),
      },
      requireWatermark: watermark.requireWatermark,
      watermarkText: watermark.watermarkText,
    });
  } catch (err) {
    return handleNoteError(c, err);
  }
});

/** POST /api/notes/:fileId/attachments — Upload authorized raster image attachment for a note */
noteRoutes.post('/:fileId/attachments', async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const user = getAuthenticatedUser(c);
  const fileId = c.req.param('fileId');

  const access = await resolveTargetAccess(c.env.DB, user, 'file', fileId);
  if (
    !access ||
    !access.exists ||
    access.deletedAt !== null ||
    access.uploadState !== 'active'
  ) {
    return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
  }
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.edit_content')) {
    return c.json({ error: 'Forbidden', code: 'FORBIDDEN' }, 403);
  }

  const contentType = c.req.header('content-type')?.toLowerCase() ?? '';
  let declaredMime = '';
  let fileName = c.req.header('x-file-name')?.trim() || 'image';
  let bytes: Uint8Array;

  if (contentType.startsWith('multipart/form-data')) {
    const form = await c.req.formData().catch(() => null);
    const uploaded = form?.get('file');
    if (!uploaded || typeof uploaded === 'string') {
      return c.json(
        { error: 'Multipart file field is required', code: 'INVALID_REQUEST' },
        400
      );
    }
    declaredMime = uploaded.type || '';
    fileName = uploaded.name || fileName;
    if (uploaded.size > MAX_EDGE_ATTACHMENT_BYTES) {
      return c.json(
        {
          error: `Attachment exceeds ${MAX_EDGE_ATTACHMENT_BYTES} bytes`,
          code: 'PAYLOAD_TOO_LARGE',
        },
        413
      );
    }
    bytes = new Uint8Array(await uploaded.arrayBuffer());
  } else {
    declaredMime = contentType.split(';')[0]?.trim().toLowerCase() ?? '';
    const buf = await c.req.arrayBuffer();
    if (buf.byteLength > MAX_EDGE_ATTACHMENT_BYTES) {
      return c.json(
        {
          error: `Attachment exceeds ${MAX_EDGE_ATTACHMENT_BYTES} bytes`,
          code: 'PAYLOAD_TOO_LARGE',
        },
        413
      );
    }
    bytes = new Uint8Array(buf);
  }

  const normalizedMime = declaredMime.split(';')[0]?.trim().toLowerCase() ?? '';
  if (!ALLOWED_ATTACHMENT_MIME_TYPES.has(normalizedMime)) {
    return c.json(
      {
        error:
          'Unsupported attachment MIME type; only PNG, JPEG, WebP, and GIF images are allowed',
        code: 'UNSUPPORTED_MEDIA_TYPE',
      },
      415
    );
  }
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_EDGE_ATTACHMENT_BYTES) {
    return c.json(
      {
        error: `Attachment size must be 1..${MAX_EDGE_ATTACHMENT_BYTES} bytes`,
        code: 'PAYLOAD_TOO_LARGE',
      },
      413
    );
  }

  const detectedMime = detectImageMagicMime(bytes);
  if (!detectedMime || detectedMime !== normalizedMime) {
    return c.json(
      {
        error: 'Attachment bytes do not match declared MIME type',
        code: 'MIME_MISMATCH',
      },
      415
    );
  }

  const fileRow = await c.env.DB.prepare(
    `SELECT id, folder_id, classification, created_by
       FROM files
      WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL AND upload_state = 'active' AND mime_type = ?`
  )
    .bind(user.tenantId, fileId, FILES_NOTE_MIME_TYPE)
    .first<{
      id: string;
      folder_id: string | null;
      classification: ClassificationLabel;
      created_by: string;
    }>();
  if (!fileRow) {
    return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
  }

  const quotaCheck = await checkStorageQuotaForPositiveDelta(
    c.env.DB,
    user.tenantId,
    fileRow.created_by,
    bytes.byteLength
  );
  if (!quotaCheck.ok) {
    return c.json(quotaCheck.body, quotaCheck.status);
  }

  const attachmentId = crypto.randomUUID();
  const safeName = fileName.replace(/[/\\\u0000-\u001f\u007f]/g, '_').slice(0, 128) || 'image';
  const objectKey = `tenants/${user.tenantId}/note-attachments/${fileId}/${attachmentId}`;
  const nowIso = new Date().toISOString();

  await c.env.BUCKET.put(objectKey, bytes, {
    httpMetadata: { contentType: detectedMime },
    customMetadata: {
      tenantId: user.tenantId,
      fileId,
      attachmentId,
      fileName: safeName,
      uploadedBy: user.id,
    },
  });

  const MAX_ATT_META_RETRIES = 2;
  let activeAttFileRow = fileRow;
  let attSaved = false;

  for (let attempt = 0; attempt <= MAX_ATT_META_RETRIES; attempt += 1) {
    const liveFileGuard: ConditionalWriteGuard = {
      sql: `EXISTS (
        SELECT 1 FROM files
         WHERE tenant_id = ?
           AND id = ?
           AND deleted_at IS NULL
           AND upload_state = 'active'
           AND mime_type = ?
           AND classification = ?
           AND COALESCE(folder_id, '__ROOT__') = COALESCE(?, '__ROOT__')
      )`,
      bindings: [
        user.tenantId,
        fileId,
        FILES_NOTE_MIME_TYPE,
        activeAttFileRow.classification,
        activeAttFileRow.folder_id,
      ],
    };

    let batchResults: D1Result[];
    try {
      batchResults = await c.env.DB.batch([
        c.env.DB.prepare(
          `UPDATE files
              SET size_bytes = size_bytes + ?,
                  updated_at = ?
            WHERE tenant_id = ?
              AND id = ?
              AND deleted_at IS NULL
              AND upload_state = 'active'
              AND mime_type = ?
              AND classification = ?
              AND COALESCE(folder_id, '__ROOT__') = COALESCE(?, '__ROOT__')`
        ).bind(
          bytes.byteLength,
          nowIso,
          user.tenantId,
          fileId,
          FILES_NOTE_MIME_TYPE,
          activeAttFileRow.classification,
          activeAttFileRow.folder_id
        ),
        ...buildStorageDeltaStatements(
          c.env.DB,
          {
            tenantId: user.tenantId,
            ownerUserId: activeAttFileRow.created_by,
            folderId: activeAttFileRow.folder_id,
            classification: activeAttFileRow.classification,
            deltaBytes: bytes.byteLength,
            nowIso,
          },
          liveFileGuard
        ),
        buildAuditLogStmt(
          c.env.DB,
          {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: user.ipAddress,
            action: 'note.attachment_upload',
            targetType: 'file',
            targetId: fileId,
            classificationSnapshot: activeAttFileRow.classification,
            metadata: {
              attachmentId,
              fileName: safeName,
              mimeType: detectedMime,
              sizeBytes: bytes.byteLength,
            },
            nowIso,
          },
          liveFileGuard
        ),
      ]);
    } catch (err) {
      await c.env.BUCKET.delete(objectKey).catch(() => {});
      throw err;
    }

    if ((batchResults[0]?.meta?.changes ?? 0) > 0) {
      attSaved = true;
      break;
    }

    if (attempt < MAX_ATT_META_RETRIES) {
      const latestAttFile = await c.env.DB.prepare(
        `SELECT id, folder_id, classification, created_by
           FROM files
          WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL AND upload_state = 'active' AND mime_type = ?`
      )
        .bind(user.tenantId, fileId, FILES_NOTE_MIME_TYPE)
        .first<{
          id: string;
          folder_id: string | null;
          classification: ClassificationLabel;
          created_by: string;
        }>();
      if (latestAttFile) {
        const refreshedAccess = await resolveTargetAccess(c.env.DB, user, 'file', fileId);
        if (
          !refreshedAccess ||
          !refreshedAccess.exists ||
          refreshedAccess.deletedAt !== null ||
          refreshedAccess.uploadState !== 'active'
        ) {
          await c.env.BUCKET.delete(objectKey).catch(() => {});
          return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
        }
        if (
          refreshedAccess.accessMode !== 'full' ||
          !can(refreshedAccess.capabilities, 'item.edit_content')
        ) {
          await c.env.BUCKET.delete(objectKey).catch(() => {});
          return c.json({ error: 'Forbidden', code: 'FORBIDDEN' }, 403);
        }
        activeAttFileRow = latestAttFile;
        continue;
      }
    }
    break;
  }

  if (!attSaved) {
    await c.env.BUCKET.delete(objectKey).catch(() => {});
    return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
  }

  return c.json(
    {
      attachmentId,
      fileId,
      fileName: safeName,
      mimeType: detectedMime,
      sizeBytes: bytes.byteLength,
      url: `/api/notes/${encodeURIComponent(fileId)}/attachments/${encodeURIComponent(attachmentId)}`,
    },
    201
  );
});

/** GET /api/notes/:fileId/attachments/:attachmentId — Serve authorized note image attachment */
noteRoutes.get('/:fileId/attachments/:attachmentId', async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const user = getAuthenticatedUser(c);
  const fileId = c.req.param('fileId');
  const attachmentId = c.req.param('attachmentId');

  if (!/^[A-Za-z0-9-]+$/.test(attachmentId)) {
    return c.json({ error: 'Invalid attachmentId', code: 'INVALID_REQUEST' }, 400);
  }

  const access = await resolveTargetAccess(c.env.DB, user, 'file', fileId);
  if (
    !access ||
    !access.exists ||
    access.deletedAt !== null ||
    access.uploadState !== 'active'
  ) {
    return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
  }
  if (access.accessMode !== 'full' || !can(access.capabilities, 'item.preview')) {
    return c.json({ error: 'Forbidden', code: 'FORBIDDEN' }, 403);
  }

  const noteFileRow = await c.env.DB.prepare(
    `SELECT id FROM files
      WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL AND upload_state = 'active' AND mime_type = ?`
  )
    .bind(user.tenantId, fileId, FILES_NOTE_MIME_TYPE)
    .first<{ id: string }>();
  if (!noteFileRow) {
    return c.json({ error: 'Note not found', code: 'NOT_FOUND' }, 404);
  }

  const nowIso = new Date().toISOString();
  const profileCheck = await resolveNoteDeliveryDlpProfile(c.env, user, fileId, nowIso);
  if (!profileCheck.ok) {
    return c.json(profileCheck.body, profileCheck.status);
  }

  const objectKey = `tenants/${user.tenantId}/note-attachments/${fileId}/${attachmentId}`;
  const obj = await c.env.BUCKET.get(objectKey);
  if (!obj) {
    return c.json({ error: 'Attachment not found', code: 'NOT_FOUND' }, 404);
  }

  const metaTenant = obj.customMetadata?.tenantId;
  const metaFileId = obj.customMetadata?.fileId;
  if (
    (metaTenant && metaTenant !== user.tenantId) ||
    (metaFileId && metaFileId !== fileId)
  ) {
    return c.json({ error: 'Attachment not found', code: 'NOT_FOUND' }, 404);
  }

  const mimeType = obj.httpMetadata?.contentType;
  if (!mimeType || !ALLOWED_ATTACHMENT_MIME_TYPES.has(mimeType)) {
    return c.json({ error: 'Unsupported stored media type', code: 'FORBIDDEN' }, 403);
  }

  const body = await obj.arrayBuffer();
  const bytes = new Uint8Array(body);
  const dlpCheck = await inspectBufferedDeliveryContentWithDlp({
    env: c.env,
    tenantId: user.tenantId,
    actor: user,
    fileId,
    intent: 'preview',
    fileName: obj.customMetadata?.fileName || attachmentId,
    contentType: mimeType,
    classification: access.classification,
    profile: profileCheck.profile,
    nowIso,
    bytes,
    knownByteLength: bytes.byteLength,
  });
  if (!dlpCheck.ok) {
    return c.json(dlpCheck.body, dlpCheck.status);
  }

  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': mimeType,
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Cache-Control': 'private, no-store',
    },
  });
});
