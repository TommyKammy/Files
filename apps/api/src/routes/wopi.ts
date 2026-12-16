import { Hono } from 'hono';
import { sessionAuthMiddleware } from '../middleware/session-auth';
import {
  getAuthenticatedUser,
  resolveTargetAccess,
} from '../services/authorization';
import { can } from '../services/capabilities';
import {
  ContentEngineError,
  resolveContentEngineDlpProfile,
  type InspectionProfile,
} from '../services/content-engine-client';
import { inspectStorageObjectForDeliveryDlp } from '../services/file-content-access';
import type { FileRow } from '../services/file-upload-common';
import { getFileLockState } from '../services/file-lock';
import { getActiveWopiDraft } from '../services/wopi-drafts';
import {
  ensureLocalDevDocxContent,
  isDocxFile,
} from '../services/wopi-local-docx';
import { issueWopiSessionToken } from '../services/wopi-token';
import {
  buildWopiSrc,
  getWopiDiscovery,
  resolveWopiActionUrl,
} from '../services/wopi-discovery';
import type { OidcHonoEnv } from '../types/oidc';

export const wopiSessionRoutes = new Hono<OidcHonoEnv>();

wopiSessionRoutes.use('*', sessionAuthMiddleware({ required: true }));

/** POST /api/files/:id/wopi-session — issue a short-lived WOPI access token. */
wopiSessionRoutes.post('/:id/wopi-session', async (c) => {
  const user = getAuthenticatedUser(c);
  const fileId = c.req.param('id');

  const [access, file] = await Promise.all([
    resolveTargetAccess(c.env.DB, user, 'file', fileId),
    c.env.DB.prepare(
      'SELECT * FROM files WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL'
    )
      .bind(user.tenantId, fileId)
      .first<FileRow>(),
  ]);

  if (
    !access ||
    !file ||
    access.deletedAt !== null ||
    file.upload_state !== 'active'
  ) {
    return c.json({ error: 'File not found' }, 404);
  }
  if (!can(access.capabilities, 'item.preview')) {
    return c.json({ error: 'Forbidden' }, 403);
  }

  const role = access.effectiveRole!;
  const lock = await getFileLockState(c.env, fileId);
  const desktopLocked = lock?.mode === 'desktop_exclusive';
  const canWrite = can(access.capabilities, 'item.edit_content') && !desktopLocked;
  // Preview-only roles (no download) always get DLP restrictions, matching the
  // confidential-content policy even when the file is not confidential.
  const previewOnly =
    can(access.capabilities, 'item.preview') &&
    !can(access.capabilities, 'item.download');

  const [currentVersion, activeDraft] = await Promise.all([
    file.current_version_id
      ? c.env.DB.prepare(
          `SELECT id, r2_object_key, mime_type FROM file_versions
            WHERE tenant_id = ? AND id = ? LIMIT 1`
        )
          .bind(user.tenantId, file.current_version_id)
          .first<{ id: string; r2_object_key: string; mime_type?: string }>()
      : null,
    getActiveWopiDraft(c.env.DB, user.tenantId, fileId),
  ]);

  let effectiveCurrentVersion = currentVersion;
  let effectiveActiveDraft = activeDraft;

  // Collabora cannot open arbitrary fixture bytes. In local dev, make sure the
  // file has a real .docx object and retire drafts that are not ZIP archives.
  if (
    c.env.ENVIRONMENT === 'local' &&
    Boolean(c.env.COLLABORA_URL) &&
    isDocxFile(file)
  ) {
    try {
      const ensured = await ensureLocalDevDocxContent(
        c.env,
        file,
        currentVersion,
        activeDraft
      );
      effectiveCurrentVersion = ensured.currentVersion;
      effectiveActiveDraft = ensured.activeDraft;
    } catch (err) {
      console.warn('[wopi] Failed to prepare local dev .docx content:', err);
    }
  }

  if (!effectiveActiveDraft) {
    if (!effectiveCurrentVersion) {
      return c.json(
        {
          error: 'このファイルには表示・編集できる実体がありません',
          code: 'WOPI_CONTENT_NOT_FOUND',
        },
        409
      );
    }
    const object = await c.env.BUCKET.head(
      effectiveCurrentVersion.r2_object_key
    );
    if (!object) {
      return c.json(
        {
          error: 'このファイルの実体がストレージに見つかりません',
          code: 'WOPI_CONTENT_NOT_FOUND',
        },
        409
      );
    }
  }

  let effectiveClassification = file.classification;
  let dlpProfile: InspectionProfile;
  try {
    dlpProfile = resolveContentEngineDlpProfile(
      c.env.CONTENT_ENGINE_DLP_PROFILE,
      'not-required'
    );
  } catch (err) {
    const normalized =
      err instanceof ContentEngineError
        ? err
        : new ContentEngineError('INVALID_CONFIG', 500, 'invalid DLP profile configuration');
    return c.json({ error: normalized.message, code: normalized.code }, normalized.status);
  }

  if (dlpProfile !== 'not-required') {
    const targetObjectKey =
      effectiveActiveDraft?.r2_object_key ?? effectiveCurrentVersion!.r2_object_key;
    const targetMimeType =
      effectiveActiveDraft?.mime_type ??
      effectiveCurrentVersion?.mime_type ??
      file.mime_type;
    const dlpCheck = await inspectStorageObjectForDeliveryDlp({
      env: c.env,
      tenantId: user.tenantId,
      actor: user,
      fileId,
      intent: 'preview',
      objectKey: targetObjectKey,
      fileName: file.name,
      contentType: targetMimeType,
      classification: file.classification,
      profile: dlpProfile,
      nowIso: new Date().toISOString(),
    });
    if (!dlpCheck.ok) {
      return c.json(dlpCheck.body, dlpCheck.status);
    }
    effectiveClassification = dlpCheck.classification;
  }

  const dlp = effectiveClassification === 'confidential' || previewOnly;
  const readOnlyReason = canWrite
    ? null
    : desktopLocked
      ? 'desktop_lock'
      : dlp
        ? 'dlp'
        : 'permission';
  const sessionId = crypto.randomUUID();
  const wopiSrc = buildWopiSrc(c.env, fileId);
  const discovery = await getWopiDiscovery(c.env).catch((err) => {
    console.warn('[wopi] Discovery resolution failed:', err);
    return null;
  });
  const wopiActionUrl = discovery
    ? resolveWopiActionUrl(discovery, {
        extension: file.extension ?? file.name.split('.').pop(),
        canWrite,
        wopiSrc,
      })
    : null;

  const issued = await issueWopiSessionToken(c.env, {
    sessionId,
    fileId,
    tenantId: user.tenantId,
    userId: user.id,
    role,
    canWrite,
  });

  await c.env.DB.prepare(
    `INSERT INTO wopi_sessions (
       id, tenant_id, file_id, user_id, role, can_write,
       access_token_hash, is_active, expires_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`
  )
    .bind(
      sessionId,
      user.tenantId,
      fileId,
      user.id,
      role,
      canWrite ? 1 : 0,
      issued.tokenHash,
      issued.expiresAt
    )
    .run();

  return c.json(
    {
      sessionId,
      fileId,
      fileName: file.name,
      mimeType: file.mime_type,
      classification: effectiveClassification,
      role,
      capabilities: access.capabilities,
      canWrite,
      readOnly: !canWrite,
      readOnlyReason,
      lockMode: 'wopi_collab',
      accessToken: issued.token,
      accessTokenExpiresAt: issued.expiresAt,
      wopiFileUrl: `/wopi/files/${encodeURIComponent(fileId)}`,
      wopiSrc,
      wopiActionUrl,
      collaboraOrigin: c.env.COLLABORA_URL ?? null,
    },
    201
  );
});
