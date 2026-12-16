import { Hono } from 'hono';
import { buildAuditLogStmt } from '../../../services/audit';
import {
  ContentEngineError,
  resolveContentEngineDlpProfile,
  type InspectionProfile,
} from '../../../services/content-engine-client';
import { inspectStorageObjectForDeliveryDlp } from '../../../services/file-content-access';
import { getShareUnlockSecret, isActiveWebContent, verifyShareUnlockToken, maskViewerIp } from '../../../services/shared-link-security';
import {
  issueSignedStorageUrl,
  issueSingleUsePreviewUrl,
  resolveSafeDisposition,
} from '../../../services/storage-url-provider';
import { resolvePermissionLevel } from '../../../services/shared-link-permissions';
import type { OidcHonoEnv } from '../../../types/oidc';
import { PREVIEW_URL_TTL_SECONDS, ShareTargetFileRow, getClientIp } from '../shared';
import {
  loadAndAuthorizeShareLink,
  readUnlockToken,
} from './public-shared';

export function registerPublicShareUrlRoutes(routes: Hono<OidcHonoEnv>) {
  routes.post('/:token/url', async (c) => {
    const user = c.get('user');
    const auth = await loadAndAuthorizeShareLink(c.env.DB, c.req.param('token'), user);
    if (!auth.ok) {
      return c.json({ error: auth.error, code: auth.code }, auth.status);
    }
    const { link, tokenHash } = auth;
    const clientIp = getClientIp(c.req, user);
    const nowIso = new Date().toISOString();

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
      await c.env.DB.batch([
        buildAuditLogStmt(c.env.DB, {
          tenantId: link.tenant_id,
          actorId: user?.id ?? null,
          actorEmail: user?.email ?? null,
          actorIp: clientIp,
          action: 'shared_link.download_blocked',
          targetType: 'shared_link',
          targetId: link.id,
          status: 'blocked',
          metadata: { linkId: link.id, reason: 'dlp_invalid_config', errorCode: normalized.code },
          nowIso,
        }),
      ]);
      return c.json({ error: normalized.message, code: normalized.code }, normalized.status);
    }

    const body = (await c.req.json().catch(() => null)) as {
      intent?: unknown;
      fileId?: unknown;
      unlockToken?: unknown;
    } | null;

    if (link.password_hash) {
      if (link.locked_until && Date.parse(link.locked_until) > Date.now()) {
        return c.json(
          { error: 'Shared link is temporarily locked', code: 'LINK_LOCKED', lockedUntil: link.locked_until },
          423
        );
      }
      const unlockSecret = getShareUnlockSecret(c.env);
      const unlocked = await verifyShareUnlockToken(
        unlockSecret,
        readUnlockToken(c, link.id, body?.unlockToken),
        link.id,
        tokenHash
      );
      if (!unlocked) {
        return c.json({ error: 'Password verification required', code: 'PASSWORD_REQUIRED' }, 401);
      }
    }

    const intent: 'preview' | 'download' = body?.intent === 'download' ? 'download' : 'preview';
    const permissionLevel = resolvePermissionLevel(link);
    const previewOnly = link.can_download === 0 || permissionLevel === 'view';

    // Resolve target file (directly or inside shared folder via folder_closures)
    let fileRow: ShareTargetFileRow | null = null;
    if (link.target_type === 'file') {
      fileRow = await c.env.DB.prepare(
        `SELECT f.id, f.tenant_id, f.folder_id, f.name, f.extension, f.mime_type, f.size_bytes,
                f.upload_state, f.classification, f.deleted_at, fv.r2_object_key
         FROM files f
         JOIN file_versions fv ON fv.id = f.current_version_id
         WHERE f.tenant_id = ? AND f.id = ?`
      )
        .bind(link.tenant_id, link.target_id)
        .first<ShareTargetFileRow>();
    } else {
      if (typeof body?.fileId !== 'string' || !body.fileId.trim()) {
        return c.json({ error: 'fileId is required for folder shared links' }, 400);
      }
      const targetFileId = body.fileId.trim();
      fileRow = await c.env.DB.prepare(
        `SELECT f.id, f.tenant_id, f.folder_id, f.name, f.extension, f.mime_type, f.size_bytes,
                f.upload_state, f.classification, f.deleted_at, fv.r2_object_key
         FROM files f
         JOIN file_versions fv ON fv.id = f.current_version_id
         JOIN folder_closures fc ON fc.tenant_id = f.tenant_id AND fc.descendant_id = f.folder_id
         JOIN folders root ON root.tenant_id = f.tenant_id AND root.id = fc.ancestor_id
         WHERE f.tenant_id = ? AND f.id = ? AND fc.ancestor_id = ? AND root.deleted_at IS NULL`
      )
        .bind(link.tenant_id, targetFileId, link.target_id)
        .first<ShareTargetFileRow>();
    }

    if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active' || !fileRow.r2_object_key) {
      return c.json({ error: 'Shared file not found or unavailable', code: 'TARGET_UNAVAILABLE' }, 404);
    }

    if (intent === 'download' && previewOnly) {
      await c.env.DB.batch([
        buildAuditLogStmt(c.env.DB, {
          tenantId: link.tenant_id,
          actorId: user?.id ?? null,
          actorEmail: user?.email ?? null,
          actorIp: clientIp,
          action: 'shared_link.download_blocked',
          targetType: 'file',
          targetId: fileRow.id,
          classificationSnapshot: fileRow.classification,
          status: 'blocked',
          metadata: {
            linkId: link.id,
            permissionLevel,
            reason: 'can_download_disabled',
          },
          nowIso,
        }),
      ]);
      return c.json(
        { error: 'Downloads are disabled for this preview-only link', code: 'DOWNLOAD_DISABLED' },
        403
      );
    }

    const isActiveContent = isActiveWebContent(fileRow.name, fileRow.mime_type);
    if (intent === 'preview' && isActiveContent && previewOnly) {
      await c.env.DB.batch([
        buildAuditLogStmt(c.env.DB, {
          tenantId: link.tenant_id,
          actorId: user?.id ?? null,
          actorEmail: user?.email ?? null,
          actorIp: clientIp,
          action: 'shared_link.active_content_blocked',
          targetType: 'file',
          targetId: fileRow.id,
          classificationSnapshot: fileRow.classification,
          status: 'blocked',
          metadata: { linkId: link.id, permissionLevel, fileName: fileRow.name },
          nowIso,
        }),
      ]);
      return c.json(
        {
          error: 'Inline preview of active HTML/SVG content is blocked on preview-only links',
          code: 'ACTIVE_CONTENT_BLOCKED',
        },
        403
      );
    }

    const dlpCheck = await inspectStorageObjectForDeliveryDlp({
      env: c.env,
      tenantId: link.tenant_id,
      actor: {
        id: user?.id ?? null,
        email: user?.email ?? null,
        ipAddress: clientIp,
      },
      fileId: fileRow.id,
      intent,
      objectKey: fileRow.r2_object_key,
      fileName: fileRow.name,
      contentType: fileRow.mime_type ?? 'application/octet-stream',
      classification: fileRow.classification,
      profile: dlpProfile,
      nowIso,
    });
    if (!dlpCheck.ok) {
      return c.json(dlpCheck.body, dlpCheck.status);
    }
    const effectiveClassification = dlpCheck.classification;
    const escalatedToConfidential =
      fileRow.classification !== 'confidential' &&
      effectiveClassification === 'confidential';
    if (escalatedToConfidential && link.access_scope === 'public') {
      await c.env.DB.batch([
        buildAuditLogStmt(c.env.DB, {
          tenantId: link.tenant_id,
          actorId: user?.id ?? null,
          actorEmail: user?.email ?? null,
          actorIp: clientIp,
          action: 'shared_link.download_blocked',
          targetType: 'file',
          targetId: fileRow.id,
          classificationSnapshot: effectiveClassification,
          status: 'blocked',
          metadata: {
            linkId: link.id,
            reason: 'post_dlp_public_link_revoked',
            dlpProfile,
          },
          nowIso,
        }),
      ]);
      return c.json(
        {
          error: 'Public shared link access was revoked after confidential classification',
          code: 'LINK_REVOKED',
        },
        410
      );
    }

    const effectivePreviewOnly = previewOnly || effectiveClassification === 'confidential';
    if (intent === 'download' && effectivePreviewOnly) {
      await c.env.DB.batch([
        buildAuditLogStmt(c.env.DB, {
          tenantId: link.tenant_id,
          actorId: user?.id ?? null,
          actorEmail: user?.email ?? null,
          actorIp: clientIp,
          action: 'shared_link.download_blocked',
          targetType: 'file',
          targetId: fileRow.id,
          classificationSnapshot: effectiveClassification,
          status: 'blocked',
          metadata: {
            linkId: link.id,
            permissionLevel,
            reason: 'post_dlp_confidential_download_disabled',
            dlpProfile,
          },
          nowIso,
        }),
      ]);
      return c.json(
        { error: 'Downloads are disabled for confidential shared content', code: 'DOWNLOAD_DISABLED' },
        403
      );
    }

    // Atomic download count check & increment
    let updatedDownloadCount = link.download_count;
    if (intent === 'download') {
      const incremented = await c.env.DB.prepare(
        `UPDATE shared_links
         SET download_count = download_count + 1
         WHERE tenant_id = ?
           AND id = ?
           AND revoked_at IS NULL
           AND can_download = 1
           AND (expires_at IS NULL OR julianday(expires_at) > julianday(?))
           AND (max_downloads IS NULL OR download_count < max_downloads)
         RETURNING download_count`
      )
        .bind(link.tenant_id, link.id, nowIso)
        .first<{ download_count: number }>();

      if (!incremented) {
        await c.env.DB.batch([
          buildAuditLogStmt(c.env.DB, {
            tenantId: link.tenant_id,
            actorId: user?.id ?? null,
            actorEmail: user?.email ?? null,
            actorIp: clientIp,
            action: 'shared_link.download_limit_exceeded',
            targetType: 'file',
            targetId: fileRow.id,
            classificationSnapshot: fileRow.classification,
            status: 'blocked',
            metadata: { linkId: link.id, maxDownloads: link.max_downloads },
            nowIso,
          }),
        ]);
        return c.json(
          { error: 'Shared link download limit exceeded or link no longer active', code: 'DOWNLOAD_LIMIT_EXCEEDED' },
          403
        );
      }
      updatedDownloadCount = incremented.download_count;
    }

    // Never serve active HTML/SVG inline; render as attachment & plain text
    const safeDisposition = resolveSafeDisposition(
      intent === 'download' ? 'attachment' : 'inline',
      fileRow.name,
      fileRow.mime_type ?? undefined
    );
    const safeContentType =
      intent === 'preview' && isActiveContent
        ? 'text/plain; charset=utf-8'
        : fileRow.mime_type ?? 'application/octet-stream';

    if (dlpProfile === 'required' && !dlpCheck.inspectedEtag) {
      await c.env.DB.batch([
        buildAuditLogStmt(c.env.DB, {
          tenantId: link.tenant_id,
          actorId: user?.id ?? null,
          actorEmail: user?.email ?? null,
          actorIp: clientIp,
          action: 'shared_link.download_blocked',
          targetType: 'file',
          targetId: fileRow.id,
          classificationSnapshot: dlpCheck.classification,
          status: 'blocked',
          metadata: {
            linkId: link.id,
            reason: 'missing_inspected_object_etag',
            dlpProfile,
          },
          nowIso,
        }),
      ]);
      return c.json(
        {
          error: 'Unable to bind inspected object identity for required delivery',
          code: 'UNAVAILABLE',
        },
        503
      );
    }

    const expectedEtag = dlpProfile === 'required' ? dlpCheck.inspectedEtag : undefined;
    const useEtagBoundPreviewStream =
      (intent === 'preview' && effectivePreviewOnly) ||
      (Boolean(expectedEtag) && c.env.STORAGE_MODE === 's3_presigned');

    const signed = useEtagBoundPreviewStream
      ? await issueSingleUsePreviewUrl(c.env, c.env.DB, {
          objectKey: fileRow.r2_object_key,
          tenantId: link.tenant_id,
          disposition: safeDisposition,
          filename: fileRow.name,
          contentType: safeContentType,
          expectedEtag,
        })
      : await issueSignedStorageUrl(c.env, {
          method: 'GET',
          objectKey: fileRow.r2_object_key,
          tenantId: link.tenant_id,
          expiresInSeconds: PREVIEW_URL_TTL_SECONDS,
          disposition: safeDisposition,
          filename: fileRow.name,
          contentType: safeContentType,
          expectedEtag,
        });

    const requireWatermark =
      link.require_watermark === 1 ||
      effectiveClassification === 'confidential' ||
      effectivePreviewOnly;
    const viewerIdentifier = user?.email ?? `anon:${maskViewerIp(clientIp)}`;
    const watermarkText = requireWatermark ? `${viewerIdentifier} • ${nowIso}` : null;

    await c.env.DB.batch([
      buildAuditLogStmt(c.env.DB, {
        tenantId: link.tenant_id,
        actorId: user?.id ?? null,
        actorEmail: user?.email ?? null,
        actorIp: clientIp,
        action: intent === 'download' ? 'shared_link.download' : 'shared_link.preview',
        targetType: 'file',
        targetId: fileRow.id,
        classificationSnapshot: effectiveClassification,
        status: 'allowed',
        metadata: {
          linkId: link.id,
          permissionLevel,
          disposition: safeDisposition,
          requireWatermark,
          downloadCount: updatedDownloadCount,
          previewStream: intent === 'preview' && effectivePreviewOnly,
          ...(dlpProfile !== 'not-required'
            ? {
                dlpProfile: dlpCheck.dlpProfile,
                dlpDegraded: dlpCheck.dlpDegraded,
                ...(dlpCheck.dlpErrorCode ? { dlpErrorCode: dlpCheck.dlpErrorCode } : {}),
              }
            : {}),
        },
        nowIso,
      }),
    ]);

    return c.json({
      url: signed.url,
      expiresAt: signed.expiresAt,
      expiresInSeconds: PREVIEW_URL_TTL_SECONDS,
      disposition: safeDisposition,
      safeRenderMode: isActiveContent ? 'source_text' : 'standard',
      requireWatermark,
      watermarkText,
      viewerIdentifier,
      downloadCount: updatedDownloadCount,
      maxDownloads: link.max_downloads,
      file: {
        id: fileRow.id,
        name: fileRow.name,
        mimeType: fileRow.mime_type,
        sizeBytes: fileRow.size_bytes,
        classification: effectiveClassification,
      },
    });
  });
}
