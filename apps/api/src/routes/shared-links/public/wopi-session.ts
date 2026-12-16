import { Hono } from 'hono';
import { buildAuditLogStmt } from '../../../services/audit';
import { resolveTargetAccess } from '../../../services/authorization';
import { can } from '../../../services/capabilities';
import {
  ContentEngineError,
  resolveContentEngineDlpProfile,
  type InspectionProfile,
} from '../../../services/content-engine-client';
import { inspectStorageObjectForDeliveryDlp } from '../../../services/file-content-access';
import type { FileRow } from '../../../services/file-upload-common';
import { getFileLockState } from '../../../services/file-lock';
import {
  getShareLinkPolicyFlags,
  resolveEffectiveShareCapabilities,
  resolvePermissionLevel,
} from '../../../services/shared-link-permissions';
import { isFileConfidential } from '../../../services/shared-link-upload';
import { getActiveWopiDraft } from '../../../services/wopi-drafts';
import {
  ensureLocalDevDocxContent,
  isDocxFile,
} from '../../../services/wopi-local-docx';
import {
  buildWopiSrc,
  getWopiDiscovery,
  resolveWopiActionUrl,
} from '../../../services/wopi-discovery';
import { issueWopiSessionToken } from '../../../services/wopi-token';
import type { OidcHonoEnv } from '../../../types/oidc';
import { loadAndAuthorizeShareLink, verifyShareLinkUnlock } from './public-shared';

export function registerPublicShareWopiRoutes(routes: Hono<OidcHonoEnv>) {
  /** POST /api/s/:token/wopi-session — read/write Collabora session via a share link. */
  routes.post('/:token/wopi-session', async (c) => {
    const user = c.get('user');
    const auth = await loadAndAuthorizeShareLink(c.env.DB, c.req.param('token'), user);
    if (!auth.ok) {
      return c.json({ error: auth.error, code: auth.code }, auth.status);
    }
    const { link, tokenHash } = auth;

    const body = (await c.req.json().catch(() => null)) as {
      fileId?: unknown;
      unlockToken?: unknown;
    } | null;

    const unlocked = await verifyShareLinkUnlock(
      c,
      link,
      tokenHash,
      body?.unlockToken
    );
    if (!unlocked.ok) {
      return c.json(unlocked.body, unlocked.status);
    }

    let file: FileRow | null = null;
    if (link.target_type === 'file') {
      file = await c.env.DB.prepare(
        'SELECT * FROM files WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL'
      )
        .bind(link.tenant_id, link.target_id)
        .first<FileRow>();
    } else {
      if (typeof body?.fileId !== 'string' || !body.fileId.trim()) {
        return c.json({ error: 'fileId is required for folder shared links' }, 400);
      }
      file = await c.env.DB.prepare(
        `SELECT f.*
           FROM files f
           JOIN folder_closures fc
             ON fc.tenant_id = f.tenant_id AND fc.descendant_id = f.folder_id
          WHERE f.tenant_id = ? AND f.id = ?
            AND fc.ancestor_id = ?
            AND f.deleted_at IS NULL AND f.upload_state = 'active'
          LIMIT 1`
      )
        .bind(link.tenant_id, body.fileId.trim(), link.target_id)
        .first<FileRow>();
    }

    if (!file || file.upload_state !== 'active') {
      return c.json({ error: 'Shared file not found or unavailable' }, 404);
    }

    const [policy, collaboratorAccess, confidential, creator, lock] =
      await Promise.all([
        getShareLinkPolicyFlags(c.env.DB, link.tenant_id),
        user
          ? resolveTargetAccess(
              c.env.DB,
              { id: user.id, tenantId: user.tenantId },
              'file',
              file.id
            )
          : null,
        isFileConfidential(c.env.DB, link.tenant_id, file.classification, file.folder_id),
        c.env.DB.prepare(
          "SELECT id, email, display_name, status FROM users WHERE tenant_id = ? AND id = ?"
        )
          .bind(link.tenant_id, link.created_by)
          .first<{
            id: string;
            email: string;
            display_name: string;
            status: string;
          }>(),
        getFileLockState(c.env, file.id),
      ]);

    if (!creator || creator.status !== 'active') {
      return c.json(
        { error: 'Shared link owner is not active', code: 'USER_NOT_ACTIVE' },
        403
      );
    }

    const desktopLocked = lock?.mode === 'desktop_exclusive';
    const linkAllowsEdit = resolvePermissionLevel(link) === 'edit';

    const [currentVersion, activeDraft] = await Promise.all([
      file.current_version_id
        ? c.env.DB.prepare(
            `SELECT id, r2_object_key, mime_type FROM file_versions
              WHERE tenant_id = ? AND id = ? LIMIT 1`
          )
            .bind(link.tenant_id, file.current_version_id)
            .first<{ id: string; r2_object_key: string; mime_type?: string }>()
        : null,
      getActiveWopiDraft(c.env.DB, link.tenant_id, file.id),
    ]);
    let effectiveCurrentVersion = currentVersion;
    let effectiveActiveDraft = activeDraft;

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

    const nowIso = new Date().toISOString();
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
      const clientIp = c.req.header('CF-Connecting-IP') ?? 'unknown';
      const dlpCheck = await inspectStorageObjectForDeliveryDlp({
        env: c.env,
        tenantId: link.tenant_id,
        actor: {
          id: user?.id ?? null,
          email: user?.email ?? null,
          ipAddress: clientIp,
        },
        fileId: file.id,
        intent: 'preview',
        objectKey: targetObjectKey,
        fileName: file.name,
        contentType: targetMimeType,
        classification: file.classification,
        profile: dlpProfile,
        nowIso,
      });
      if (!dlpCheck.ok) {
        return c.json(dlpCheck.body, dlpCheck.status);
      }
      effectiveClassification = dlpCheck.classification;
      if (
        file.classification !== 'confidential' &&
        effectiveClassification === 'confidential' &&
        link.access_scope === 'public'
      ) {
        await c.env.DB.batch([
          buildAuditLogStmt(c.env.DB, {
            tenantId: link.tenant_id,
            actorId: user?.id ?? null,
            actorEmail: user?.email ?? null,
            actorIp: clientIp,
            action: 'shared_link.download_blocked',
            targetType: 'file',
            targetId: file.id,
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
    }

    const effectiveConfidential =
      confidential || effectiveClassification === 'confidential';
    const effective = resolveEffectiveShareCapabilities({
      link,
      collaboratorCapabilities: collaboratorAccess?.capabilities ?? null,
      user,
      policy,
      isConfidential: effectiveConfidential,
    });
    const canWrite =
      linkAllowsEdit &&
      effective.canEdit &&
      can(effective.composedCapabilities, 'item.edit_content') &&
      !desktopLocked &&
      !effectiveConfidential;

    const sessionId = crypto.randomUUID();
    const wopiSrc = buildWopiSrc(c.env, file.id);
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

    // The Collabora host re-resolves RBAC for the token subject. Attribute the
    // session to the link creator so a viewer collaborator can edit strictly
    // through this edit link, while can_write remains link-scoped.
    const issued = await issueWopiSessionToken(c.env, {
      sessionId,
      fileId: file.id,
      tenantId: link.tenant_id,
      userId: creator.id,
      role: effective.composedRole ?? 'viewer',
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
        link.tenant_id,
        file.id,
        creator.id,
        effective.composedRole ?? 'viewer',
        canWrite ? 1 : 0,
        issued.tokenHash,
        issued.expiresAt
      )
      .run();

    const readOnlyReason = canWrite
      ? null
      : desktopLocked
        ? 'desktop_lock'
        : effectiveConfidential
          ? 'dlp'
          : 'permission';

    return c.json(
      {
        sessionId,
        fileId: file.id,
        fileName: file.name,
        mimeType: file.mime_type,
        classification: effectiveClassification,
        role: effective.composedRole ?? 'viewer',
        capabilities: effective.composedCapabilities,
        permissionLevel: effective.permissionLevel,
        canEdit: effective.canEdit,
        canWrite,
        readOnly: !canWrite,
        readOnlyReason,
        lockMode: 'wopi_collab',
        accessToken: issued.token,
        accessTokenExpiresAt: issued.expiresAt,
        wopiFileUrl: `/wopi/files/${encodeURIComponent(file.id)}`,
        wopiSrc,
        wopiActionUrl,
        collaboraOrigin: c.env.COLLABORA_URL ?? null,
      },
      201
    );
  });
}
