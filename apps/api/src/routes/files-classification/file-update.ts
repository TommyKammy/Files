import { Hono } from 'hono';
import { buildAuditLogStmt } from '../../services/audit';
import {
  getAuthenticatedUser,
  resolveTargetAccess,
} from '../../services/authorization';
import { can } from '../../services/capabilities';
import { buildClassificationPolicyStatements, resolveFolderClassificationFloor } from '../../services/classification-updater';
import { buildRootFolderFileMoveStmts } from '../../services/root-folder-stats';
import {
  type FileRow,
  FileUploadError,
  validateFileNameAndExt,
} from '../../services/file-upload-common';
import { buildSyncChangeStmt, parseExpectedVersionInput } from '../../services/sync-changes';
import { emitTenantSyncSignal, extractLastSyncSeq } from '../../services/sync-notifier';
import { recordItemTimelineActivity } from '../../services/timeline-projection';
import {
  canCreateAtRoot,
  getFolderStructureMode,
  ROOT_CREATION_ADMIN_ONLY_MESSAGE,
} from '../../services/folder-structure';
import type { OidcHonoEnv } from '../../types/oidc';
import { pickStricterClassification } from '../../utils/classification';
import {
  findActiveFileNameConflict,
} from './shared';

export function registerFileUpdateRoute(routes: Hono<OidcHonoEnv>) {
  /** PATCH /api/files/:id — rename or move file across folders with optimistic lock */
  routes.patch('/:id', async (c) => {
    const user = getAuthenticatedUser(c);
    const fileId = c.req.param('id');
    const body = (await c.req.json().catch(() => null)) as {
      name?: unknown;
      folderId?: unknown;
      expectedVersion?: unknown;
    } | null;

    if (!body || (body.name === undefined && body.folderId === undefined)) {
      return c.json({ error: 'At least one of name or folderId is required' }, 400);
    }

    let requestedFolderId: string | null | undefined = undefined;
    if (body.folderId !== undefined) {
      if (body.folderId === null) {
        requestedFolderId = null;
      } else if (typeof body.folderId === 'string' && body.folderId.trim().length > 0) {
        requestedFolderId = body.folderId.trim();
      } else {
        return c.json({ error: 'folderId must be a non-empty string or null' }, 400);
      }
    }

    const [access, file] = await Promise.all([
      resolveTargetAccess(c.env.DB, user, 'file', fileId),
      c.env.DB.prepare('SELECT * FROM files WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL')
        .bind(user.tenantId, fileId)
        .first<FileRow>(),
    ]);

    if (!access || !file || file.upload_state !== 'active') {
      return c.json({ error: 'File not found' }, 404);
    }
    const canRename = can(access.capabilities, 'item.rename');
    const canMove = can(access.capabilities, 'item.move');
    const needsRename = body.name !== undefined || body.folderId === undefined;
    const needsMove = body.folderId !== undefined;
    if ((needsRename && !canRename) || (needsMove && !canMove)) {
      return c.json({ error: 'Forbidden' }, 403);
    }

    const expectedVersion = parseExpectedVersionInput(undefined, body);
    if (expectedVersion !== undefined && file.meta_version !== expectedVersion) {
      return c.json({ error: 'Version conflict', code: 'VERSION_CONFLICT', latest: file }, 409);
    }

    let nextName = file.name;
    let nextExt = file.extension;
    if (body.name !== undefined) {
      try {
        const parsed = validateFileNameAndExt(body.name);
        nextName = parsed.name;
        nextExt = parsed.extension;
      } catch (err) {
        if (err instanceof FileUploadError) {
          return c.json({ error: err.message, code: err.code }, err.status);
        }
        throw err;
      }
    }

    const targetFolderId = requestedFolderId !== undefined ? requestedFolderId : file.folder_id;
    const isMoving = targetFolderId !== file.folder_id;
    let nextClassification = file.classification;

    if (isMoving && targetFolderId === null) {
      const mode = await getFolderStructureMode(c.env.DB, user.tenantId);
      if (!canCreateAtRoot(mode, user)) {
        return c.json(
          {
            error: ROOT_CREATION_ADMIN_ONLY_MESSAGE,
            code: 'ROOT_CREATION_ADMIN_ONLY',
          },
          403
        );
      }
    }

    if (isMoving && targetFolderId !== null) {
      const destAccess = await resolveTargetAccess(c.env.DB, user, 'folder', targetFolderId);
      if (!destAccess || destAccess.deletedAt !== null) {
        return c.json({ error: 'Destination folder not found' }, 404);
      }
      if (!can(destAccess.capabilities, 'item.upload_new')) {
        return c.json(
          { error: 'Forbidden: upload permission required on destination folder' },
          403
        );
      }

      const destFloor = await resolveFolderClassificationFloor(
        c.env.DB,
        user.tenantId,
        targetFolderId
      );
      nextClassification = pickStricterClassification(file.classification, destFloor);
    }

    if (nextName !== file.name || isMoving) {
      const conflict = await findActiveFileNameConflict(
        c.env.DB,
        user.tenantId,
        targetFolderId,
        nextName,
        file.id
      );
      if (conflict) {
        return c.json(
          { error: `An active file named "${nextName}" already exists in destination folder`, code: 'NAME_CONFLICT' },
          409
        );
      }
    }

    const nowIso = new Date().toISOString();
    const nextMetaVersion = file.meta_version + 1;
    const stmts: D1PreparedStatement[] = [
      c.env.DB.prepare(
        `UPDATE files
            SET folder_id = ?, name = ?, extension = ?, classification = ?,
                meta_version = meta_version + 1, updated_by = ?, updated_at = ?
          WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`
      ).bind(
        targetFolderId,
        nextName,
        nextExt,
        nextClassification,
        user.id,
        nowIso,
        user.tenantId,
        file.id
      ),
      c.env.DB.prepare('DELETE FROM files_fts WHERE file_id = ?').bind(file.id),
      c.env.DB.prepare(
        `INSERT INTO files_fts (file_id, tenant_id, classification, name, extension, ai_reason, content_excerpt)
         SELECT id, tenant_id, classification, name, COALESCE(extension, ''), COALESCE(ai_reason, ''), COALESCE(content_excerpt, '')
           FROM files
          WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL AND upload_state = 'active'`
      ).bind(user.tenantId, file.id),
      ...buildClassificationPolicyStatements(c.env.DB, {
        tenantId: user.tenantId,
        fileId: file.id,
        fromClassification: file.classification,
        toClassification: nextClassification,
        sizeBytes: file.size_bytes,
        actorId: user.id,
        nowIso,
      }),
      ...(isMoving
        ? buildRootFolderFileMoveStmts(c.env.DB, {
            tenantId: user.tenantId,
            fromFolderId: file.folder_id,
            toFolderId: targetFolderId,
            sizeBytes: file.size_bytes,
            nowIso,
          })
        : []),
    ];

    // Ensure a file moved out of a folder to root keeps explicit ACL ownership/access
    if (isMoving && targetFolderId === null && access.effectiveRole) {
      stmts.push(
        c.env.DB.prepare(
          `INSERT INTO permissions (
             id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by, created_at
           ) VALUES (?, ?, 'file', ?, 'user', ?, ?, ?, ?)
           ON CONFLICT (target_type, target_id, grantee_type, grantee_id) DO NOTHING`
        ).bind(
          crypto.randomUUID(),
          user.tenantId,
          file.id,
          user.id,
          access.effectiveRole,
          user.id,
          nowIso
        )
      );
    }

    stmts.push(
      buildAuditLogStmt(c.env.DB, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: user.ipAddress,
        action: isMoving ? 'file.move' : 'file.rename',
        targetType: 'file',
        targetId: file.id,
        classificationSnapshot: nextClassification,
        metadata: {
          fromName: file.name,
          toName: nextName,
          fromFolderId: file.folder_id,
          toFolderId: targetFolderId,
          fromClassification: file.classification,
          toClassification: nextClassification,
        },
        nowIso,
      }),
      buildSyncChangeStmt(c.env.DB, {
        tenantId: user.tenantId,
        entityType: 'file',
        entityId: file.id,
        folderId: targetFolderId,
        action: 'file.update',
        payload: {
          name: nextName,
          extension: nextExt,
          folderId: targetFolderId,
          previousFolderId: file.folder_id,
          classification: nextClassification,
          metaVersion: nextMetaVersion,
          updatedAt: nowIso,
        },
        nowIso,
      })
    );

    if (isMoving && file.folder_id !== null) {
      stmts.push(
        buildSyncChangeStmt(c.env.DB, {
          tenantId: user.tenantId,
          entityType: 'file',
          entityId: file.id,
          folderId: file.folder_id,
          action: 'file.moved_out',
          payload: {
            toFolderId: targetFolderId,
            metaVersion: nextMetaVersion,
            updatedAt: nowIso,
          },
          nowIso,
        })
      );
    }

    const batchResults = await c.env.DB.batch(stmts);

    await emitTenantSyncSignal(c, {
      tenantId: user.tenantId,
      seq: extractLastSyncSeq(batchResults),
      eventKind: isMoving ? 'file.moved_out' : 'file.update',
      scopeFolderIds: isMoving ? [file.folder_id, targetFolderId] : [targetFolderId],
    });
    await recordItemTimelineActivity(c.env.DB, {
      tenantId: user.tenantId,
      itemType: 'file',
      itemId: file.id,
      eventType: isMoving ? 'file.move' : 'file.rename',
      actorKind: 'user',
      actorId: user.id,
      actorLabel: user.displayName ?? user.email,
      summary: isMoving
        ? `「${nextName}」を移動しました`
        : `ファイル名を「${nextName}」に変更しました`,
      metadata: { fromName: file.name, toName: nextName },
      sourceEventId: `file.update:${file.id}:${nextMetaVersion}`,
      nowIso,
    });

    const updated = await c.env.DB.prepare('SELECT * FROM files WHERE tenant_id = ? AND id = ?')
      .bind(user.tenantId, file.id)
      .first<FileRow>();

    return c.json({ file: updated });
  });
}
