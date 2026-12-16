import { Hono } from 'hono';
import { buildAuditLogStmt } from '../services/audit';
import {
  getAuthenticatedUser,
  resolveTargetAccess,
  resolveUserAccessForFolders,
} from '../services/authorization';
import { can } from '../services/capabilities';
import {
  loadDirectFileRolesMap,
  resolveBatchFileAccess,
} from '../services/workspace-item-hydrator';
import { dedupeBatchItems, WorkspaceOpError } from '../services/workspace/shared';
import {
  canContentEngineExtract,
  ContentEngineError,
  resolveContentEngineDlpProfile,
  type InspectionProfile,
} from '../services/content-engine-client';
import { buildZipArchiveWithAdapter } from '../services/content-engine-zip';
import {
  DELIVERY_EXTRACT_MAX_BYTES,
  inspectBufferedDeliveryContentWithDlp,
  loadEnabledDlpRulesForTenant,
} from '../services/file-content-access';
import { sanitizeZipPath, type ZipEntryInput } from '../services/zip-builder';
import type { ClassificationLabel } from '../types/api';
import type { OidcHonoEnv } from '../types/oidc';
import { chunkArray } from '../utils/batch';

export const MAX_ZIP_FILES = 100;
export const MAX_ZIP_BYTES = 100 * 1024 * 1024; // 100 MiB

export function buildZipAttachmentDisposition(rawName: string): string {
  const safeBase = sanitizeZipPath(rawName).replace(/\//g, '_');
  const finalName = safeBase.toLowerCase().endsWith('.zip') ? safeBase : `${safeBase}.zip`;
  const asciiFallback = finalName.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_') || 'download.zip';
  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encodeURIComponent(finalName)}`;
}

interface ZipCandidateFile {
  id: string;
  fileName: string;
  mimeType: string;
  classification: ClassificationLabel;
  archivePath: string;
  sizeBytes: number;
  r2ObjectKey: string;
  updatedAt: string | null;
}

interface DescendantFolderRow {
  id: string;
  parent_id: string | null;
  name: string;
  depth: number;
}

interface FileVersionJoinRow {
  id: string;
  folder_id: string | null;
  name: string;
  mime_type: string;
  classification: ClassificationLabel;
  size_bytes: number;
  updated_at: string | null;
  r2_object_key: string | null;
  version_mime_type: string | null;
}

export const workspaceZipRoutes = new Hono<OidcHonoEnv>();

workspaceZipRoutes.post('/download-zip', async (c) => {
  const user = getAuthenticatedUser(c);
  const body = (await c.req.json().catch(() => null)) as { items?: unknown } | null;

  let requestedItems;
  try {
    requestedItems = dedupeBatchItems(body?.items);
  } catch (err) {
    if (err instanceof WorkspaceOpError) {
      return c.json({ error: err.message, code: err.code }, err.status);
    }
    throw err;
  }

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
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: user.ipAddress,
        action: 'workspace.download_zip',
        targetType: requestedItems[0]!.type,
        targetId: requestedItems[0]!.id,
        status: 'blocked',
        metadata: { reason: 'dlp_invalid_config', errorCode: normalized.code },
        nowIso,
      }),
    ]);
    return c.json({ error: normalized.message, code: normalized.code }, normalized.status);
  }

  const seenFileIds = new Set<string>();
  const candidates: ZipCandidateFile[] = [];
  let skippedForbiddenCount = 0;
  let singleLabel: string | null = null;

  for (const item of requestedItems) {
    const access = await resolveTargetAccess(c.env.DB, user, item.type, item.id);
    if (
      !access ||
      access.deletedAt !== null ||
      (item.type === 'file' && access.uploadState !== 'active')
    ) {
      return c.json(
        { error: '指定されたアイテムが見つかりません', code: 'ITEM_NOT_FOUND' },
        404
      );
    }

    if (item.type === 'file') {
      if (!can(access.capabilities, 'item.download')) {
        await c.env.DB.batch([
          buildAuditLogStmt(c.env.DB, {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: user.ipAddress,
            action: 'workspace.download_zip',
            targetType: 'file',
            targetId: item.id,
            classificationSnapshot: access.classification,
            status: 'blocked',
            metadata: { reason: 'missing_item_download_capability', effectiveRole: access.effectiveRole },
            nowIso,
          }),
        ]);
        return c.json(
          { error: 'ダウンロード権限がありません', code: 'DOWNLOAD_FORBIDDEN' },
          403
        );
      }

      if (seenFileIds.has(item.id)) continue;
      const row = await c.env.DB.prepare(
        `SELECT f.id, f.folder_id, f.name, f.mime_type, f.classification,
                f.size_bytes, f.updated_at, fv.r2_object_key,
                fv.mime_type AS version_mime_type
         FROM files f
         JOIN file_versions fv ON fv.id = f.current_version_id
         WHERE f.tenant_id = ? AND f.id = ? AND f.deleted_at IS NULL AND f.upload_state = 'active'`
      )
        .bind(user.tenantId, item.id)
        .first<FileVersionJoinRow>();

      if (!row || !row.r2_object_key) {
        return c.json(
          { error: 'ファイルの実体が見つかりません', code: 'ITEM_NOT_FOUND' },
          404
        );
      }

      seenFileIds.add(row.id);
      if (requestedItems.length === 1) singleLabel = row.name;
      candidates.push({
        id: row.id,
        fileName: row.name,
        mimeType: row.version_mime_type ?? row.mime_type,
        classification: row.classification,
        archivePath: sanitizeZipPath(row.name),
        sizeBytes: row.size_bytes,
        r2ObjectKey: row.r2_object_key,
        updatedAt: row.updated_at,
      });
    } else {
      if (!can(access.capabilities, 'folder.list') || !can(access.capabilities, 'item.download')) {
        await c.env.DB.batch([
          buildAuditLogStmt(c.env.DB, {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: user.ipAddress,
            action: 'workspace.download_zip',
            targetType: 'folder',
            targetId: item.id,
            classificationSnapshot: access.classification,
            status: 'blocked',
            metadata: { reason: 'missing_folder_download_capability', effectiveRole: access.effectiveRole },
            nowIso,
          }),
        ]);
        return c.json(
          { error: 'このフォルダをダウンロードする権限がありません', code: 'DOWNLOAD_FORBIDDEN' },
          403
        );
      }

      const descendants = await c.env.DB.prepare(
        `SELECT f.id, f.parent_id, f.name, fc.depth
         FROM folder_closures fc
         JOIN folders f ON f.tenant_id = fc.tenant_id AND f.id = fc.descendant_id
         WHERE fc.tenant_id = ? AND fc.ancestor_id = ? AND f.deleted_at IS NULL
         ORDER BY fc.depth ASC, f.name ASC`
      )
        .bind(user.tenantId, item.id)
        .all<DescendantFolderRow>();

      const folderPathMap = new Map<string, string>();
      for (const folderRow of descendants.results) {
        if (folderRow.depth === 0) {
          folderPathMap.set(folderRow.id, sanitizeZipPath(folderRow.name));
          if (requestedItems.length === 1) singleLabel = folderRow.name;
        } else if (folderRow.parent_id && folderPathMap.has(folderRow.parent_id)) {
          folderPathMap.set(
            folderRow.id,
            `${folderPathMap.get(folderRow.parent_id)!}/${sanitizeZipPath(folderRow.name)}`
          );
        }
      }

      const folderIds = [...folderPathMap.keys()];
      const folderFiles: FileVersionJoinRow[] = [];
      for (const chunk of chunkArray(folderIds, 40)) {
        const placeholders = chunk.map(() => '?').join(', ');
        const res = await c.env.DB.prepare(
          `SELECT f.id, f.folder_id, f.name, f.mime_type, f.classification,
                  f.size_bytes, f.updated_at, fv.r2_object_key,
                  fv.mime_type AS version_mime_type
           FROM files f
           JOIN file_versions fv ON fv.id = f.current_version_id
           WHERE f.tenant_id = ?
             AND f.folder_id IN (${placeholders})
             AND f.deleted_at IS NULL
             AND f.upload_state = 'active'
           ORDER BY f.name ASC`
        )
          .bind(user.tenantId, ...chunk)
          .all<FileVersionJoinRow>();
        folderFiles.push(...res.results);
      }

      if (folderFiles.length > 0) {
        const [folderAccessMap, directFileRolesMap] = await Promise.all([
          resolveUserAccessForFolders(c.env.DB, user.tenantId, user.id, folderIds),
          loadDirectFileRolesMap(
            c.env.DB,
            user.tenantId,
            user.id,
            folderFiles.map((f) => f.id)
          ),
        ]);

        for (const f of folderFiles) {
          if (seenFileIds.has(f.id) || !f.r2_object_key) continue;
          const fileAccess = resolveBatchFileAccess(
            f.id,
            f.folder_id,
            folderAccessMap,
            directFileRolesMap
          );
          if (!can(fileAccess.capabilities, 'item.download')) {
            skippedForbiddenCount++;
            continue;
          }
          seenFileIds.add(f.id);
          const parentPath = f.folder_id ? folderPathMap.get(f.folder_id) ?? '' : '';
          candidates.push({
            id: f.id,
            fileName: f.name,
            mimeType: f.version_mime_type ?? f.mime_type,
            classification: f.classification,
            archivePath: parentPath
              ? `${parentPath}/${sanitizeZipPath(f.name)}`
              : sanitizeZipPath(f.name),
            sizeBytes: f.size_bytes,
            r2ObjectKey: f.r2_object_key,
            updatedAt: f.updated_at,
          });
        }
      }
    }
  }

  if (candidates.length === 0) {
    await c.env.DB.batch([
      buildAuditLogStmt(c.env.DB, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: user.ipAddress,
        action: 'workspace.download_zip',
        targetType: requestedItems[0]!.type,
        targetId: requestedItems[0]!.id,
        status: 'blocked',
        metadata: {
          reason: skippedForbiddenCount > 0 ? 'all_files_forbidden' : 'no_downloadable_files',
          skippedForbiddenCount,
        },
        nowIso,
      }),
    ]);
    return c.json(
      {
        error: 'ダウンロード可能なファイルがありません',
        code: skippedForbiddenCount > 0 ? 'DOWNLOAD_FORBIDDEN' : 'NO_DOWNLOADABLE_FILES',
      },
      403
    );
  }

  const declaredTotalBytes = candidates.reduce((sum, f) => sum + f.sizeBytes, 0);
  if (candidates.length > MAX_ZIP_FILES || declaredTotalBytes > MAX_ZIP_BYTES) {
    return c.json(
      {
        error: 'ZIPダウンロードの上限（最大100ファイル / 100MB）を超えています。対象を絞って再度お試しください。',
        code: 'ZIP_LIMIT_EXCEEDED',
        maxFiles: MAX_ZIP_FILES,
        maxBytes: MAX_ZIP_BYTES,
        actualFiles: candidates.length,
        actualBytes: declaredTotalBytes,
      },
      413
    );
  }

  const dlpRules =
    dlpProfile !== 'not-required'
      ? await loadEnabledDlpRulesForTenant(c.env.DB, user.tenantId)
      : [];

  const zipEntries: ZipEntryInput[] = [];
  let actualTotalBytes = 0;
  for (const candidate of candidates) {
    if (dlpProfile === 'required' && !canContentEngineExtract(candidate.mimeType, candidate.fileName)) {
      const formatBlocked = await inspectBufferedDeliveryContentWithDlp({
        env: c.env,
        tenantId: user.tenantId,
        actor: user,
        fileId: candidate.id,
        intent: 'zip',
        fileName: candidate.fileName,
        contentType: candidate.mimeType,
        classification: candidate.classification,
        profile: dlpProfile,
        nowIso,
        rules: dlpRules,
      });
      if (!formatBlocked.ok) {
        return c.json(formatBlocked.body, formatBlocked.status);
      }
    }

    const head = await c.env.BUCKET.head(candidate.r2ObjectKey);
    if (!head) {
      return c.json(
        { error: 'ストレージ上のファイルが見つかりません', code: 'STORAGE_OBJECT_MISSING' },
        404
      );
    }
    if (actualTotalBytes + head.size > MAX_ZIP_BYTES) {
      return c.json(
        {
          error: 'ZIPダウンロードの上限（最大100ファイル / 100MB）を超えています。対象を絞って再度お試しください。',
          code: 'ZIP_LIMIT_EXCEEDED',
          maxFiles: MAX_ZIP_FILES,
          maxBytes: MAX_ZIP_BYTES,
          actualFiles: candidates.length,
          actualBytes: actualTotalBytes + head.size,
        },
        413
      );
    }
    if (dlpProfile === 'required' && head.size > DELIVERY_EXTRACT_MAX_BYTES) {
      const sizeBlocked = await inspectBufferedDeliveryContentWithDlp({
        env: c.env,
        tenantId: user.tenantId,
        actor: user,
        fileId: candidate.id,
        intent: 'zip',
        fileName: candidate.fileName,
        contentType: candidate.mimeType,
        classification: candidate.classification,
        profile: dlpProfile,
        nowIso,
        knownByteLength: head.size,
        rules: dlpRules,
      });
      if (!sizeBlocked.ok) {
        return c.json(sizeBlocked.body, sizeBlocked.status);
      }
    }

    let data: Uint8Array;
    if (head.size === 0) {
      data = new Uint8Array(0);
    } else {
      const remainingZipBudget = MAX_ZIP_BYTES - actualTotalBytes;
      const obj = await c.env.BUCKET.get(candidate.r2ObjectKey, {
        range: { offset: 0, length: remainingZipBudget + 1 },
      });
      if (!obj) {
        return c.json(
          { error: 'ストレージ上のファイルが見つかりません', code: 'STORAGE_OBJECT_MISSING' },
          404
        );
      }
      if (dlpProfile === 'required' && head.etag && obj.etag && head.etag !== obj.etag) {
        await c.env.DB.batch([
          buildAuditLogStmt(c.env.DB, {
            tenantId: user.tenantId,
            actorId: user.id,
            actorEmail: user.email,
            actorIp: user.ipAddress,
            action: 'file.content_delivery_blocked',
            targetType: 'file',
            targetId: candidate.id,
            classificationSnapshot: candidate.classification,
            status: 'blocked',
            metadata: {
              intent: 'zip',
              profile: dlpProfile,
              reason: 'object_etag_changed_during_read',
              errorCode: 'OBJECT_MODIFIED_AFTER_INSPECTION',
            },
            nowIso,
          }),
        ]);
        return c.json(
          {
            error: 'File content changed during required security inspection',
            code: 'OBJECT_MODIFIED_AFTER_INSPECTION',
          },
          409
        );
      }
      data = new Uint8Array(await obj.arrayBuffer());
    }

    actualTotalBytes += data.byteLength;
    if (actualTotalBytes > MAX_ZIP_BYTES) {
      return c.json(
        {
          error: 'ZIPダウンロードの上限（最大100ファイル / 100MB）を超えています。対象を絞って再度お試しください。',
          code: 'ZIP_LIMIT_EXCEEDED',
          maxFiles: MAX_ZIP_FILES,
          maxBytes: MAX_ZIP_BYTES,
          actualFiles: candidates.length,
          actualBytes: actualTotalBytes,
        },
        413
      );
    }

    if (dlpProfile !== 'not-required') {
      const dlpCheck = await inspectBufferedDeliveryContentWithDlp({
        env: c.env,
        tenantId: user.tenantId,
        actor: user,
        fileId: candidate.id,
        intent: 'zip',
        fileName: candidate.fileName,
        contentType: candidate.mimeType,
        classification: candidate.classification,
        profile: dlpProfile,
        nowIso,
        bytes: data,
        rules: dlpRules,
      });
      if (!dlpCheck.ok) {
        return c.json(dlpCheck.body, dlpCheck.status);
      }
    }

    zipEntries.push({
      path: candidate.archivePath,
      data,
      lastModified: candidate.updatedAt ? new Date(candidate.updatedAt) : undefined,
    });
  }

  let zipResult;
  try {
    zipResult = await buildZipArchiveWithAdapter(c.env, {
      tenantId: user.tenantId,
      operationId: crypto.randomUUID(),
      entries: zipEntries,
      maxTotalBytes: MAX_ZIP_BYTES,
      correlationId: c.req.header('x-correlation-id'),
    });
  } catch (err) {
    if (err instanceof ContentEngineError) {
      await c.env.DB.batch([
        buildAuditLogStmt(c.env.DB, {
          tenantId: user.tenantId,
          actorId: user.id,
          actorEmail: user.email,
          actorIp: user.ipAddress,
          action: 'workspace.download_zip',
          targetType: requestedItems[0]!.type,
          targetId: requestedItems[0]!.id,
          status: 'blocked',
          metadata: {
            reason: 'content_engine_unavailable',
            errorCode: err.code,
            fileCount: zipEntries.length,
          },
          nowIso,
        }),
      ]);
      return c.json(
        {
          error: 'ZIPの生成に失敗しました。Content Engine が利用できないか制限を超過しました。',
          code: err.code,
        },
        err.status
      );
    }
    throw err;
  }

  const zipBytes = zipResult.archiveBytes;

  await c.env.DB.batch([
    buildAuditLogStmt(c.env.DB, {
      tenantId: user.tenantId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: user.ipAddress,
      action: 'workspace.download_zip',
      targetType: requestedItems[0]!.type,
      targetId: requestedItems[0]!.id,
      status: 'allowed',
      metadata: {
        requestedItemCount: requestedItems.length,
        fileCount: zipEntries.length,
        totalBytes: actualTotalBytes,
        skippedForbiddenCount,
        usedContentEngine: zipResult.usedEngine,
      },
      nowIso,
    }),
  ]);

  const zipFilename = singleLabel ? `${singleLabel}.zip` : 'workspace-download.zip';
  return new Response(zipBytes, {
    status: 200,
    headers: {
      'Content-Type': 'application/zip',
      'Content-Disposition': buildZipAttachmentDisposition(zipFilename),
      'Content-Length': String(zipBytes.byteLength),
      ...(zipResult.archiveSha256 ? { 'X-Content-SHA256': zipResult.archiveSha256 } : {}),
      'Cache-Control': 'no-store',
    },
  });
});
