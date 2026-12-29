import type { Kysely, Transaction } from 'kysely';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import { can, isTenantAdmin } from '../domain/capabilities.js';
import { FILES_NOTE_MIME_TYPE } from '../domain/nobita-note.js';
import { normalizeUploadOperationId } from '../domain/upload-operations.js';
import {
  type Hidden404Kind,
  type RequestTargetContext,
  validateTargetId,
} from '../security/denial-audit.js';
import {
  isFolderInTokenScopeInTx,
  readDbClockTimestampInTx,
  resolveTargetAccess,
  resolveTrashedPermissionManageRoleInTx,
  type OltpAuthUser,
} from './authorization-repository.js';
import { verifyApiTokenLiveInTx } from './api-token-repository.js';
import {
  hasTrashedFolderPurgeGrantInTx,
  hasTrashedTrashRestoreGrantInTx,
} from './version-retention-repository.js';
import { authorizeExternalPartnerShareGrantAccess } from './permission-repository.js';

export interface Hidden404DenialMatch {
  readonly targetType: string;
  readonly targetId: string | null;
  readonly targetIds: readonly string[];
  readonly reason: string;
}

type TargetAuthzInspection =
  | { readonly status: 'missing' }
  | { readonly status: 'authorized' }
  | { readonly status: 'denied'; readonly match: Hidden404DenialMatch };

function collectNonEmptyIds(...ids: Array<string | null | undefined>): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const id of ids) {
    const valid = validateTargetId(id);
    if (valid && !seen.has(valid)) {
      seen.add(valid);
      out.push(valid);
    }
  }
  return out;
}

async function hasDeletedAncestor(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  folderId: string | null
): Promise<boolean> {
  if (!folderId) return false;
  const deletedAnc = await tx
    .selectFrom('folder_closures as fc')
    .innerJoin('folders as anc', (join) =>
      join
        .onRef('anc.tenant_id', '=', 'fc.tenant_id')
        .onRef('anc.id', '=', 'fc.ancestor_id')
    )
    .select('anc.id')
    .where('fc.tenant_id', '=', tenantId)
    .where('fc.descendant_id', '=', folderId)
    .where('anc.deleted_at', 'is not', null)
    .limit(1)
    .executeTakeFirst();
  return Boolean(deletedAnc);
}

async function inspectFileAccess(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  fileId: string,
  opts?: {
    allowDeleted?: boolean;
    checkVersionId?: string | null;
    isDownload?: boolean;
    expectedFolderId?: string;
  }
): Promise<TargetAuthzInspection> {
  const fileRow = await tx
    .selectFrom('files')
    .select(['id', 'folder_id', 'deleted_at', 'upload_state'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', fileId)
    .executeTakeFirst();
  if (!fileRow) return { status: 'missing' };
  if (opts?.expectedFolderId && fileRow.folder_id !== opts.expectedFolderId) {
    return { status: 'missing' };
  }
  if (!opts?.allowDeleted && fileRow.deleted_at !== null) return { status: 'missing' };
  if (!opts?.allowDeleted && fileRow.upload_state !== 'active') return { status: 'missing' };
  if (!opts?.allowDeleted && (await hasDeletedAncestor(tx, user.tenantId, fileRow.folder_id))) {
    return { status: 'missing' };
  }

  if (user.apiToken && fileRow.folder_id) {
    const inScope = await isFolderInTokenScopeInTx(
      tx,
      user.tenantId,
      fileRow.folder_id,
      user.apiToken
    );
    if (!inScope) {
      return {
        status: 'denied',
        match: {
          targetType: 'file',
          targetId: fileRow.id,
          targetIds: collectNonEmptyIds(fileRow.id, opts?.checkVersionId),
          reason: 'token_folder_out_of_scope',
        },
      };
    }
  } else if (user.apiToken && !fileRow.folder_id) {
    return {
      status: 'denied',
      match: {
        targetType: 'file',
        targetId: fileRow.id,
        targetIds: collectNonEmptyIds(fileRow.id, opts?.checkVersionId),
        reason: 'token_folder_out_of_scope',
      },
    };
  }

  const access = await resolveTargetAccess(tx, user, 'file', fileRow.id);
  const requiredCap = opts?.isDownload ? 'item.download' : 'item.preview';
  if (!access || access.accessMode !== 'full' || !can(access.capabilities, requiredCap)) {
    return {
      status: 'denied',
      match: {
        targetType: 'file',
        targetId: fileRow.id,
        targetIds: collectNonEmptyIds(fileRow.id, opts?.checkVersionId),
        reason: 'not_authorized_hidden',
      },
    };
  }
  if (opts?.checkVersionId) {
    const verRow = await tx
      .selectFrom('file_objects')
      .select('version_id')
      .where('tenant_id', '=', user.tenantId)
      .where('file_id', '=', fileRow.id)
      .where('version_id', '=', opts.checkVersionId)
      .executeTakeFirst();
    if (!verRow) {
      // Authorized caller asked for a genuinely nonexistent version -> NOT a denial.
      return { status: 'missing' };
    }
  }
  return { status: 'authorized' };
}

async function checkFileExistsAndUnauthorized(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  fileId: string,
  opts?: {
    allowDeleted?: boolean;
    checkVersionId?: string | null;
    isDownload?: boolean;
    expectedFolderId?: string;
  }
): Promise<Hidden404DenialMatch | null> {
  const res = await inspectFileAccess(tx, user, fileId, opts);
  return res.status === 'denied' ? res.match : null;
}

async function inspectFolderAccess(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  folderId: string,
  opts?: { allowDeleted?: boolean; requiredCap?: 'folder.list' | 'folder.create' | 'folder.move' | 'folder.delete' | 'item.upload_new' | 'item.upload_version' }
): Promise<TargetAuthzInspection> {
  const folderRow = await tx
    .selectFrom('folders')
    .select(['id', 'deleted_at'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', folderId)
    .executeTakeFirst();
  if (!folderRow) return { status: 'missing' };
  if (!opts?.allowDeleted && folderRow.deleted_at !== null) return { status: 'missing' };
  if (!opts?.allowDeleted && (await hasDeletedAncestor(tx, user.tenantId, folderRow.id))) {
    return { status: 'missing' };
  }

  if (user.apiToken) {
    const inScope = await isFolderInTokenScopeInTx(
      tx,
      user.tenantId,
      folderRow.id,
      user.apiToken
    );
    if (!inScope) {
      return {
        status: 'denied',
        match: {
          targetType: 'folder',
          targetId: folderRow.id,
          targetIds: [folderRow.id],
          reason: 'token_folder_out_of_scope',
        },
      };
    }
  }

  const access = await resolveTargetAccess(tx, user, 'folder', folderRow.id);
  const requiredCap = opts?.requiredCap ?? 'folder.list';
  if (!access || access.accessMode === null || !can(access.capabilities, requiredCap)) {
    return {
      status: 'denied',
      match: {
        targetType: 'folder',
        targetId: folderRow.id,
        targetIds: [folderRow.id],
        reason: 'not_authorized_hidden',
      },
    };
  }
  return { status: 'authorized' };
}

async function checkFolderExistsAndUnauthorized(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  folderId: string,
  opts?: { allowDeleted?: boolean; requiredCap?: 'folder.list' | 'folder.create' | 'folder.move' | 'folder.delete' | 'item.upload_new' | 'item.upload_version' }
): Promise<Hidden404DenialMatch | null> {
  const res = await inspectFolderAccess(tx, user, folderId, opts);
  return res.status === 'denied' ? res.match : null;
}

/**
 * Resolves whether an HTTP 404 response hid an existing tenant resource from an
 * unauthorized principal (`C-06c` / Issue #45). Returns `null` when the target
 * truly does not exist inside the caller's tenant (`FORCE RLS` prevents cross-
 * tenant existence leakage) or when an authorized user queried a missing sub-resource.
 */
async function checkUploadOperationHidden404(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  operationId: string,
  opts?: { ownOnly?: boolean }
): Promise<Hidden404DenialMatch | null> {
  const parsed = normalizeUploadOperationId(operationId);
  if (!parsed.ok) return null;
  const normalizedOpId = parsed.value;
  const now = new Date();
  const ownRow = await tx
    .selectFrom('upload_operations')
    .select(['operation_id', 'folder_id', 'target_file_id', 'retention_until'])
    .where('tenant_id', '=', user.tenantId)
    .where('actor_id', '=', user.id)
    .where('operation_id', '=', normalizedOpId)
    .executeTakeFirst();
  if (ownRow) {
    if (ownRow.retention_until.getTime() <= now.getTime()) {
      return null;
    }
    const targetIds = collectNonEmptyIds(
      ownRow.operation_id,
      ownRow.folder_id,
      ownRow.target_file_id
    );
    if (user.apiToken) {
      const requiredScope = ownRow.target_file_id ? 'files:version:create' : 'files:create';
      const liveToken = await verifyApiTokenLiveInTx(tx, {
        tenantId: user.tenantId,
        tokenId: user.apiToken.id,
        userId: user.id,
        requiredScope,
        folderId: ownRow.folder_id,
        lockMode: 'share',
      });
      if (!liveToken.ok && liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
        return {
          targetType: 'upload_operation',
          targetId: ownRow.operation_id,
          targetIds,
          reason: 'token_folder_out_of_scope',
        };
      }
    }
    const requiredCap = ownRow.target_file_id ? 'item.upload_version' : 'item.upload_new';
    const folderAccess = await resolveTargetAccess(tx, user, 'folder', ownRow.folder_id);
    if (
      !folderAccess ||
      !folderAccess.exists ||
      folderAccess.deletedAt !== null ||
      folderAccess.accessMode !== 'full' ||
      !can(folderAccess.capabilities, requiredCap)
    ) {
      return {
        targetType: 'upload_operation',
        targetId: ownRow.operation_id,
        targetIds,
        reason: 'not_authorized_hidden',
      };
    }
    return null;
  }

  if (opts?.ownOnly) return null;

  const otherRow = await tx
    .selectFrom('upload_operations')
    .select(['operation_id', 'folder_id'])
    .where('tenant_id', '=', user.tenantId)
    .where('operation_id', '=', normalizedOpId)
    .where('actor_id', '<>', user.id)
    .where('retention_until', '>', now)
    .executeTakeFirst();
  if (otherRow) {
    return {
      targetType: 'upload_operation',
      targetId: otherRow.operation_id,
      targetIds: collectNonEmptyIds(otherRow.operation_id, otherRow.folder_id),
      reason: 'other_user_operation',
    };
  }
  return null;
}

export async function resolveHidden404AuthzDenial(
  db: Kysely<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    kind: Hidden404Kind;
    method: string;
    routeTemplate?: string;
    context: RequestTargetContext;
  }
): Promise<Hidden404DenialMatch | null> {
  const { kind, method, context } = input;
  const p = context.params;
  const q = context.query;
  const b = context.bodyTargetFields;
  const d = context.discriminators;
  const upperMethod = method.toUpperCase();
  const isDownload = d.intent === 'download';

  return withTenantTransaction(db, user.tenantId, async (tx) => {
    switch (kind) {
      case 'file': {
        const fileId = p.fileId ?? b.fileId;
        if (!fileId) return null;
        return checkFileExistsAndUnauthorized(tx, user, fileId, {
          isDownload: isDownload || input.routeTemplate === '/v1/oltp/sync/files/:fileId/chunks',
        });
      }
      case 'file_version': {
        const fileId = p.fileId ?? b.fileId;
        if (!fileId) return null;
        return checkFileExistsAndUnauthorized(tx, user, fileId, {
          checkVersionId: p.versionId ?? null,
          isDownload,
        });
      }
      case 'file_version_prune': {
        if (user.apiToken) return null;
        const fileId = p.fileId ?? b.fileId;
        if (!fileId) return null;
        const fileRow = await tx
          .selectFrom('files')
          .select(['id', 'folder_id', 'deleted_at', 'upload_state'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', fileId)
          .executeTakeFirst();
        if (!fileRow || fileRow.upload_state !== 'active') return null;
        const access = await resolveTargetAccess(tx, user, 'file', fileRow.id);
        const isAdmin = isTenantAdmin(user);
        const isTrashed = fileRow.deleted_at !== null || (access?.deletedAt ?? null) !== null;
        const hasFolderTrashPurge =
          isTrashed && !isAdmin && fileRow.folder_id !== null
            ? await hasTrashedFolderPurgeGrantInTx(tx, user.tenantId, user.id, fileRow.folder_id)
            : false;
        const hasVisibility = isAdmin || access?.accessMode === 'full' || hasFolderTrashPurge;
        if (!hasVisibility) {
          return {
            targetType: 'file',
            targetId: fileRow.id,
            targetIds: collectNonEmptyIds(fileRow.id, ...context.bodyTargetIds),
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'folder': {
        const folderId = p.folderId ?? p.id ?? b.parentId ?? b.folderId;
        if (!folderId) return null;
        return checkFolderExistsAndUnauthorized(tx, user, folderId, {
          requiredCap: upperMethod === 'POST' ? 'folder.create' : upperMethod === 'DELETE' ? 'folder.delete' : 'folder.list',
        });
      }
      case 'folder_move': {
        const srcId = p.folderId ?? p.id;
        if (!srcId) return null;
        const dstId = b.targetParentId;
        const ids = collectNonEmptyIds(srcId, dstId);
        const srcCheck = await inspectFolderAccess(tx, user, srcId, {
          requiredCap: 'folder.move',
        });
        if (srcCheck.status === 'missing') return null;
        if (srcCheck.status === 'denied') {
          return { ...srcCheck.match, targetIds: ids };
        }
        if (dstId) {
          const dstDeny = await checkFolderExistsAndUnauthorized(tx, user, dstId, {
            requiredCap: 'folder.create',
          });
          if (dstDeny) {
            return {
              targetType: 'folder',
              targetId: dstId,
              targetIds: ids,
              reason: dstDeny.reason,
            };
          }
        }
        return null;
      }
      case 'upload_init': {
        const folderId = b.folderId ?? q.folderId;
        const fileId = b.targetFileId ?? b.fileId ?? q.fileId;
        const ids = collectNonEmptyIds(folderId, fileId);
        if (b.operationId) {
          const opDeny = await checkUploadOperationHidden404(tx, user, b.operationId, {
            ownOnly: true,
          });
          if (opDeny) {
            return {
              ...opDeny,
              targetIds: collectNonEmptyIds(opDeny.targetId, ...opDeny.targetIds, ...ids),
            };
          }
        }
        const isVersionUpload =
          d.conflictPolicy === 'new_version' ||
          d.conflictPolicy === 'overwrite' ||
          Boolean(b.targetFileId ?? b.expectedBaseVersionId ?? b.fileId);
        if (folderId) {
          const folderCheck = await inspectFolderAccess(tx, user, folderId, {
            requiredCap: isVersionUpload ? 'item.upload_version' : 'item.upload_new',
          });
          if (folderCheck.status === 'missing') return null;
          if (folderCheck.status === 'denied') {
            return { ...folderCheck.match, targetIds: ids };
          }
        }
        if (fileId) {
          const fileDeny = await checkFileExistsAndUnauthorized(
            tx,
            user,
            fileId,
            folderId ? { expectedFolderId: folderId } : undefined
          );
          if (fileDeny) return { ...fileDeny, targetIds: ids };
        }
        return null;
      }
      case 'upload_session': {
        if (b.operationId) {
          return checkUploadOperationHidden404(tx, user, b.operationId);
        }
        const sessionId = p.sessionId ?? b.sessionId ?? b.versionId;
        if (!sessionId) return null;
        const row = await tx
          .selectFrom('sync_upload_sessions')
          .select(['id', 'actor_id', 'folder_id', 'api_token_id'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', sessionId)
          .executeTakeFirst();
        if (!row) return null;
        if (row.actor_id !== user.id) {
          return {
            targetType: 'upload_session',
            targetId: row.id,
            targetIds: collectNonEmptyIds(row.id, row.folder_id),
            reason: 'other_user_session',
          };
        }
        if (row.api_token_id && user.apiToken?.id !== row.api_token_id) {
          return {
            targetType: 'upload_session',
            targetId: row.id,
            targetIds: collectNonEmptyIds(row.id, row.folder_id),
            reason: 'token_session_mismatch',
          };
        }
        if (row.folder_id) {
          const folderDeny = await checkFolderExistsAndUnauthorized(tx, user, row.folder_id, {
            requiredCap: 'item.upload_new',
          });
          if (folderDeny) {
            return {
              targetType: 'upload_session',
              targetId: row.id,
              targetIds: collectNonEmptyIds(row.id, row.folder_id),
              reason: folderDeny.reason,
            };
          }
        }
        return null;
      }
      case 'upload_operation': {
        const operationId = p.operationId ?? b.operationId;
        if (!operationId) return null;
        return checkUploadOperationHidden404(tx, user, operationId);
      }
      case 'permission_create':
      case 'permission_query': {
        const targetType = d.targetType;
        const targetId = q.targetId ?? b.targetId;
        if (!targetId || (targetType !== 'folder' && targetType !== 'file')) return null;
        if (targetType === 'folder') {
          return checkFolderExistsAndUnauthorized(tx, user, targetId, {
            requiredCap: 'folder.list',
          });
        }
        return checkFileExistsAndUnauthorized(tx, user, targetId);
      }
      case 'permission_id': {
        const permissionId = p.permissionId;
        if (!permissionId) return null;
        const row = await tx
          .selectFrom('permissions')
          .select(['id', 'target_type', 'target_id'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', permissionId)
          .executeTakeFirst();
        if (!row) return null;
        const targetDeny =
          row.target_type === 'folder'
            ? await checkFolderExistsAndUnauthorized(tx, user, row.target_id, {
                requiredCap: 'folder.list',
              })
            : await checkFileExistsAndUnauthorized(tx, user, row.target_id);
        if (targetDeny) {
          return {
            targetType: 'permission',
            targetId: row.id,
            targetIds: collectNonEmptyIds(row.id, row.target_id),
            reason: targetDeny.reason,
          };
        }
        return null;
      }
      case 'permission_delete_id': {
        const permissionId = p.permissionId;
        if (!permissionId) return null;
        const row = await tx
          .selectFrom('permissions')
          .select(['id', 'target_type', 'target_id'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', permissionId)
          .executeTakeFirst();
        if (!row) return null;
        const now = await readDbClockTimestampInTx(tx);
        const access = await resolveTargetAccess(tx, user, row.target_type, row.target_id, {
          asOf: now,
        });
        if (
          !access ||
          !access.exists ||
          (row.target_type === 'file' && access.uploadState !== 'active')
        ) {
          return null;
        }
        if (access.deletedAt === null) {
          const targetDeny =
            row.target_type === 'folder'
              ? await checkFolderExistsAndUnauthorized(tx, user, row.target_id, {
                  requiredCap: 'folder.list',
                })
              : await checkFileExistsAndUnauthorized(tx, user, row.target_id);
          if (targetDeny) {
            return {
              targetType: 'permission',
              targetId: row.id,
              targetIds: collectNonEmptyIds(row.id, row.target_id),
              reason: targetDeny.reason,
            };
          }
          return null;
        }
        const manageRole = isTenantAdmin(user)
          ? 'owner'
          : await resolveTrashedPermissionManageRoleInTx(
              tx,
              user.tenantId,
              user.id,
              {
                targetType: row.target_type,
                targetId: row.target_id,
                folderId: access.folderId,
              },
              now
            );
        if (!manageRole) {
          return {
            targetType: 'permission',
            targetId: row.id,
            targetIds: collectNonEmptyIds(row.id, row.target_id),
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'share_grant': {
        const grantId = p.grantId;
        if (!grantId) return null;
        const row = await tx
          .selectFrom('file_share_grants')
          .select(['id', 'file_id', 'scope'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', grantId)
          .executeTakeFirst();
        if (!row || row.scope !== 'external_partner') return null;
        const fileRow = await tx
          .selectFrom('files')
          .select(['id', 'deleted_at', 'upload_state'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', row.file_id)
          .executeTakeFirst();
        const access = await resolveTargetAccess(tx, user, 'file', row.file_id);
        const decision = authorizeExternalPartnerShareGrantAccess({
          user,
          file: fileRow,
          access,
        });
        if (decision === 'hidden_404_denied') {
          return {
            targetType: 'share_grant',
            targetId: row.id,
            targetIds: collectNonEmptyIds(row.id, row.file_id),
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'note':
      case 'note_attachment': {
        const fileId = p.fileId ?? b.fileId;
        if (!fileId) return null;
        const noteFile = await tx
          .selectFrom('files as f')
          .innerJoin('note_documents as nd', (join) =>
            join
              .onRef('nd.tenant_id', '=', 'f.tenant_id')
              .onRef('nd.file_id', '=', 'f.id')
          )
          .select('f.id')
          .where('f.tenant_id', '=', user.tenantId)
          .where('f.id', '=', fileId)
          .where('f.mime_type', '=', FILES_NOTE_MIME_TYPE)
          .executeTakeFirst();
        if (!noteFile) return null;
        return checkFileExistsAndUnauthorized(tx, user, fileId);
      }
      case 'note_create': {
        const folderId = b.folderId;
        if (!folderId) return null;
        return checkFolderExistsAndUnauthorized(tx, user, folderId, {
          requiredCap: 'item.upload_new',
        });
      }
      case 'timeline_item': {
        const itemType = d.itemType;
        const itemId = p.itemId ?? q.itemId ?? b.itemId;
        if (!itemId) return null;
        if (itemType === 'folder') {
          return checkFolderExistsAndUnauthorized(tx, user, itemId);
        }
        return checkFileExistsAndUnauthorized(tx, user, itemId);
      }
      case 'timeline_comment': {
        const entryId = p.commentId ?? p.entryId;
        if (!entryId) return null;
        const row = await tx
          .selectFrom('timeline_entries')
          .select(['id', 'item_type', 'item_id', 'actor_id'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', entryId)
          .where('family', '=', 'comment')
          .where('content_state', '=', 'visible')
          .executeTakeFirst();
        if (!row) return null;
        const targetCheck =
          row.item_type === 'folder'
            ? await inspectFolderAccess(tx, user, row.item_id)
            : await inspectFileAccess(tx, user, row.item_id);
        if (targetCheck.status === 'missing') return null;
        if (targetCheck.status === 'denied') {
          return {
            targetType: 'comment',
            targetId: row.id,
            targetIds: collectNonEmptyIds(row.id, row.item_id),
            reason: targetCheck.match.reason,
          };
        }
        if (row.actor_id !== user.id && !isTenantAdmin(user)) {
          return {
            targetType: 'comment',
            targetId: row.id,
            targetIds: collectNonEmptyIds(row.id, row.item_id),
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'api_token': {
        const tokenId = p.tokenId;
        if (!tokenId) return null;
        const row = await tx
          .selectFrom('api_tokens')
          .select(['id', 'user_id'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', tokenId)
          .executeTakeFirst();
        if (!row) return null;
        const isRotate =
          input.routeTemplate === '/api/api-tokens/:tokenId/rotate' ||
          input.routeTemplate === '/v1/oltp/api-tokens/:tokenId/rotate';
        if (row.user_id !== user.id && (isRotate || !isTenantAdmin(user))) {
          return {
            targetType: 'api_token',
            targetId: row.id,
            targetIds: [row.id],
            reason: 'other_user_token',
          };
        }
        return null;
      }
      case 'scim_token': {
        const tokenId = p.tokenId;
        if (!tokenId) return null;
        const row = await tx
          .selectFrom('scim_tokens')
          .select('id')
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', tokenId)
          .executeTakeFirst();
        if (!row) return null;
        if (user.role !== 'sys_admin' || user.userType !== 'member') {
          return {
            targetType: 'scim_token',
            targetId: row.id,
            targetIds: [row.id],
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'dlp_rule': {
        const ruleId = p.ruleId;
        if (!ruleId) return null;
        const row = await tx
          .selectFrom('dlp_rules')
          .select('id')
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', ruleId)
          .executeTakeFirst();
        if (!row) return null;
        if (!isTenantAdmin(user)) {
          return {
            targetType: 'dlp_rule',
            targetId: row.id,
            targetIds: [row.id],
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'governance_op': {
        const operationId = p.operationId;
        if (!operationId) return null;
        const row = await tx
          .selectFrom('governance_operations')
          .select(['id', 'target_id', 'requested_by'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', operationId)
          .executeTakeFirst();
        if (!row) return null;
        if (row.requested_by !== user.id && !isTenantAdmin(user)) {
          return {
            targetType: 'governance_operation',
            targetId: row.id,
            targetIds: collectNonEmptyIds(row.id, row.target_id),
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'governance_approval': {
        const requestId = p.requestId;
        if (!requestId) return null;
        const row = await tx
          .selectFrom('governance_approval_requests')
          .select(['id', 'operation_id'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', requestId)
          .executeTakeFirst();
        if (!row) return null;
        if (!isTenantAdmin(user)) {
          return {
            targetType: 'governance_approval',
            targetId: row.id,
            targetIds: collectNonEmptyIds(row.id, row.operation_id),
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'purge_job': {
        const jobId = p.jobId;
        if (!jobId) return null;
        const row = await tx
          .selectFrom('purge_jobs')
          .select(['id', 'requested_by'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', jobId)
          .executeTakeFirst();
        if (!row) return null;
        if (row.requested_by !== user.id && !isTenantAdmin(user)) {
          return {
            targetType: 'purge_job',
            targetId: row.id,
            targetIds: [row.id],
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'trash_restore': {
        const targetId = b.targetId;
        if (!targetId) return null;
        if (d.targetType === 'folder') {
          const folderRow = await tx
            .selectFrom('folders')
            .select(['id'])
            .where('tenant_id', '=', user.tenantId)
            .where('id', '=', targetId)
            .executeTakeFirst();
          if (!folderRow || isTenantAdmin(user)) return null;
          const allowed = await hasTrashedTrashRestoreGrantInTx(tx, user.tenantId, user.id, {
            targetType: 'folder',
            targetId: folderRow.id,
            folderId: folderRow.id,
          });
          if (!allowed) {
            return {
              targetType: 'folder',
              targetId: folderRow.id,
              targetIds: [folderRow.id],
              reason: 'not_authorized_hidden',
            };
          }
          return null;
        }
        if (d.targetType !== 'file') return null;
        const fileRow = await tx
          .selectFrom('files')
          .select(['id', 'folder_id'])
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', targetId)
          .executeTakeFirst();
        if (!fileRow || isTenantAdmin(user)) return null;
        const allowed = await hasTrashedTrashRestoreGrantInTx(tx, user.tenantId, user.id, {
          targetType: 'file',
          targetId: fileRow.id,
          folderId: fileRow.folder_id,
        });
        if (!allowed) {
          return {
            targetType: 'file',
            targetId: fileRow.id,
            targetIds: [fileRow.id],
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'trash_bulk_purge': {
        if (!isTenantAdmin(user) && context.bodyTargetIds.length > 0) {
          return {
            targetType: 'trash',
            targetId: context.bodyTargetIds[0] ?? null,
            targetIds: context.bodyTargetIds,
            reason: 'not_authorized_hidden',
          };
        }
        return null;
      }
      case 'file_or_folder_deleted': {
        if (p.fileId) {
          return checkFileExistsAndUnauthorized(tx, user, p.fileId, { allowDeleted: true });
        }
        if (p.folderId) {
          return checkFolderExistsAndUnauthorized(tx, user, p.folderId, {
            allowDeleted: true,
            requiredCap: 'folder.delete',
          });
        }
        return null;
      }
      default:
        return null;
    }
  });
}
