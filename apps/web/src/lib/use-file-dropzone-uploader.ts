'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ApiClientError,
  listFileVersions,
  listFolderChildren,
  MULTIPART_THRESHOLD_BYTES,
  registerAuthPurgeHook,
  uploadWorkspaceFile,
} from '@/lib/files-api';
import {
  ensureFolderTree,
  extractUploadEntriesFromDataTransfer,
  extractUploadEntriesFromFileList,
  type ExtractedUploadTree,
} from '@/lib/folder-upload-tree';
import { getWorkspaceSyncStore } from '@/lib/sync-store';
import type { FileItem, UploadTaskProgress } from '@/types/files';

export type BaseVersionLookupState =
  | 'resolved'
  | 'pending_id_for_observed_target'
  | 'pending_folder_scan';

export interface ObservedBaseVersionSnapshot {
  baseLookupState: BaseVersionLookupState;
  originalTargetFileId?: string;
  targetFileId?: string;
  observedVersionNum?: number;
  expectedBaseVersionId?: string;
}

export type UploadVersionConflictKind =
  | 'base_version_conflict'
  | 'version_required'
  | 'file_conflict_during_commit';

export interface UploadVersionConflictInfo {
  kind: UploadVersionConflictKind;
  latestLoaded: boolean;
  loadingLatest: boolean;
  loadError?: string;
  serverCurrentVersionId?: string;
  latestFileId?: string;
  latestVersionId?: string;
  latestVersionNum?: number;
  latestSizeBytes?: number;
  latestUpdatedAt?: string;
  fileNoLongerExists?: boolean;
  targetFileReplaced?: boolean;
}

export type InspectedLatestUploadTarget =
  | {
      exists: true;
      fileId: string;
      versionId: string;
      versionNum: number;
      sizeBytes: number;
      updatedAt: string;
    }
  | {
      exists: false;
    };

export interface UploadQueueItem {
  localId: string;
  originFolderId: string;
  authGen?: number;
  fileName: string;
  relativePath?: string;
  folderPath?: string;
  folderResolved: boolean;
  conflictPolicy: 'fail' | 'new_version';
  baseLookupState: BaseVersionLookupState;
  originalTargetFileId?: string;
  targetFileId?: string;
  observedVersionNum?: number;
  expectedBaseVersionId?: string;
  file: File;
  targetFolderId: string;
  sizeBytes: number;
  mode: 'single' | 'multipart';
  status: 'uploading' | 'done' | 'cancelled' | 'error' | 'conflict';
  percent: number;
  completedParts?: number;
  totalParts?: number;
  errorMessage?: string;
  conflictInfo?: UploadVersionConflictInfo;
  controller: AbortController;
}

const MAX_QUEUE_ITEMS = 50;
const MAX_BASE_VERSION_SCAN_PAGES = 50;

/**
 * Keeps all active (`uploading`) and conflicted (`conflict`) items intact so
 * large batches never silently evict actionable conflict rows, capping only
 * terminal history (`done` / `error` / `cancelled`) entries.
 */
export function trimUploadQueue(
  items: readonly UploadQueueItem[],
  maxItems = MAX_QUEUE_ITEMS
): UploadQueueItem[] {
  let activeCount = 0;
  for (const item of items) {
    if (item.status === 'uploading' || item.status === 'conflict') {
      activeCount += 1;
    }
  }
  const terminalBudget = Math.max(0, maxItems - activeCount);
  let keptTerminals = 0;
  const result: UploadQueueItem[] = [];
  for (const item of items) {
    if (item.status === 'uploading' || item.status === 'conflict') {
      result.push(item);
      continue;
    }
    if (keptTerminals < terminalBudget) {
      keptTerminals += 1;
      result.push(item);
    }
  }
  return result;
}

function matchesActiveTargetFile(f: FileItem, fileName: string): boolean {
  return (
    f.name === fileName &&
    !f.optimistic &&
    !f.id.startsWith('pending:') &&
    f.deleted_at == null
  );
}

function extractVersionId(
  v: { id?: string; versionId?: string } | undefined
): string | undefined {
  if (!v) return undefined;
  if (typeof v.id === 'string' && v.id.length > 0) return v.id;
  if (typeof v.versionId === 'string' && v.versionId.length > 0) return v.versionId;
  return undefined;
}

export function captureObservedBaseSnapshotFromDirectory(input: {
  fileName: string;
  conflictPolicy: 'fail' | 'new_version';
  sizeBytes?: number;
  directoryFiles: readonly FileItem[];
  directoryExistsInCache: boolean;
  directoryNextCursor: string | null;
}): ObservedBaseVersionSnapshot {
  if (
    input.conflictPolicy !== 'new_version' ||
    (input.sizeBytes !== undefined && input.sizeBytes >= MULTIPART_THRESHOLD_BYTES)
  ) {
    return { baseLookupState: 'resolved' };
  }

  const matched = input.directoryFiles.find((f) =>
    matchesActiveTargetFile(f, input.fileName)
  );
  if (matched) {
    if (
      typeof matched.current_version_id === 'string' &&
      matched.current_version_id.length > 0
    ) {
      return {
        baseLookupState: 'resolved',
        targetFileId: matched.id,
        observedVersionNum: matched.current_version_num,
        expectedBaseVersionId: matched.current_version_id,
      };
    }
    return {
      baseLookupState: 'pending_id_for_observed_target',
      targetFileId: matched.id,
      observedVersionNum: matched.current_version_num,
    };
  }

  if (input.directoryExistsInCache && input.directoryNextCursor === null) {
    return { baseLookupState: 'resolved' };
  }

  return { baseLookupState: 'pending_folder_scan' };
}

export async function resolveBaseForQueueSnapshot(input: {
  targetFolderId: string;
  fileName: string;
  conflictPolicy: 'fail' | 'new_version';
  snapshot: ObservedBaseVersionSnapshot;
  signal?: AbortSignal;
  listFolderChildrenFn?: typeof listFolderChildren;
  listFileVersionsFn?: typeof listFileVersions;
  maxScanPages?: number;
  onSnapshotChange?: (next: ObservedBaseVersionSnapshot) => void;
}): Promise<ObservedBaseVersionSnapshot> {
  if (
    input.conflictPolicy !== 'new_version' ||
    input.snapshot.baseLookupState === 'resolved'
  ) {
    return input.snapshot;
  }

  const listFileVersionsFn = input.listFileVersionsFn ?? listFileVersions;

  if (input.snapshot.baseLookupState === 'pending_id_for_observed_target') {
    const { targetFileId, observedVersionNum } = input.snapshot;
    if (!targetFileId || observedVersionNum === undefined) {
      throw new Error('基準バージョンの観測情報が不足しています。');
    }
    const res = await listFileVersionsFn(targetFileId, {
      limit: 10,
      signal: input.signal,
    });
    const matchedVer = res.versions.find(
      (v) => v.versionNum === observedVersionNum
    );
    const verId = extractVersionId(
      matchedVer as { id?: string; versionId?: string } | undefined
    );
    return {
      baseLookupState: 'resolved',
      targetFileId,
      observedVersionNum,
      ...(verId ? { expectedBaseVersionId: verId } : {}),
    };
  }

  // `pending_folder_scan`: always scan from page 1 (`cursor = null`) with default sort
  // so we never send a cursor produced under a different sort order (`400 INVALID_CURSOR`).
  const listFolderChildrenFn = input.listFolderChildrenFn ?? listFolderChildren;
  const maxScanPages = Math.max(1, input.maxScanPages ?? MAX_BASE_VERSION_SCAN_PAGES);
  let cursor: string | null = null;
  let lastNextCursor: string | null = null;
  let matched: FileItem | undefined;

  for (let pageIdx = 0; pageIdx < maxScanPages; pageIdx += 1) {
    const page = await listFolderChildrenFn(input.targetFolderId, cursor, 200, {
      includeBreadcrumbs: false,
      signal: input.signal,
    });
    matched = page.files.find((f) => matchesActiveTargetFile(f, input.fileName));
    lastNextCursor = page.nextCursor;
    if (matched || !page.nextCursor) {
      break;
    }
    cursor = page.nextCursor;
  }

  if (!matched) {
    if (lastNextCursor !== null) {
      throw new Error(
        'フォルダ内のファイル数が多すぎるため基準バージョンを確認できませんでした。最新のフォルダ表示から対象ファイルを確認してください。'
      );
    }
    return { baseLookupState: 'resolved' };
  }

  if (
    typeof matched.current_version_id === 'string' &&
    matched.current_version_id.length > 0
  ) {
    return {
      baseLookupState: 'resolved',
      targetFileId: matched.id,
      observedVersionNum: matched.current_version_num,
      expectedBaseVersionId: matched.current_version_id,
    };
  }

  // Persist the discovered target and observed versionNum BEFORE invoking listFileVersions
  // so a transient failure or abort during version-ID lookup never triggers a re-scan to V3.
  const observedSnap: ObservedBaseVersionSnapshot = {
    baseLookupState: 'pending_id_for_observed_target',
    targetFileId: matched.id,
    observedVersionNum: matched.current_version_num,
  };
  input.onSnapshotChange?.(observedSnap);

  const res = await listFileVersionsFn(matched.id, {
    limit: 10,
    signal: input.signal,
  });
  const matchedVer = res.versions.find(
    (v) => v.versionNum === matched!.current_version_num
  );
  const verId = extractVersionId(
    matchedVer as { id?: string; versionId?: string } | undefined
  );
  return {
    baseLookupState: 'resolved',
    targetFileId: matched.id,
    observedVersionNum: matched.current_version_num,
    ...(verId ? { expectedBaseVersionId: verId } : {}),
  };
}

export function classifyUploadVersionConflict(
  err: unknown,
  options: {
    conflictPolicy: 'fail' | 'new_version';
    canUploadVersion: boolean;
    sizeBytes: number;
  }
): { kind: UploadVersionConflictKind; serverCurrentVersionId?: string } | null {
  if (
    options.conflictPolicy !== 'new_version' ||
    !options.canUploadVersion ||
    options.sizeBytes >= MULTIPART_THRESHOLD_BYTES
  ) {
    return null;
  }
  if (!(err instanceof ApiClientError)) return null;
  const code = err.code?.toUpperCase();
  if (err.status === 409 && code === 'BASE_VERSION_CONFLICT') {
    const currentVersionId =
      typeof err.details?.currentVersionId === 'string' &&
      err.details.currentVersionId.length > 0
        ? err.details.currentVersionId
        : undefined;
    return {
      kind: 'base_version_conflict',
      ...(currentVersionId ? { serverCurrentVersionId: currentVersionId } : {}),
    };
  }
  if (err.status === 400 && code === 'EXPECTED_VERSION_REQUIRED') {
    return { kind: 'version_required' };
  }
  if (err.status === 409 && code === 'FILE_CONFLICT') {
    return { kind: 'file_conflict_during_commit' };
  }
  return null;
}

export function formatUploadConflictMessage(
  kind: UploadVersionConflictKind
): string {
  switch (kind) {
    case 'base_version_conflict':
      return '他の操作により新しい版がアップロードされています。最新版を確認してから重ねて再アップロードしてください。';
    case 'version_required':
      return '同じ名前のファイルが他で作成されました。最新版を確認してから重ねて再アップロードしてください。';
    case 'file_conflict_during_commit':
      return 'アップロード完了前に他の操作でファイルが更新されました。最新版を確認してから重ねて再アップロードしてください。';
  }
}

export async function inspectLatestUploadConflictTarget(input: {
  targetFolderId: string;
  fileName: string;
  signal?: AbortSignal;
  listFolderChildrenFn?: typeof listFolderChildren;
  listFileVersionsFn?: typeof listFileVersions;
  maxScanPages?: number;
}): Promise<InspectedLatestUploadTarget> {
  const listFolderChildrenFn = input.listFolderChildrenFn ?? listFolderChildren;
  const listFileVersionsFn = input.listFileVersionsFn ?? listFileVersions;
  const maxScanPages = Math.max(1, input.maxScanPages ?? MAX_BASE_VERSION_SCAN_PAGES);
  let cursor: string | null = null;
  let lastNextCursor: string | null = null;
  let matched: FileItem | undefined;

  for (let pageIdx = 0; pageIdx < maxScanPages; pageIdx += 1) {
    const page = await listFolderChildrenFn(input.targetFolderId, cursor, 200, {
      includeBreadcrumbs: false,
      signal: input.signal,
    });
    matched = page.files.find((f) => matchesActiveTargetFile(f, input.fileName));
    lastNextCursor = page.nextCursor;
    if (matched || !page.nextCursor) {
      break;
    }
    cursor = page.nextCursor;
  }

  if (!matched) {
    if (lastNextCursor !== null) {
      throw new Error(
        'フォルダ内のファイル数が多すぎるため最新版を確認できませんでした。フォルダを再読み込みしてから対象ファイルを確認してください。'
      );
    }
    return { exists: false };
  }

  let versionId: string | undefined =
    typeof matched.current_version_id === 'string' &&
    matched.current_version_id.length > 0
      ? matched.current_version_id
      : undefined;
  if (!versionId) {
    const res = await listFileVersionsFn(matched.id, {
      limit: 10,
      signal: input.signal,
    });
    const matchedVer = res.versions.find(
      (v) => v.versionNum === matched!.current_version_num
    );
    versionId = extractVersionId(
      matchedVer as { id?: string; versionId?: string } | undefined
    );
  }
  if (!versionId) {
    throw new Error(
      '最新版のバージョン ID を取得できませんでした。画面を再読み込みしてからお試しください。'
    );
  }
  return {
    exists: true,
    fileId: matched.id,
    versionId,
    versionNum: matched.current_version_num,
    sizeBytes: matched.size_bytes,
    updatedAt: matched.updated_at,
  };
}

export function buildReappliedSnapshotFromConflict(
  conflictInfo: UploadVersionConflictInfo | undefined,
  originalTargetFileId?: string
): ObservedBaseVersionSnapshot | null {
  if (!conflictInfo || !conflictInfo.latestLoaded || conflictInfo.loadingLatest) {
    return null;
  }
  if (conflictInfo.targetFileReplaced) {
    return null;
  }
  if (conflictInfo.fileNoLongerExists) {
    return { baseLookupState: 'resolved' };
  }
  if (
    originalTargetFileId &&
    conflictInfo.latestFileId &&
    conflictInfo.latestFileId !== originalTargetFileId
  ) {
    return null;
  }
  if (conflictInfo.latestFileId && conflictInfo.latestVersionId) {
    return {
      baseLookupState: 'resolved',
      targetFileId: conflictInfo.latestFileId,
      observedVersionNum: conflictInfo.latestVersionNum,
      expectedBaseVersionId: conflictInfo.latestVersionId,
    };
  }
  return null;
}

export function shouldSyncDeltaOnUploadFailure(
  err: unknown,
  context: {
    conflictPolicy: 'fail' | 'new_version';
    canUploadVersion: boolean;
    sizeBytes: number;
  }
): boolean {
  const isAbort = err instanceof DOMException && err.name === 'AbortError';
  if (isAbort) return false;
  return classifyUploadVersionConflict(err, context) !== null;
}

export function resolveFolderRetryCatchTransition(input: {
  aborted: boolean;
  sessionActive: boolean;
  err: unknown;
}): { status: 'cancelled' | 'error'; errorMessage: string } {
  if (input.aborted) {
    return {
      status: 'cancelled',
      errorMessage: 'キャンセルされました',
    };
  }
  if (!input.sessionActive) {
    return {
      status: 'error',
      errorMessage: 'フォルダ切替・権限変更・認証変更により再試行を中断しました。',
    };
  }
  const message =
    input.err instanceof ApiClientError
      ? input.err.message
      : input.err instanceof Error
        ? input.err.message
        : 'フォルダの作成に失敗しました';
  return {
    status: 'error',
    errorMessage: `フォルダ作成エラー: ${message}`,
  };
}

export function buildRetrySnapshotForQueueItem(
  item: Pick<
    UploadQueueItem,
    | 'folderResolved'
    | 'conflictPolicy'
    | 'sizeBytes'
    | 'fileName'
    | 'baseLookupState'
    | 'targetFileId'
    | 'observedVersionNum'
    | 'expectedBaseVersionId'
  >,
  resolvedDirView?: {
    files: readonly FileItem[];
    existsInCache: boolean;
    nextCursor: string | null;
  }
): ObservedBaseVersionSnapshot {
  if (
    item.sizeBytes >= MULTIPART_THRESHOLD_BYTES ||
    item.conflictPolicy !== 'new_version'
  ) {
    return { baseLookupState: 'resolved' };
  }
  if (
    !item.folderResolved &&
    item.baseLookupState === 'pending_folder_scan' &&
    resolvedDirView
  ) {
    return captureObservedBaseSnapshotFromDirectory({
      fileName: item.fileName,
      conflictPolicy: item.conflictPolicy,
      sizeBytes: item.sizeBytes,
      directoryFiles: resolvedDirView.files,
      directoryExistsInCache: resolvedDirView.existsInCache,
      directoryNextCursor: resolvedDirView.nextCursor,
    });
  }
  return {
    baseLookupState: item.baseLookupState,
    targetFileId: item.targetFileId,
    observedVersionNum: item.observedVersionNum,
    expectedBaseVersionId: item.expectedBaseVersionId,
  };
}

export function canStartNewVersionUpload(
  conflictPolicy: 'fail' | 'new_version',
  canUploadVersion: boolean
): boolean {
  return conflictPolicy !== 'new_version' || canUploadVersion;
}

export function canRetryUploadItem(
  item: Pick<UploadQueueItem, 'status' | 'conflictPolicy' | 'originFolderId'>,
  context: {
    disabled: boolean;
    canUploadVersion: boolean;
    currentFolderId: string;
  }
): boolean {
  if (context.disabled) return false;
  if (item.status !== 'error' && item.status !== 'cancelled') return false;
  if (!canStartNewVersionUpload(item.conflictPolicy, context.canUploadVersion)) {
    return false;
  }
  if (item.originFolderId !== context.currentFolderId) {
    return false;
  }
  return true;
}

export function transitionUploadFailureQueueItem(
  item: UploadQueueItem,
  err: unknown,
  context: {
    conflictPolicy: 'fail' | 'new_version';
    canUploadVersion: boolean;
    currentFolderId: string;
  }
): { nextItem: UploadQueueItem; shouldSyncDelta: boolean } {
  const isAbort = err instanceof DOMException && err.name === 'AbortError';
  if (!isAbort) {
    const conflict = classifyUploadVersionConflict(err, {
      conflictPolicy: context.conflictPolicy,
      canUploadVersion: context.canUploadVersion,
      sizeBytes: item.sizeBytes,
    });
    if (conflict) {
      if (item.originFolderId !== context.currentFolderId) {
        return {
          shouldSyncDelta: true,
          nextItem: {
            ...item,
            status: 'error',
            percent: 0,
            completedParts: undefined,
            totalParts: undefined,
            conflictInfo: undefined,
            errorMessage:
              '移動前のフォルダで版競合が発生しました。元のフォルダへ戻って最新版を確認してから再度アップロードしてください。',
          },
        };
      }
      return {
        shouldSyncDelta: true,
        nextItem: {
          ...item,
          status: 'conflict',
          percent: 0,
          completedParts: undefined,
          totalParts: undefined,
          errorMessage: formatUploadConflictMessage(conflict.kind),
          conflictInfo: {
            kind: conflict.kind,
            latestLoaded: false,
            loadingLatest: false,
            ...(conflict.serverCurrentVersionId
              ? { serverCurrentVersionId: conflict.serverCurrentVersionId }
              : {}),
          },
        },
      };
    }
  }
  const isFailPolicyConflict =
    !isAbort &&
    context.conflictPolicy === 'fail' &&
    err instanceof ApiClientError &&
    err.status === 409 &&
    err.code?.toUpperCase() === 'FILE_CONFLICT';
  return {
    shouldSyncDelta: false,
    nextItem: {
      ...item,
      status: isAbort ? 'cancelled' : 'error',
      conflictInfo: undefined,
      errorMessage: isAbort
        ? 'キャンセルされました'
        : isFailPolicyConflict
          ? '同名のファイルがすでに存在します（同名ファイル: エラー通知）。'
          : err instanceof ApiClientError
            ? err.message
            : err instanceof Error
              ? err.message
              : 'アップロードに失敗しました',
    },
  };
}

export function invalidateQueueOnFolderChange(
  queue: readonly UploadQueueItem[],
  nextFolderId: string
): UploadQueueItem[] {
  return trimUploadQueue(
    queue.filter(
      (item) => !(item.status === 'conflict' && item.originFolderId !== nextFolderId)
    )
  );
}

export function invalidateQueueOnDemotion(
  queue: readonly UploadQueueItem[]
): UploadQueueItem[] {
  return trimUploadQueue(
    queue.map((item) =>
      (item.status === 'conflict' || item.status === 'uploading') &&
      item.conflictPolicy === 'new_version'
        ? {
            ...item,
            status: 'error',
            conflictInfo: undefined,
            errorMessage:
              '上書き権限が取り消されたため、新バージョンとしての再アップロードはできません。',
          }
        : item
    )
  );
}

export function isUploadSessionActive(input: {
  mounted: boolean;
  currentSessionGen: number;
  expectedSessionGen: number;
  currentVersionUploadGen?: number;
  expectedVersionUploadGen?: number;
  currentFolderId: string;
  originFolderId: string;
  conflictPolicy: 'fail' | 'new_version';
  canUploadVersion: boolean;
}): boolean {
  if (!input.mounted) return false;
  if (input.currentSessionGen !== input.expectedSessionGen) return false;
  if (
    input.conflictPolicy === 'new_version' &&
    input.currentVersionUploadGen !== undefined &&
    input.expectedVersionUploadGen !== undefined &&
    input.currentVersionUploadGen !== input.expectedVersionUploadGen
  ) {
    return false;
  }
  if (input.currentFolderId !== input.originFolderId) return false;
  if (!canStartNewVersionUpload(input.conflictPolicy, input.canUploadVersion)) {
    return false;
  }
  return true;
}

export async function executeGuardedUploadTask(input: {
  isActive: () => boolean;
  onBlocked: (message: string) => void;
  onStartOptimistic: () => void;
  onFailOptimistic: () => void;
  runUpload: () => Promise<{ file: FileItem; aiClassificationQueued: boolean }>;
  onComplete: (file: FileItem) => void;
  onFailure: (err: unknown) => void;
  blockedMessage?: string;
}): Promise<'started_completed' | 'started_failed' | 'blocked'> {
  if (!input.isActive()) {
    input.onBlocked(
      input.blockedMessage ??
        'フォルダ切替・権限変更・画面離脱によりアップロードを開始しませんでした。'
    );
    return 'blocked';
  }
  input.onStartOptimistic();
  try {
    const res = await input.runUpload();
    input.onComplete(res.file);
    return 'started_completed';
  } catch (err) {
    input.onFailOptimistic();
    input.onFailure(err);
    return 'started_failed';
  }
}

export function useFileDropzoneUploader({
  folderId,
  disabled = false,
  canUploadVersion = true,
  onUploaded,
  onRegisterEnqueueFiles,
}: {
  folderId: string;
  disabled?: boolean;
  canUploadVersion?: boolean;
  onUploaded?: (file?: FileItem) => void;
  onRegisterEnqueueFiles?: (
    fn: ((files: FileList | File[]) => void) | null
  ) => void;
}) {
  const [dragging, setDragging] = useState(false);
  const [conflictPolicyState, setConflictPolicyState] = useState<
    'fail' | 'new_version'
  >('fail');

  // Roles without `item.upload_version` must never send `new_version`.
  const conflictPolicy = canUploadVersion ? conflictPolicyState : 'fail';
  const setConflictPolicy = useCallback(
    (next: 'fail' | 'new_version') => {
      setConflictPolicyState(canUploadVersion ? next : 'fail');
    },
    [canUploadVersion]
  );
  const [queue, setQueue] = useState<UploadQueueItem[]>([]);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);
  const canUploadVersionRef = useRef(canUploadVersion);
  canUploadVersionRef.current = canUploadVersion;
  const currentFolderIdRef = useRef(folderId);
  currentFolderIdRef.current = folderId;
  const sessionGenRef = useRef(0);
  const versionUploadGenRef = useRef(0);
  const authGenRef = useRef(0);
  const mountedRef = useRef(true);
  const inspectControllersRef = useRef<Map<string, AbortController>>(new Map());
  const activeUploadControllersRef = useRef<Map<string, AbortController>>(
    new Map()
  );
  const activeUploadMetaRef = useRef<
    Map<
      AbortController,
      { conflictPolicy: 'fail' | 'new_version'; originFolderId: string }
    >
  >(new Map());
  const activeOptimisticIdsRef = useRef<Map<AbortController, string>>(new Map());
  const optimisticSeqRef = useRef(0);
  const queueRef = useRef<UploadQueueItem[]>([]);
  queueRef.current = queue;
  const registerActiveUpload = useCallback(
    (
      localId: string,
      controller: AbortController,
      meta?: { conflictPolicy: 'fail' | 'new_version'; originFolderId: string }
    ) => {
      const existing = activeUploadControllersRef.current.get(localId);
      if (existing && existing !== controller) {
        existing.abort();
        activeUploadMetaRef.current.delete(existing);
        const staleOptimisticId = activeOptimisticIdsRef.current.get(existing);
        if (staleOptimisticId) {
          activeOptimisticIdsRef.current.delete(existing);
          getWorkspaceSyncStore().failOrCancelOptimisticUpload(staleOptimisticId);
        }
      }
      activeUploadControllersRef.current.set(localId, controller);
      if (meta) {
        activeUploadMetaRef.current.set(controller, meta);
      }
    },
    []
  );
  const unregisterActiveUpload = useCallback(
    (localId: string, controller: AbortController) => {
      activeUploadMetaRef.current.delete(controller);
      if (activeUploadControllersRef.current.get(localId) === controller) {
        activeUploadControllersRef.current.delete(localId);
      }
    },
    []
  );
  const prevFolderIdRef = useRef(folderId);
  if (prevFolderIdRef.current !== folderId) {
    prevFolderIdRef.current = folderId;
    sessionGenRef.current += 1;
  }
  const prevCanUploadVersionRef = useRef(canUploadVersion);
  if (prevCanUploadVersionRef.current !== canUploadVersion) {
    prevCanUploadVersionRef.current = canUploadVersion;
    if (!canUploadVersion) {
      versionUploadGenRef.current += 1;
    }
  }

  useEffect(() => {
    const controllers = inspectControllersRef.current;
    for (const c of controllers.values()) {
      c.abort();
    }
    controllers.clear();
    const syncStore = getWorkspaceSyncStore();
    for (const [localId, c] of Array.from(
      activeUploadControllersRef.current.entries()
    )) {
      const meta = activeUploadMetaRef.current.get(c);
      if (meta && meta.originFolderId !== folderId) {
        c.abort();
        activeUploadControllersRef.current.delete(localId);
        activeUploadMetaRef.current.delete(c);
        const optId = activeOptimisticIdsRef.current.get(c);
        if (optId) {
          activeOptimisticIdsRef.current.delete(c);
          syncStore.failOrCancelOptimisticUpload(optId);
        }
      }
    }
    setQueue((prev) =>
      trimUploadQueue(
        invalidateQueueOnFolderChange(prev, folderId).map((item) =>
          item.status === 'uploading' && item.originFolderId !== folderId
            ? {
                ...item,
                status: 'cancelled',
                conflictInfo: undefined,
                errorMessage:
                  'フォルダが切り替わったためアップロードを中断しました。',
              }
            : item
        )
      )
    );
  }, [folderId]);

  useEffect(() => {
    if (canUploadVersion) return;
    const controllers = inspectControllersRef.current;
    for (const c of controllers.values()) {
      c.abort();
    }
    controllers.clear();
    const syncStore = getWorkspaceSyncStore();
    for (const [localId, c] of Array.from(
      activeUploadControllersRef.current.entries()
    )) {
      const meta = activeUploadMetaRef.current.get(c);
      if (meta?.conflictPolicy === 'new_version') {
        c.abort();
        activeUploadControllersRef.current.delete(localId);
        activeUploadMetaRef.current.delete(c);
        const optId = activeOptimisticIdsRef.current.get(c);
        if (optId) {
          activeOptimisticIdsRef.current.delete(c);
          syncStore.failOrCancelOptimisticUpload(optId);
        }
      }
    }
    setQueue((prev) => invalidateQueueOnDemotion(prev));
  }, [canUploadVersion]);

  useEffect(() => {
    return registerAuthPurgeHook(() => {
      sessionGenRef.current += 1;
      versionUploadGenRef.current += 1;
      authGenRef.current += 1;
      for (const c of inspectControllersRef.current.values()) {
        c.abort();
      }
      inspectControllersRef.current.clear();
      for (const c of activeUploadControllersRef.current.values()) {
        c.abort();
      }
      activeUploadControllersRef.current.clear();
      activeUploadMetaRef.current.clear();
      activeOptimisticIdsRef.current.clear();
      setQueue([]);
    });
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    const inspectControllers = inspectControllersRef.current;
    const uploadControllers = activeUploadControllersRef.current;
    const uploadMeta = activeUploadMetaRef.current;
    const optimisticIds = activeOptimisticIdsRef.current;
    return () => {
      mountedRef.current = false;
      sessionGenRef.current += 1;
      versionUploadGenRef.current += 1;
      authGenRef.current += 1;
      for (const c of inspectControllers.values()) {
        c.abort();
      }
      inspectControllers.clear();
      for (const c of uploadControllers.values()) {
        c.abort();
      }
      uploadControllers.clear();
      uploadMeta.clear();
      const syncStore = getWorkspaceSyncStore();
      for (const optimisticId of optimisticIds.values()) {
        syncStore.failOrCancelOptimisticUpload(optimisticId);
      }
      optimisticIds.clear();
    };
  }, []);

  const isSessionActiveFor = useCallback(
    (
      expectedSessionGen: number,
      originFolderId: string,
      policy: 'fail' | 'new_version',
      expectedVersionUploadGen?: number
    ): boolean =>
      isUploadSessionActive({
        mounted: mountedRef.current,
        currentSessionGen: sessionGenRef.current,
        expectedSessionGen,
        currentVersionUploadGen: versionUploadGenRef.current,
        expectedVersionUploadGen,
        currentFolderId: currentFolderIdRef.current,
        originFolderId,
        conflictPolicy: policy,
        canUploadVersion: canUploadVersionRef.current,
      }),
    []
  );

  const runUploadTask = useCallback(
    (
      localId: string,
      file: File,
      targetFolderId: string,
      controller: AbortController,
      options: {
        conflictPolicy: 'fail' | 'new_version';
        originFolderId: string;
        expectedSessionGen: number;
        expectedVersionUploadGen?: number;
        targetFileId?: string;
        expectedBaseVersionId?: string;
      }
    ) => {
      const syncStore = getWorkspaceSyncStore();
      optimisticSeqRef.current += 1;
      const optimisticId = `pending:${localId}:${optimisticSeqRef.current}`;
      const startAuthGen = authGenRef.current;
      registerActiveUpload(localId, controller, {
        conflictPolicy: options.conflictPolicy,
        originFolderId: options.originFolderId,
      });
      const isUploadStillValid = () =>
        authGenRef.current === startAuthGen &&
        !controller.signal.aborted &&
        activeUploadControllersRef.current.get(localId) === controller &&
        isSessionActiveFor(
          options.expectedSessionGen,
          options.originFolderId,
          options.conflictPolicy,
          options.expectedVersionUploadGen
        );

      void executeGuardedUploadTask({
        isActive: isUploadStillValid,
        blockedMessage: !canStartNewVersionUpload(
          options.conflictPolicy,
          canUploadVersionRef.current
        )
          ? '上書き権限がないため、新バージョンとしてのアップロードは実行できません。'
          : 'フォルダ切替・認証変更・画面離脱によりアップロードを開始しませんでした。',
        onBlocked: (message) => {
          unregisterActiveUpload(localId, controller);
          if (!mountedRef.current || authGenRef.current !== startAuthGen) return;
          setQueue((prev) =>
            trimUploadQueue(
              prev.map((q) =>
                q.localId === localId && q.controller === controller
                  ? {
                      ...q,
                      status: 'error',
                      conflictInfo: undefined,
                      errorMessage: message,
                    }
                  : q
              )
            )
          );
        },
        onStartOptimistic: () => {
          activeOptimisticIdsRef.current.set(controller, optimisticId);
          syncStore.startOptimisticUpload(targetFolderId, optimisticId, {
            name: file.name,
            mimeType: file.type || 'application/octet-stream',
            sizeBytes: file.size,
          });
        },
        onFailOptimistic: () => {
          const trackedId = activeOptimisticIdsRef.current.get(controller);
          activeOptimisticIdsRef.current.delete(controller);
          if (!trackedId || authGenRef.current !== startAuthGen) return;
          syncStore.failOrCancelOptimisticUpload(trackedId);
        },
        runUpload: () =>
          uploadWorkspaceFile({
            folderId: targetFolderId,
            file,
            conflictPolicy: options.conflictPolicy,
            ...(options.conflictPolicy === 'new_version' && options.targetFileId
              ? { targetFileId: options.targetFileId }
              : {}),
            ...(options.conflictPolicy === 'new_version' &&
            options.expectedBaseVersionId
              ? { expectedBaseVersionId: options.expectedBaseVersionId }
              : {}),
            signal: controller.signal,
            onProgress: (progress: UploadTaskProgress) => {
              if (!isUploadStillValid()) {
                return;
              }
              syncStore.updateOptimisticUploadProgress(
                optimisticId,
                progress.percent
              );
              if (!mountedRef.current) return;
              setQueue((prev) =>
                prev.map((q) =>
                  q.localId === localId && q.controller === controller
                    ? {
                        ...q,
                        percent: progress.percent,
                        completedParts: progress.completedParts,
                        totalParts: progress.totalParts,
                      }
                    : q
                )
              );
            },
          }),
        onComplete: (uploadedFile) => {
          const trackedId = activeOptimisticIdsRef.current.get(controller);
          activeOptimisticIdsRef.current.delete(controller);
          if (!isUploadStillValid()) {
            unregisterActiveUpload(localId, controller);
            if (trackedId && authGenRef.current === startAuthGen) {
              syncStore.failOrCancelOptimisticUpload(trackedId);
            }
            return;
          }
          unregisterActiveUpload(localId, controller);
          syncStore.completeOptimisticUpload(optimisticId, uploadedFile);
          if (!mountedRef.current) return;
          setQueue((prev) =>
            trimUploadQueue(
              prev.map((q) =>
                q.localId === localId && q.controller === controller
                  ? { ...q, status: 'done', percent: 100 }
                  : q
              )
            )
          );
          onUploaded?.(uploadedFile);
        },
        onFailure: (err) => {
          if (
            !mountedRef.current ||
            authGenRef.current !== startAuthGen ||
            !isSessionActiveFor(
              options.expectedSessionGen,
              options.originFolderId,
              options.conflictPolicy,
              options.expectedVersionUploadGen
            )
          ) {
            unregisterActiveUpload(localId, controller);
            return;
          }
          if (
            controller.signal.aborted &&
            activeUploadControllersRef.current.get(localId) !== controller
          ) {
            return;
          }
          unregisterActiveUpload(localId, controller);
          const shouldSync = shouldSyncDeltaOnUploadFailure(err, {
            conflictPolicy: options.conflictPolicy,
            canUploadVersion: canUploadVersionRef.current,
            sizeBytes: file.size,
          });
          setQueue((prev) =>
            trimUploadQueue(
              prev.map((q) => {
                if (q.localId !== localId || q.controller !== controller) {
                  return q;
                }
                return transitionUploadFailureQueueItem(q, err, {
                  conflictPolicy: options.conflictPolicy,
                  canUploadVersion: canUploadVersionRef.current,
                  currentFolderId: currentFolderIdRef.current,
                }).nextItem;
              })
            )
          );
          if (shouldSync) {
            void syncStore.syncDelta().catch(() => undefined);
          }
        },
      }).finally(() => {
        unregisterActiveUpload(localId, controller);
      });
    },
    [isSessionActiveFor, onUploaded, registerActiveUpload, unregisterActiveUpload]
  );

  const resolveAndStartUpload = useCallback(
    async (
      localId: string,
      file: File,
      targetFolderId: string,
      controller: AbortController,
      itemConflictPolicy: 'fail' | 'new_version',
      initialSnapshot: ObservedBaseVersionSnapshot,
      originFolderId: string,
      expectedSessionGen: number,
      expectedVersionUploadGen?: number
    ) => {
      let resolved: ObservedBaseVersionSnapshot = initialSnapshot;
      if (
        itemConflictPolicy === 'new_version' &&
        initialSnapshot.baseLookupState !== 'resolved'
      ) {
        try {
          resolved = await resolveBaseForQueueSnapshot({
            targetFolderId,
            fileName: file.name,
            conflictPolicy: itemConflictPolicy,
            snapshot: initialSnapshot,
            signal: controller.signal,
            onSnapshotChange: (nextSnap) => {
              if (
                !isSessionActiveFor(
                  expectedSessionGen,
                  originFolderId,
                  itemConflictPolicy,
                  expectedVersionUploadGen
                )
              ) {
                return;
              }
              setQueue((prev) =>
                prev.map((q) =>
                  q.localId === localId && q.controller === controller
                    ? {
                        ...q,
                        baseLookupState: nextSnap.baseLookupState,
                        originalTargetFileId:
                          q.originalTargetFileId ?? nextSnap.targetFileId,
                        targetFileId: nextSnap.targetFileId,
                        observedVersionNum: nextSnap.observedVersionNum,
                        expectedBaseVersionId: nextSnap.expectedBaseVersionId,
                      }
                    : q
                )
              );
            },
          });
        } catch (err) {
          unregisterActiveUpload(localId, controller);
          if (!mountedRef.current) return;
          const isAbort =
            err instanceof DOMException && err.name === 'AbortError';
          setQueue((prev) =>
            trimUploadQueue(
              prev.map((q) =>
                q.localId === localId && q.controller === controller
                  ? {
                      ...q,
                      status: isAbort ? 'cancelled' : 'error',
                      errorMessage: isAbort
                        ? 'キャンセルされました'
                        : err instanceof ApiClientError
                          ? err.message
                          : err instanceof Error
                            ? err.message
                            : '基準バージョンの取得に失敗しました',
                    }
                  : q
              )
            )
          );
          return;
        }
      }

      if (
        controller.signal.aborted ||
        !isSessionActiveFor(
          expectedSessionGen,
          originFolderId,
          itemConflictPolicy,
          expectedVersionUploadGen
        )
      ) {
        unregisterActiveUpload(localId, controller);
        if (!mountedRef.current) return;
        setQueue((prev) =>
          trimUploadQueue(
            prev.map((q) =>
              q.localId === localId && q.controller === controller
                ? {
                    ...q,
                    baseLookupState: resolved.baseLookupState,
                    originalTargetFileId:
                      q.originalTargetFileId ?? resolved.targetFileId,
                    targetFileId: resolved.targetFileId,
                    observedVersionNum: resolved.observedVersionNum,
                    expectedBaseVersionId: resolved.expectedBaseVersionId,
                    status: controller.signal.aborted ? 'cancelled' : 'error',
                    errorMessage: controller.signal.aborted
                      ? 'キャンセルされました'
                      : 'フォルダ切替・権限変更・認証変更によりアップロードを開始しませんでした。',
                  }
                : q
            )
          )
        );
        return;
      }

      setQueue((prev) =>
        prev.map((q) =>
          q.localId === localId && q.controller === controller
            ? {
                ...q,
                baseLookupState: resolved.baseLookupState,
                originalTargetFileId:
                  q.originalTargetFileId ?? resolved.targetFileId,
                targetFileId: resolved.targetFileId,
                observedVersionNum: resolved.observedVersionNum,
                expectedBaseVersionId: resolved.expectedBaseVersionId,
              }
            : q
        )
      );
      runUploadTask(localId, file, targetFolderId, controller, {
        conflictPolicy: itemConflictPolicy,
        originFolderId,
        expectedSessionGen,
        expectedVersionUploadGen,
        targetFileId: resolved.targetFileId,
        expectedBaseVersionId: resolved.expectedBaseVersionId,
      });
    },
    [isSessionActiveFor, runUploadTask, unregisterActiveUpload]
  );

  const processExtractedTree = useCallback(
    async (
      tree: ExtractedUploadTree,
      capturedRootDirView?: ReturnType<
        ReturnType<typeof getWorkspaceSyncStore>['getDirectoryView']
      >,
      captured?: {
        originFolderId: string;
        expectedSessionGen: number;
        expectedVersionUploadGen?: number;
      }
    ) => {
      if (tree.files.length === 0 && tree.folderPaths.length === 0) {
        return;
      }

      const itemConflictPolicy = conflictPolicy;
      const originFolderId = captured?.originFolderId ?? folderId;
      const expectedSessionGen = captured?.expectedSessionGen ?? sessionGenRef.current;
      const expectedVersionUploadGen =
        captured?.expectedVersionUploadGen ?? versionUploadGenRef.current;
      const startAuthGen = authGenRef.current;
      if (
        !isSessionActiveFor(
          expectedSessionGen,
          originFolderId,
          itemConflictPolicy,
          expectedVersionUploadGen
        )
      ) {
        return;
      }
      // Use the snapshot captured synchronously at drop/select time (or fall back
      // to a synchronous capture before any async folder creation).
      const rootDirViewSnapshot =
        capturedRootDirView ?? getWorkspaceSyncStore().getDirectoryView(originFolderId);
      let folderIdByPath = new Map<string, string>([['', originFolderId]]);
      if (tree.folderPaths.length > 0) {
        const treeKey = `tree:${crypto.randomUUID()}`;
        const treeController = new AbortController();
        registerActiveUpload(treeKey, treeController, {
          conflictPolicy: itemConflictPolicy,
          originFolderId,
        });
        try {
          folderIdByPath = await ensureFolderTree({
            rootFolderId: originFolderId,
            folderPaths: tree.folderPaths,
            signal: treeController.signal,
            isActive: () =>
              mountedRef.current &&
              authGenRef.current === startAuthGen &&
              isSessionActiveFor(
                expectedSessionGen,
                originFolderId,
                itemConflictPolicy,
                expectedVersionUploadGen
              ),
          });
        } catch (err) {
          if (
            authGenRef.current !== startAuthGen ||
            treeController.signal.aborted ||
            !isSessionActiveFor(
              expectedSessionGen,
              originFolderId,
              itemConflictPolicy,
              expectedVersionUploadGen
            )
          ) {
            return;
          }
          if (
            authGenRef.current !== startAuthGen ||
            !isSessionActiveFor(
              expectedSessionGen,
              originFolderId,
              itemConflictPolicy,
              expectedVersionUploadGen
            )
          ) {
            return;
          }
          const message =
            err instanceof ApiClientError
              ? err.message
              : err instanceof Error
                ? err.message
                : 'フォルダの作成に失敗しました';
          const failedItems: UploadQueueItem[] = tree.files.map((entry) => {
            const snapshot: ObservedBaseVersionSnapshot =
              entry.folderPath === ''
                ? captureObservedBaseSnapshotFromDirectory({
                    fileName: entry.file.name,
                    conflictPolicy: itemConflictPolicy,
                    sizeBytes: entry.file.size,
                    directoryFiles: rootDirViewSnapshot.files,
                    directoryExistsInCache: rootDirViewSnapshot.existsInCache,
                    directoryNextCursor: rootDirViewSnapshot.nextCursor,
                  })
                : {
                    baseLookupState:
                      itemConflictPolicy === 'new_version' &&
                      entry.file.size < MULTIPART_THRESHOLD_BYTES
                        ? 'pending_folder_scan'
                        : 'resolved',
                  };
            return {
              localId: crypto.randomUUID(),
              originFolderId,
              authGen: startAuthGen,
              fileName: entry.file.name,
              relativePath: entry.relativePath,
              folderPath: entry.folderPath,
              folderResolved: entry.folderPath === '',
              conflictPolicy: itemConflictPolicy,
              ...(snapshot.targetFileId
                ? { originalTargetFileId: snapshot.targetFileId }
                : {}),
              ...snapshot,
              file: entry.file,
              targetFolderId: originFolderId,
              sizeBytes: entry.file.size,
              mode:
                entry.file.size >= MULTIPART_THRESHOLD_BYTES
                  ? 'multipart'
                  : 'single',
              status: 'error',
              percent: 0,
              errorMessage: `フォルダ作成エラー: ${message}`,
              controller: new AbortController(),
            };
          });
          if (failedItems.length > 0) {
            setQueue((prev) =>
              trimUploadQueue([...failedItems.reverse(), ...prev])
            );
          }
          return;
        } finally {
          unregisterActiveUpload(treeKey, treeController);
        }
      }

      if (
        authGenRef.current !== startAuthGen ||
        !isSessionActiveFor(
          expectedSessionGen,
          originFolderId,
          itemConflictPolicy,
          expectedVersionUploadGen
        )
      ) {
        return;
      }

      for (const entry of tree.files) {
        const localId = crypto.randomUUID();
        const controller = new AbortController();
        const targetFolderId = folderIdByPath.get(entry.folderPath) ?? originFolderId;
        const dirView =
          targetFolderId === originFolderId
            ? rootDirViewSnapshot
            : getWorkspaceSyncStore().getDirectoryView(targetFolderId);
        const initialSnapshot = captureObservedBaseSnapshotFromDirectory({
          fileName: entry.file.name,
          conflictPolicy: itemConflictPolicy,
          sizeBytes: entry.file.size,
          directoryFiles: dirView.files,
          directoryExistsInCache: dirView.existsInCache,
          directoryNextCursor: dirView.nextCursor,
        });
        const mode: 'single' | 'multipart' =
          entry.file.size >= MULTIPART_THRESHOLD_BYTES ? 'multipart' : 'single';

        const newItem: UploadQueueItem = {
          localId,
          originFolderId,
          authGen: startAuthGen,
          fileName: entry.file.name,
          relativePath: entry.relativePath,
          folderPath: entry.folderPath,
          folderResolved: true,
          conflictPolicy: itemConflictPolicy,
          ...(initialSnapshot.targetFileId
            ? { originalTargetFileId: initialSnapshot.targetFileId }
            : {}),
          ...initialSnapshot,
          file: entry.file,
          targetFolderId,
          sizeBytes: entry.file.size,
          mode,
          status: 'uploading',
          percent: 0,
          controller,
        };
        setQueue((prev) => trimUploadQueue([newItem, ...prev]));
        registerActiveUpload(localId, controller, {
          conflictPolicy: itemConflictPolicy,
          originFolderId,
        });
        void resolveAndStartUpload(
          localId,
          entry.file,
          targetFolderId,
          controller,
          itemConflictPolicy,
          initialSnapshot,
          originFolderId,
          expectedSessionGen,
          expectedVersionUploadGen
        );
      }
    },
    [
      conflictPolicy,
      folderId,
      isSessionActiveFor,
      registerActiveUpload,
      resolveAndStartUpload,
    ]
  );

  const enqueueFiles = useCallback(
    (fileList: FileList | File[] | null) => {
      if (!fileList || fileList.length === 0 || disabled) return;
      const expectedSessionGen = sessionGenRef.current;
      const expectedVersionUploadGen = versionUploadGenRef.current;
      const rootDirViewSnapshot =
        getWorkspaceSyncStore().getDirectoryView(folderId);
      const tree = extractUploadEntriesFromFileList(fileList);
      void processExtractedTree(tree, rootDirViewSnapshot, {
        originFolderId: folderId,
        expectedSessionGen,
        expectedVersionUploadGen,
      });
    },
    [disabled, folderId, processExtractedTree]
  );

  const enqueueDataTransfer = useCallback(
    (dataTransfer: DataTransfer | null) => {
      if (!dataTransfer || disabled) return;
      const originFolderId = folderId;
      const expectedSessionGen = sessionGenRef.current;
      const expectedVersionUploadGen = versionUploadGenRef.current;
      const itemConflictPolicy = conflictPolicy;
      // Capture the user-observed root directory snapshot synchronously at drop time,
      // before async FileSystemEntry.file() enumeration runs.
      const rootDirViewSnapshot =
        getWorkspaceSyncStore().getDirectoryView(originFolderId);
      // Extract FileSystemEntry handles and fallback files synchronously before DataTransfer clears.
      const fallbackFiles = Array.from(dataTransfer.files ?? []);
      const treePromise = extractUploadEntriesFromDataTransfer(dataTransfer);
      void treePromise
        .then((tree) => {
          if (
            !isSessionActiveFor(
              expectedSessionGen,
              originFolderId,
              itemConflictPolicy,
              expectedVersionUploadGen
            )
          ) {
            return;
          }
          return processExtractedTree(tree, rootDirViewSnapshot, {
            originFolderId,
            expectedSessionGen,
            expectedVersionUploadGen,
          });
        })
        .catch(() => {
          if (
            fallbackFiles.length === 0 ||
            !isSessionActiveFor(
              expectedSessionGen,
              originFolderId,
              itemConflictPolicy,
              expectedVersionUploadGen
            )
          ) {
            return;
          }
          const fallbackTree = extractUploadEntriesFromFileList(fallbackFiles);
          return processExtractedTree(fallbackTree, rootDirViewSnapshot, {
            originFolderId,
            expectedSessionGen,
            expectedVersionUploadGen,
          });
        })
        .catch(() => undefined);
    },
    [conflictPolicy, disabled, folderId, isSessionActiveFor, processExtractedTree]
  );

  useEffect(() => {
    onRegisterEnqueueFiles?.(enqueueFiles);
    return () => {
      onRegisterEnqueueFiles?.(null);
    };
  }, [enqueueFiles, onRegisterEnqueueFiles]);

  function isCurrentQueueItemForAction(item: UploadQueueItem): boolean {
    if (!mountedRef.current) return false;
    if (item.authGen !== undefined && item.authGen !== authGenRef.current) {
      return false;
    }
    return queueRef.current.some(
      (q) =>
        q.localId === item.localId &&
        q.controller === item.controller &&
        (q.authGen === undefined || q.authGen === authGenRef.current)
    );
  }

  function handleCancel(item: UploadQueueItem) {
    const inspectController = inspectControllersRef.current.get(item.localId);
    if (inspectController) {
      inspectController.abort();
      inspectControllersRef.current.delete(item.localId);
    }
    if (item.status === 'uploading') {
      item.controller.abort();
      unregisterActiveUpload(item.localId, item.controller);
      const optimisticId = activeOptimisticIdsRef.current.get(item.controller);
      if (optimisticId) {
        activeOptimisticIdsRef.current.delete(item.controller);
        getWorkspaceSyncStore().failOrCancelOptimisticUpload(optimisticId);
      }
      setQueue((prev) =>
        trimUploadQueue(
          prev.map((q) =>
            q.localId === item.localId && q.controller === item.controller
              ? {
                  ...q,
                  status: 'cancelled',
                  conflictInfo: undefined,
                  errorMessage: 'キャンセルされました',
                }
              : q
          )
        )
      );
    } else {
      setQueue((prev) => prev.filter((q) => q.localId !== item.localId));
    }
  }

  function handleInspectConflictLatest(item: UploadQueueItem) {
    if (
      disabled ||
      !canUploadVersionRef.current ||
      !isCurrentQueueItemForAction(item) ||
      item.status !== 'conflict' ||
      item.originFolderId !== currentFolderIdRef.current
    ) {
      return;
    }
    const prevInspect = inspectControllersRef.current.get(item.localId);
    if (prevInspect) {
      prevInspect.abort();
    }
    const inspectController = new AbortController();
    const startSessionGen = sessionGenRef.current;
    const startOriginFolderId = item.originFolderId;
    inspectControllersRef.current.set(item.localId, inspectController);

    setQueue((prev) =>
      prev.map((q) =>
        q.localId === item.localId && q.conflictInfo
          ? {
              ...q,
              conflictInfo: {
                ...q.conflictInfo,
                loadingLatest: true,
                loadError: undefined,
              },
            }
          : q
      )
    );

    void inspectLatestUploadConflictTarget({
      targetFolderId: item.targetFolderId,
      fileName: item.file.name,
      signal: inspectController.signal,
    })
      .then((res) => {
        if (
          inspectController.signal.aborted ||
          inspectControllersRef.current.get(item.localId) !== inspectController ||
          !isSessionActiveFor(startSessionGen, startOriginFolderId, item.conflictPolicy)
        ) {
          return;
        }
        setQueue((prev) =>
          prev.map((q) => {
            if (q.localId !== item.localId || !q.conflictInfo) return q;
            if (res.exists) {
              const pinnedOriginalTargetId =
                q.originalTargetFileId ??
                q.targetFileId ??
                item.originalTargetFileId ??
                item.targetFileId;
              const targetFileReplaced = Boolean(
                pinnedOriginalTargetId && res.fileId !== pinnedOriginalTargetId
              );
              return {
                ...q,
                ...(pinnedOriginalTargetId
                  ? { originalTargetFileId: pinnedOriginalTargetId }
                  : {}),
                conflictInfo: {
                  ...q.conflictInfo,
                  latestLoaded: true,
                  loadingLatest: false,
                  loadError: undefined,
                  fileNoLongerExists: false,
                  targetFileReplaced,
                  latestFileId: res.fileId,
                  latestVersionId: res.versionId,
                  latestVersionNum: res.versionNum,
                  latestSizeBytes: res.sizeBytes,
                  latestUpdatedAt: res.updatedAt,
                },
              };
            }
            return {
              ...q,
              conflictInfo: {
                ...q.conflictInfo,
                latestLoaded: true,
                loadingLatest: false,
                loadError: undefined,
                fileNoLongerExists: true,
                targetFileReplaced: false,
                latestFileId: undefined,
                latestVersionId: undefined,
                latestVersionNum: undefined,
                latestSizeBytes: undefined,
                latestUpdatedAt: undefined,
              },
            };
          })
        );
        void getWorkspaceSyncStore().syncDelta().catch(() => undefined);
      })
      .catch((err) => {
        const isAbort =
          err instanceof DOMException && err.name === 'AbortError';
        if (
          isAbort ||
          inspectController.signal.aborted ||
          inspectControllersRef.current.get(item.localId) !== inspectController ||
          !isSessionActiveFor(startSessionGen, startOriginFolderId, item.conflictPolicy)
        ) {
          return;
        }
        setQueue((prev) =>
          prev.map((q) =>
            q.localId === item.localId && q.conflictInfo
              ? {
                  ...q,
                  conflictInfo: {
                    ...q.conflictInfo,
                    latestLoaded: false,
                    loadingLatest: false,
                    loadError:
                      err instanceof ApiClientError
                        ? err.message
                        : err instanceof Error
                          ? err.message
                          : '最新版の取得に失敗しました。',
                  },
                }
              : q
          )
        );
      })
      .finally(() => {
        if (
          inspectControllersRef.current.get(item.localId) === inspectController
        ) {
          inspectControllersRef.current.delete(item.localId);
        }
      });
  }

  function handleReapplyAfterConflict(item: UploadQueueItem) {
    if (
      disabled ||
      !canUploadVersionRef.current ||
      activeUploadControllersRef.current.has(item.localId) ||
      !isCurrentQueueItemForAction(item) ||
      item.status !== 'conflict' ||
      item.originFolderId !== currentFolderIdRef.current
    ) {
      return;
    }
    const pinnedOriginalTargetId =
      item.originalTargetFileId ?? item.targetFileId;
    const nextSnapshot = buildReappliedSnapshotFromConflict(
      item.conflictInfo,
      pinnedOriginalTargetId
    );
    if (!nextSnapshot) return;

    const inspectController = inspectControllersRef.current.get(item.localId);
    if (inspectController) {
      inspectController.abort();
      inspectControllersRef.current.delete(item.localId);
    }

    const controller = new AbortController();
    const startSessionGen = sessionGenRef.current;
    const startVersionUploadGen = versionUploadGenRef.current;
    registerActiveUpload(item.localId, controller, {
      conflictPolicy: item.conflictPolicy,
      originFolderId: item.originFolderId,
    });
    setQueue((prev) =>
      prev.map((q) =>
        q.localId === item.localId
          ? {
              ...q,
              status: 'uploading',
              percent: 0,
              completedParts: undefined,
              totalParts: undefined,
              errorMessage: undefined,
              conflictInfo: undefined,
              baseLookupState: nextSnapshot.baseLookupState,
              originalTargetFileId:
                q.originalTargetFileId ??
                q.targetFileId ??
                nextSnapshot.targetFileId,
              targetFileId: nextSnapshot.targetFileId,
              observedVersionNum: nextSnapshot.observedVersionNum,
              expectedBaseVersionId: nextSnapshot.expectedBaseVersionId,
              controller,
            }
          : q
      )
    );
    runUploadTask(item.localId, item.file, item.targetFolderId, controller, {
      conflictPolicy: item.conflictPolicy,
      originFolderId: item.originFolderId,
      expectedSessionGen: startSessionGen,
      expectedVersionUploadGen: startVersionUploadGen,
      targetFileId: nextSnapshot.targetFileId,
      expectedBaseVersionId: nextSnapshot.expectedBaseVersionId,
    });
  }

  function handleRetry(item: UploadQueueItem) {
    if (
      activeUploadControllersRef.current.has(item.localId) ||
      !isCurrentQueueItemForAction(item) ||
      !canRetryUploadItem(item, {
        disabled,
        canUploadVersion: canUploadVersionRef.current,
        currentFolderId: currentFolderIdRef.current,
      })
    ) {
      return;
    }
    const controller = new AbortController();
    const startSessionGen = sessionGenRef.current;
    const startVersionUploadGen = versionUploadGenRef.current;
    const startAuthGen = authGenRef.current;
    const startOriginFolderId = item.originFolderId;
    registerActiveUpload(item.localId, controller, {
      conflictPolicy: item.conflictPolicy,
      originFolderId: startOriginFolderId,
    });
    setQueue((prev) =>
      prev.map((q) =>
        q.localId === item.localId
          ? {
              ...q,
              status: 'uploading',
              percent: 0,
              completedParts: undefined,
              totalParts: undefined,
              errorMessage: undefined,
              conflictInfo: undefined,
              controller,
            }
          : q
      )
    );

    if (!item.folderResolved && item.folderPath) {
      const folderPath = item.folderPath;
      void ensureFolderTree({
        rootFolderId: item.targetFolderId,
        folderPaths: [folderPath],
        signal: controller.signal,
        isActive: () =>
          mountedRef.current &&
          authGenRef.current === startAuthGen &&
          isSessionActiveFor(
            startSessionGen,
            startOriginFolderId,
            item.conflictPolicy,
            startVersionUploadGen
          ),
      })
        .then((folderIdByPath) => {
          if (
            controller.signal.aborted ||
            !isSessionActiveFor(
              startSessionGen,
              startOriginFolderId,
              item.conflictPolicy,
              startVersionUploadGen
            )
          ) {
            unregisterActiveUpload(item.localId, controller);
            if (!mountedRef.current) return;
            setQueue((prev) =>
              trimUploadQueue(
                prev.map((q) =>
                  q.localId === item.localId && q.controller === controller
                    ? {
                        ...q,
                        status: controller.signal.aborted ? 'cancelled' : 'error',
                        errorMessage: controller.signal.aborted
                          ? 'キャンセルされました'
                          : 'フォルダ切替・権限変更・認証変更により再試行を中断しました。',
                      }
                    : q
                )
              )
            );
            return;
          }
          const resolvedFolderId =
            folderIdByPath.get(folderPath) ?? item.targetFolderId;
          const resolvedDirView =
            item.baseLookupState === 'pending_folder_scan' &&
            item.conflictPolicy === 'new_version' &&
            item.sizeBytes < MULTIPART_THRESHOLD_BYTES
              ? getWorkspaceSyncStore().getDirectoryView(resolvedFolderId)
              : undefined;
          const resolvedSnapshot = buildRetrySnapshotForQueueItem(
            item,
            resolvedDirView
          );
          setQueue((prev) =>
            prev.map((q) =>
              q.localId === item.localId && q.controller === controller
                ? {
                    ...q,
                    targetFolderId: resolvedFolderId,
                    folderResolved: true,
                    baseLookupState: resolvedSnapshot.baseLookupState,
                    originalTargetFileId:
                      q.originalTargetFileId ??
                      q.targetFileId ??
                      resolvedSnapshot.targetFileId,
                    targetFileId: resolvedSnapshot.targetFileId,
                    observedVersionNum: resolvedSnapshot.observedVersionNum,
                    expectedBaseVersionId: resolvedSnapshot.expectedBaseVersionId,
                  }
                : q
            )
          );
          if (resolvedSnapshot.baseLookupState !== 'resolved') {
            void resolveAndStartUpload(
              item.localId,
              item.file,
              resolvedFolderId,
              controller,
              item.conflictPolicy,
              resolvedSnapshot,
              startOriginFolderId,
              startSessionGen,
              startVersionUploadGen
            );
          } else {
            runUploadTask(item.localId, item.file, resolvedFolderId, controller, {
              conflictPolicy: item.conflictPolicy,
              originFolderId: startOriginFolderId,
              expectedSessionGen: startSessionGen,
              expectedVersionUploadGen: startVersionUploadGen,
              targetFileId: resolvedSnapshot.targetFileId,
              expectedBaseVersionId: resolvedSnapshot.expectedBaseVersionId,
            });
          }
        })
        .catch((err) => {
          unregisterActiveUpload(item.localId, controller);
          if (!mountedRef.current) return;
          const transition = resolveFolderRetryCatchTransition({
            aborted: controller.signal.aborted,
            sessionActive: isSessionActiveFor(
              startSessionGen,
              startOriginFolderId,
              item.conflictPolicy,
              startVersionUploadGen
            ),
            err,
          });
          setQueue((prev) =>
            trimUploadQueue(
              prev.map((q) =>
                q.localId === item.localId && q.controller === controller
                  ? {
                      ...q,
                      status: transition.status,
                      conflictInfo: undefined,
                      errorMessage: transition.errorMessage,
                    }
                  : q
              )
            )
          );
        });
      return;
    }

    const existingSnapshot = buildRetrySnapshotForQueueItem(item);
    if (existingSnapshot.baseLookupState !== 'resolved') {
      void resolveAndStartUpload(
        item.localId,
        item.file,
        item.targetFolderId,
        controller,
        item.conflictPolicy,
        existingSnapshot,
        startOriginFolderId,
        startSessionGen,
        startVersionUploadGen
      );
      return;
    }

    runUploadTask(item.localId, item.file, item.targetFolderId, controller, {
      conflictPolicy: item.conflictPolicy,
      originFolderId: startOriginFolderId,
      expectedSessionGen: startSessionGen,
      expectedVersionUploadGen: startVersionUploadGen,
      targetFileId: existingSnapshot.targetFileId,
      expectedBaseVersionId: existingSnapshot.expectedBaseVersionId,
    });
  }

  return {
    dragging,
    setDragging,
    conflictPolicy,
    setConflictPolicy,
    queue,
    fileInputRef,
    folderInputRef,
    enqueueFiles,
    enqueueDataTransfer,
    handleCancel,
    handleRetry,
    handleInspectConflictLatest,
    handleReapplyAfterConflict,
  };
}
