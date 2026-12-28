'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ApiClientError,
  listFileVersions,
  listFolderChildren,
  MULTIPART_THRESHOLD_BYTES,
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
  targetFileId?: string;
  observedVersionNum?: number;
  expectedBaseVersionId?: string;
}

export interface UploadQueueItem {
  localId: string;
  fileName: string;
  relativePath?: string;
  folderPath?: string;
  folderResolved: boolean;
  conflictPolicy: 'fail' | 'new_version';
  baseLookupState: BaseVersionLookupState;
  targetFileId?: string;
  observedVersionNum?: number;
  expectedBaseVersionId?: string;
  file: File;
  targetFolderId: string;
  sizeBytes: number;
  mode: 'single' | 'multipart';
  status: 'uploading' | 'done' | 'cancelled' | 'error';
  percent: number;
  completedParts?: number;
  totalParts?: number;
  errorMessage?: string;
  controller: AbortController;
}

const MAX_QUEUE_ITEMS = 50;
const MAX_BASE_VERSION_SCAN_PAGES = 50;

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

  const runUploadTask = useCallback(
    (
      localId: string,
      file: File,
      targetFolderId: string,
      controller: AbortController,
      options: {
        conflictPolicy: 'fail' | 'new_version';
        targetFileId?: string;
        expectedBaseVersionId?: string;
      }
    ) => {
      const syncStore = getWorkspaceSyncStore();
      const optimisticId = `pending:${localId}`;

      syncStore.startOptimisticUpload(targetFolderId, optimisticId, {
        name: file.name,
        mimeType: file.type || 'application/octet-stream',
        sizeBytes: file.size,
      });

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
          syncStore.updateOptimisticUploadProgress(
            optimisticId,
            progress.percent
          );
          setQueue((prev) =>
            prev.map((q) =>
              q.localId === localId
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
      })
        .then((res) => {
          syncStore.completeOptimisticUpload(optimisticId, res.file);
          setQueue((prev) =>
            prev.map((q) =>
              q.localId === localId
                ? { ...q, status: 'done', percent: 100 }
                : q
            )
          );
          onUploaded?.(res.file);
        })
        .catch((err) => {
          syncStore.failOrCancelOptimisticUpload(optimisticId);
          const isAbort =
            err instanceof DOMException && err.name === 'AbortError';
          setQueue((prev) =>
            prev.map((q) =>
              q.localId === localId
                ? {
                    ...q,
                    status: isAbort ? 'cancelled' : 'error',
                    errorMessage: isAbort
                      ? 'キャンセルされました'
                      : err instanceof ApiClientError
                        ? err.message
                        : err instanceof Error
                          ? err.message
                          : 'アップロードに失敗しました',
                  }
                : q
            )
          );
        });
    },
    [onUploaded]
  );

  const resolveAndStartUpload = useCallback(
    async (
      localId: string,
      file: File,
      targetFolderId: string,
      controller: AbortController,
      itemConflictPolicy: 'fail' | 'new_version',
      initialSnapshot: ObservedBaseVersionSnapshot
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
              setQueue((prev) =>
                prev.map((q) =>
                  q.localId === localId
                    ? {
                        ...q,
                        baseLookupState: nextSnap.baseLookupState,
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
          const isAbort =
            err instanceof DOMException && err.name === 'AbortError';
          setQueue((prev) =>
            prev.map((q) =>
              q.localId === localId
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
          );
          return;
        }
      }

      if (controller.signal.aborted) {
        setQueue((prev) =>
          prev.map((q) =>
            q.localId === localId
              ? {
                  ...q,
                  baseLookupState: resolved.baseLookupState,
                  targetFileId: resolved.targetFileId,
                  observedVersionNum: resolved.observedVersionNum,
                  expectedBaseVersionId: resolved.expectedBaseVersionId,
                  status: 'cancelled',
                  errorMessage: 'キャンセルされました',
                }
              : q
          )
        );
        return;
      }

      setQueue((prev) =>
        prev.map((q) =>
          q.localId === localId
            ? {
                ...q,
                baseLookupState: resolved.baseLookupState,
                targetFileId: resolved.targetFileId,
                observedVersionNum: resolved.observedVersionNum,
                expectedBaseVersionId: resolved.expectedBaseVersionId,
              }
            : q
        )
      );
      runUploadTask(localId, file, targetFolderId, controller, {
        conflictPolicy: itemConflictPolicy,
        targetFileId: resolved.targetFileId,
        expectedBaseVersionId: resolved.expectedBaseVersionId,
      });
    },
    [runUploadTask]
  );

  const processExtractedTree = useCallback(
    async (
      tree: ExtractedUploadTree,
      capturedRootDirView?: ReturnType<
        ReturnType<typeof getWorkspaceSyncStore>['getDirectoryView']
      >
    ) => {
      if (tree.files.length === 0 && tree.folderPaths.length === 0) {
        return;
      }

      const itemConflictPolicy = conflictPolicy;
      // Use the snapshot captured synchronously at drop/select time (or fall back
      // to a synchronous capture before any async folder creation).
      const rootDirViewSnapshot =
        capturedRootDirView ?? getWorkspaceSyncStore().getDirectoryView(folderId);
      let folderIdByPath = new Map<string, string>([['', folderId]]);
      if (tree.folderPaths.length > 0) {
        try {
          folderIdByPath = await ensureFolderTree({
            rootFolderId: folderId,
            folderPaths: tree.folderPaths,
          });
        } catch (err) {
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
              fileName: entry.file.name,
              relativePath: entry.relativePath,
              folderPath: entry.folderPath,
              folderResolved: entry.folderPath === '',
              conflictPolicy: itemConflictPolicy,
              ...snapshot,
              file: entry.file,
              targetFolderId: folderId,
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
              [...failedItems.reverse(), ...prev].slice(0, MAX_QUEUE_ITEMS)
            );
          }
          return;
        }
      }

      for (const entry of tree.files) {
        const localId = crypto.randomUUID();
        const controller = new AbortController();
        const targetFolderId = folderIdByPath.get(entry.folderPath) ?? folderId;
        const dirView =
          targetFolderId === folderId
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
          fileName: entry.file.name,
          relativePath: entry.relativePath,
          folderPath: entry.folderPath,
          folderResolved: true,
          conflictPolicy: itemConflictPolicy,
          ...initialSnapshot,
          file: entry.file,
          targetFolderId,
          sizeBytes: entry.file.size,
          mode,
          status: 'uploading',
          percent: 0,
          controller,
        };
        setQueue((prev) => [newItem, ...prev.slice(0, MAX_QUEUE_ITEMS - 1)]);
        void resolveAndStartUpload(
          localId,
          entry.file,
          targetFolderId,
          controller,
          itemConflictPolicy,
          initialSnapshot
        );
      }
    },
    [conflictPolicy, folderId, resolveAndStartUpload]
  );

  const enqueueFiles = useCallback(
    (fileList: FileList | File[] | null) => {
      if (!fileList || fileList.length === 0 || disabled) return;
      const rootDirViewSnapshot =
        getWorkspaceSyncStore().getDirectoryView(folderId);
      const tree = extractUploadEntriesFromFileList(fileList);
      void processExtractedTree(tree, rootDirViewSnapshot);
    },
    [disabled, folderId, processExtractedTree]
  );

  const enqueueDataTransfer = useCallback(
    (dataTransfer: DataTransfer | null) => {
      if (!dataTransfer || disabled) return;
      // Capture the user-observed root directory snapshot synchronously at drop time,
      // before async FileSystemEntry.file() enumeration runs.
      const rootDirViewSnapshot =
        getWorkspaceSyncStore().getDirectoryView(folderId);
      // Extract FileSystemEntry handles and fallback files synchronously before DataTransfer clears.
      const fallbackFiles = Array.from(dataTransfer.files ?? []);
      const treePromise = extractUploadEntriesFromDataTransfer(dataTransfer);
      void treePromise
        .then((tree) => processExtractedTree(tree, rootDirViewSnapshot))
        .catch(() => {
          if (fallbackFiles.length === 0) return;
          const fallbackTree = extractUploadEntriesFromFileList(fallbackFiles);
          return processExtractedTree(fallbackTree, rootDirViewSnapshot);
        })
        .catch(() => undefined);
    },
    [disabled, folderId, processExtractedTree]
  );

  useEffect(() => {
    onRegisterEnqueueFiles?.(enqueueFiles);
    return () => {
      onRegisterEnqueueFiles?.(null);
    };
  }, [enqueueFiles, onRegisterEnqueueFiles]);

  function handleCancel(item: UploadQueueItem) {
    if (item.status === 'uploading') {
      item.controller.abort();
    } else {
      setQueue((prev) => prev.filter((q) => q.localId !== item.localId));
    }
  }

  function handleRetry(item: UploadQueueItem) {
    if (disabled || (item.status !== 'error' && item.status !== 'cancelled')) {
      return;
    }
    const controller = new AbortController();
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
      })
        .then((folderIdByPath) => {
          if (controller.signal.aborted) {
            setQueue((prev) =>
              prev.map((q) =>
                q.localId === item.localId
                  ? {
                      ...q,
                      status: 'cancelled',
                      errorMessage: 'キャンセルされました',
                    }
                  : q
              )
            );
            return;
          }
          const resolvedFolderId =
            folderIdByPath.get(folderPath) ?? item.targetFolderId;
          const resolvedSnapshot: ObservedBaseVersionSnapshot =
            item.baseLookupState === 'pending_folder_scan' &&
            item.conflictPolicy === 'new_version'
              ? (() => {
                  const dirView =
                    getWorkspaceSyncStore().getDirectoryView(resolvedFolderId);
                  return captureObservedBaseSnapshotFromDirectory({
                    fileName: item.file.name,
                    conflictPolicy: item.conflictPolicy,
                    sizeBytes: item.file.size,
                    directoryFiles: dirView.files,
                    directoryExistsInCache: dirView.existsInCache,
                    directoryNextCursor: dirView.nextCursor,
                  });
                })()
              : {
                  baseLookupState: item.baseLookupState,
                  targetFileId: item.targetFileId,
                  observedVersionNum: item.observedVersionNum,
                  expectedBaseVersionId: item.expectedBaseVersionId,
                };
          setQueue((prev) =>
            prev.map((q) =>
              q.localId === item.localId
                ? {
                    ...q,
                    targetFolderId: resolvedFolderId,
                    folderResolved: true,
                    baseLookupState: resolvedSnapshot.baseLookupState,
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
              resolvedSnapshot
            );
          } else {
            runUploadTask(item.localId, item.file, resolvedFolderId, controller, {
              conflictPolicy: item.conflictPolicy,
              targetFileId: resolvedSnapshot.targetFileId,
              expectedBaseVersionId: resolvedSnapshot.expectedBaseVersionId,
            });
          }
        })
        .catch((err) => {
          const message =
            err instanceof ApiClientError
              ? err.message
              : err instanceof Error
                ? err.message
                : 'フォルダの作成に失敗しました';
          setQueue((prev) =>
            prev.map((q) =>
              q.localId === item.localId
                ? {
                    ...q,
                    status: 'error',
                    errorMessage: `フォルダ作成エラー: ${message}`,
                  }
                : q
            )
          );
        });
      return;
    }

    const existingSnapshot: ObservedBaseVersionSnapshot = {
      baseLookupState: item.baseLookupState,
      targetFileId: item.targetFileId,
      observedVersionNum: item.observedVersionNum,
      expectedBaseVersionId: item.expectedBaseVersionId,
    };
    if (existingSnapshot.baseLookupState !== 'resolved') {
      void resolveAndStartUpload(
        item.localId,
        item.file,
        item.targetFolderId,
        controller,
        item.conflictPolicy,
        existingSnapshot
      );
      return;
    }

    runUploadTask(item.localId, item.file, item.targetFolderId, controller, {
      conflictPolicy: item.conflictPolicy,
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
  };
}
