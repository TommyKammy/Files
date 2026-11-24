'use client';

import { useCallback, useEffect, useState } from 'react';
import { ApiClientError } from '@/lib/files-api';
import type { WorkspaceSyncStore } from '@/lib/sync-store';
import { useWorkspaceDirectory } from '@/lib/sync-store';
import { useWorkspaceTrash } from '@/lib/use-workspace-trash';
import type {
  WorkspaceSortDirection,
  WorkspaceSortField,
} from '@/lib/workspace-sort-and-view';

export function useWorkspaceData({
  folderId,
  isTrashView,
  syncStore,
  sortBy = 'name',
  sortDir = 'asc',
}: {
  folderId: string | null;
  isTrashView: boolean;
  syncStore: WorkspaceSyncStore;
  sortBy?: WorkspaceSortField;
  sortDir?: WorkspaceSortDirection;
}) {
  const { snapshot, directory, pinnedFolders } = useWorkspaceDirectory(
    isTrashView ? null : folderId
  );
  const user = snapshot.user;
  const authChecked = snapshot.authStatus !== 'unknown';

  const [directoryLoadingMore, setDirectoryLoadingMore] = useState(false);
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);
  const [bootstrapRetryToken, setBootstrapRetryToken] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const trash = useWorkspaceTrash();

  const retryBootstrap = useCallback(() => {
    setBootstrapError(null);
    setBootstrapRetryToken((token) => token + 1);
  }, []);

  const nextCursor = isTrashView ? trash.nextCursor : directory.nextCursor;
  const loadingMore = isTrashView ? trash.loadingMore : directoryLoadingMore;
  const isInitialLoading = isTrashView
    ? !trash.loaded && !trash.error
    : !directory.existsInCache &&
      (!snapshot.bootstrapDone || snapshot.revalidating);

  useEffect(() => {
    let cancelled = false;
    setBootstrapError(null);
    void (async () => {
      try {
        const hydrated = await syncStore.hydrateFromScopeHint();
        if (!cancelled && hydrated && !isTrashView) {
          void syncStore
            .ensureDirectoryLoaded(folderId, { sortBy, sortDir })
            .catch(() => undefined);
        }
        await syncStore.bootstrap({ force: bootstrapRetryToken > 0 });
      } catch (err) {
        if (!cancelled) {
          setBootstrapError(
            err instanceof ApiClientError
              ? err.message
              : 'API サーバーとの通信に失敗しました'
          );
        }
      }
    })();
    return () => {
      cancelled = true;
    };
    // Initial SWR hydration + bootstrap on mount or explicit retry
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [syncStore, bootstrapRetryToken]);

  const loadActiveView = useCallback(
    async (options?: { force?: boolean }) => {
      if (snapshot.authStatus !== 'authenticated' || !user) return;
      setError(null);
      setErrorCode(null);

      try {
        if (isTrashView) {
          await trash.loadTrash();
        } else {
          await syncStore.ensureDirectoryLoaded(folderId, {
            force: options?.force,
            sortBy,
            sortDir,
          });
        }
      } catch (err) {
        setErrorCode(err instanceof ApiClientError ? err.code ?? null : null);
        setError(
          err instanceof ApiClientError
            ? err.message
            : 'フォルダ内容の取得に失敗しました'
        );
      }
    },
    [
      snapshot.authStatus,
      user,
      isTrashView,
      syncStore,
      folderId,
      sortBy,
      sortDir,
      trash.loadTrash,
    ]
  );

  useEffect(() => {
    if (snapshot.authStatus === 'authenticated' && user) {
      void loadActiveView();
    }
  }, [snapshot.authStatus, user, loadActiveView]);

  async function handleLoadMore() {
    if (!nextCursor || loadingMore) return;
    if (isTrashView) {
      await trash.loadMore();
      return;
    }
    setDirectoryLoadingMore(true);
    try {
      await syncStore.loadMoreDirectory(folderId, { sortBy, sortDir });
    } catch (err) {
      setErrorCode(err instanceof ApiClientError ? err.code ?? null : null);
      setError(
        err instanceof ApiClientError
          ? err.message
          : '追加読み込みに失敗しました'
      );
    } finally {
      setDirectoryLoadingMore(false);
    }
  }

  return {
    snapshot,
    directory,
    pinnedFolders,
    user,
    authChecked,
    bootstrapError,
    retryBootstrap,
    trash,
    trashError: trash.error,
    error,
    setError,
    errorCode,
    loadingMore,
    isInitialLoading,
    nextCursor,
    loadActiveView,
    handleLoadMore,
  };
}
