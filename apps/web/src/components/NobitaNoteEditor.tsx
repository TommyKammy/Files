'use client';

import type { Doc } from '@nobita/core';
import type { NobitaChangeDetail, NobitaEditorElement } from '@nobita/element';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Loader2,
  Lock,
  RefreshCw,
  Save,
  ShieldAlert,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { ClassificationBadge } from '@/components/ClassificationBadge';
import { DynamicWatermarkOverlay } from '@/components/DynamicWatermarkOverlay';
import { ApiClientError, registerAuthPurgeHook } from '@/lib/files-api/core';
import {
  abortPendingAttachmentUploads,
  createConcurrentIdempotentIntentRegistry,
  runFencedAttachmentUpload,
} from '@/lib/files-api/idempotency-intent';
import { canAccess } from '@/lib/capabilities';
import {
  extractNoteConflict,
  getFilesNote,
  saveFilesNote,
  uploadNoteAttachment,
  type FilesNoteResponse,
  type NoteConflictDetails,
} from '@/lib/files-api/notes';
import { sanitizeFilesNoteMediaUrl } from '@/lib/nobita';
import type { FileViewerInfo } from '@/types/files';

export interface NobitaNoteEditorProps {
  fileId: string;
  fileInfo: FileViewerInfo;
  onClose: () => void;
}

type SaveState = 'saved' | 'dirty' | 'saving' | 'error' | 'conflict';

export function NobitaNoteEditor({
  fileId,
  fileInfo,
  onClose,
}: NobitaNoteEditorProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const elementRef = useRef<NobitaEditorElement | null>(null);
  const loadGenRef = useRef(0);
  const saveGenRef = useRef(0);
  const editSeqRef = useRef(0);
  const loadAbortRef = useRef<AbortController | null>(null);
  const saveAbortRef = useRef<AbortController | null>(null);
  const uploadAbortControllersRef = useRef<Set<AbortController>>(new Set());
  const applyingHostDocRef = useRef(false);
  const draftDocRef = useRef<Doc | null>(null);
  const attachmentIntentRegistryRef = useRef(createConcurrentIdempotentIntentRegistry());

  const [snapshot, setSnapshot] = useState<FilesNoteResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveState, setSaveState] = useState<SaveState>('saved');
  const [saveError, setSaveError] = useState<string | null>(null);
  const [conflict, setConflict] = useState<NoteConflictDetails | null>(null);
  const [revokedReason, setRevokedReason] = useState<string | null>(null);
  const [blockedMediaNotice, setBlockedMediaNotice] = useState<string | null>(null);
  const [editorMounted, setEditorMounted] = useState(false);

  const canEdit = Boolean(
    snapshot &&
      snapshot.permissions.canEdit &&
      !snapshot.note.unsupportedVersion &&
      !revokedReason
  );
  const canEditRef = useRef(canEdit);
  canEditRef.current = canEdit;

  const snapshotRef = useRef<FilesNoteResponse | null>(null);
  snapshotRef.current = snapshot;

  const resetFencedDrafts = useCallback(() => {
    loadGenRef.current += 1;
    saveGenRef.current += 1;
    editSeqRef.current += 1;
    loadAbortRef.current?.abort();
    loadAbortRef.current = null;
    saveAbortRef.current?.abort();
    saveAbortRef.current = null;
    abortPendingAttachmentUploads(
      uploadAbortControllersRef.current,
      attachmentIntentRegistryRef.current
    );
    draftDocRef.current = null;
    setSaveError(null);
    setConflict(null);
    setBlockedMediaNotice(null);
    setRevokedReason(null);
    setSaveState('saved');
  }, []);

  const applyDocToElement = useCallback((doc: Doc, readonly: boolean) => {
    const el = elementRef.current;
    if (!el) return;
    applyingHostDocRef.current = true;
    try {
      el.setReadonly(readonly);
      el.doc = doc;
      draftDocRef.current = doc;
    } finally {
      applyingHostDocRef.current = false;
    }
  }, []);

  const loadNote = useCallback(async () => {
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;
    const gen = ++loadGenRef.current;
    abortPendingAttachmentUploads(
      uploadAbortControllersRef.current,
      attachmentIntentRegistryRef.current
    );

    setLoading(true);
    setLoadError(null);
    setConflict(null);
    setSaveError(null);
    setRevokedReason(null);

    try {
      const data = await getFilesNote(fileId, { signal: controller.signal });
      if (gen !== loadGenRef.current || controller.signal.aborted) return;
      setSnapshot(data);
      setSaveState('saved');
      if (!data.note.unsupportedVersion && elementRef.current) {
        applyDocToElement(
          data.note.doc as Doc,
          !data.permissions.canEdit
        );
      }
    } catch (err) {
      if (controller.signal.aborted || gen !== loadGenRef.current) return;
      if (
        err instanceof ApiClientError &&
        (err.status === 401 || err.status === 403 || err.status === 404)
      ) {
        resetFencedDrafts();
        setSnapshot(null);
        elementRef.current?.setReadonly(true);
        setLoading(false);
        setRevokedReason(
          err.status === 404
            ? 'このノートは削除または移動されました。'
            : 'このノートを閲覧・編集する権限が失効しました。'
        );
      }
      setLoadError(
        err instanceof Error ? err.message : 'ノートの読み込みに失敗しました。'
      );
    } finally {
      if (gen === loadGenRef.current && !controller.signal.aborted) {
        setLoading(false);
      }
    }
  }, [applyDocToElement, fileId, resetFencedDrafts]);

  useEffect(() => {
    resetFencedDrafts();
    void loadNote();
    return () => {
      loadAbortRef.current?.abort();
      saveAbortRef.current?.abort();
      for (const controller of uploadAbortControllersRef.current) {
        controller.abort();
      }
      uploadAbortControllersRef.current.clear();
      loadGenRef.current += 1;
      saveGenRef.current += 1;
    };
  }, [fileId, loadNote, resetFencedDrafts]);

  // Immediately wipe unsaved drafts and lock editor on 401/logout (`AC-34`).
  useEffect(() => {
    return registerAuthPurgeHook(() => {
      resetFencedDrafts();
      setSnapshot(null);
      setRevokedReason('セッションが失効しました。再ログインしてください。');
      elementRef.current?.setReadonly(true);
    });
  }, [resetFencedDrafts]);

  const handleSave = useCallback(
    async (options?: { expectedVersion?: number }) => {
      const currentSnapshot = snapshotRef.current;
      const el = elementRef.current;
      if (
        !currentSnapshot ||
        !canEditRef.current ||
        currentSnapshot.note.unsupportedVersion
      ) {
        return;
      }

      const currentDoc = el?.editor?.getDoc() ?? draftDocRef.current;
      if (!currentDoc) return;

      saveAbortRef.current?.abort();
      const controller = new AbortController();
      saveAbortRef.current = controller;
      const gen = ++saveGenRef.current;
      const loadGenAtStart = loadGenRef.current;
      const editSeqAtStart = editSeqRef.current;
      const expectedVersion =
        options?.expectedVersion ?? currentSnapshot.note.currentVersionNum;

      setSaveState('saving');
      setSaveError(null);
      setConflict(null);

      try {
        const updated = await saveFilesNote(
          fileId,
          { doc: currentDoc, expectedVersion },
          { signal: controller.signal }
        );
        if (
          gen !== saveGenRef.current ||
          loadGenAtStart !== loadGenRef.current ||
          controller.signal.aborted
        ) {
          return;
        }
        setSnapshot(updated);
        if (editSeqRef.current === editSeqAtStart) {
          setSaveState('saved');
          draftDocRef.current = updated.note.doc as Doc;
        } else {
          setSaveState('dirty');
        }
      } catch (err) {
        if (
          controller.signal.aborted ||
          gen !== saveGenRef.current ||
          loadGenAtStart !== loadGenRef.current
        ) {
          return;
        }

        const versionConflict = extractNoteConflict(err);
        if (versionConflict) {
          setConflict(versionConflict);
          setSaveState('conflict');
          return;
        }

        if (
          err instanceof ApiClientError &&
          (err.status === 401 || err.status === 403 || err.status === 404)
        ) {
          resetFencedDrafts();
          setSnapshot(null);
          elementRef.current?.setReadonly(true);
          setRevokedReason(
            err.status === 404
              ? 'このノートは削除されたため保存できません。'
              : '権限が変更または失効されたため編集を終了しました。'
          );
          setSaveState('error');
          setSaveError(err.message);
          return;
        }

        setSaveState('error');
        setSaveError(
          err instanceof Error ? err.message : 'ノートの保存に失敗しました。'
        );
      }
    },
    [fileId, resetFencedDrafts]
  );

  // Mount `<nobita-editor>` Web Component in Open Shadow DOM when note is readable.
  const shouldRenderEditor = Boolean(
    snapshot && !snapshot.note.unsupportedVersion
  );

  useEffect(() => {
    if (!shouldRenderEditor || !hostRef.current || !snapshotRef.current) {
      return;
    }

    let cancelled = false;
    let mountedEl: NobitaEditorElement | null = null;
    const container = hostRef.current;

    const onNobitaChange = (event: Event) => {
      if (applyingHostDocRef.current || !canEditRef.current) {
        return;
      }
      const detail = (event as CustomEvent<NobitaChangeDetail>).detail;
      if (!detail || detail.source === 'external' || detail.source === 'init') {
        return;
      }
      draftDocRef.current = detail.doc;
      editSeqRef.current += 1;
      setSaveState((prev) => (prev === 'saving' ? 'saving' : 'dirty'));
      setSaveError(null);
    };

    async function mount() {
      const [{ defineNobitaEditor }, { ja }] = await Promise.all([
        import('@nobita/element'),
        import('@nobita/element/locales/ja'),
      ]);
      if (cancelled || !container || !snapshotRef.current) return;

      if (!customElements.get('nobita-editor')) {
        defineNobitaEditor('nobita-editor');
      }

      const initialSnapshot = snapshotRef.current;
      const el = document.createElement('nobita-editor') as NobitaEditorElement;
      el.className = 'files-nobita-host';
      el.setAttribute('data-testid', 'nobita-note-editor');
      el.setAttribute('theme', 'light');
      el.dictionary = ja;
      el.sanitizeMediaUrl = (raw) => sanitizeFilesNoteMediaUrl(raw, fileId);
      el.onBlockedMediaUrl = (rawUrl, kind) => {
        setBlockedMediaNotice(
          `安全でないメディア URL (${kind}) をブロックしました: ${rawUrl}`
        );
      };
      el.uploadImage = async (file) => {
        const opLoadGen = loadGenRef.current;
        const { result: res } = await runFencedAttachmentUpload({
          fileId,
          file,
          controllers: uploadAbortControllersRef.current,
          registry: attachmentIntentRegistryRef.current,
          getLoadGen: () => loadGenRef.current,
          canEdit: () => canEditRef.current,
          upload: async ({ signal, idempotencyKey }) => {
            try {
              return await uploadNoteAttachment(fileId, file, {
                signal,
                idempotencyKey,
              });
            } catch (err) {
              if (
                !signal.aborted &&
                opLoadGen === loadGenRef.current &&
                err instanceof ApiClientError &&
                (err.status === 401 || err.status === 403 || err.status === 404)
              ) {
                resetFencedDrafts();
                setSnapshot(null);
                elementRef.current?.setReadonly(true);
                setRevokedReason(
                  err.status === 404
                    ? 'このノートは削除または移動されました。'
                    : '権限が変更または失効されたため編集を終了しました。'
                );
              }
              throw err;
            }
          },
        });
        return { src: res.url, alt: file.name };
      };

      const initialReadonly = !initialSnapshot.permissions.canEdit;
      if (initialReadonly) {
        el.setAttribute('readonly', '');
      }
      const initialDoc = initialSnapshot.note.doc as Doc;
      draftDocRef.current = initialDoc;
      el.doc = initialDoc;
      el.addEventListener('nobita-change', onNobitaChange);

      container.replaceChildren(el);
      elementRef.current = el;
      mountedEl = el;
      setEditorMounted(true);
    }

    void mount();

    return () => {
      cancelled = true;
      setEditorMounted(false);
      if (mountedEl) {
        mountedEl.removeEventListener('nobita-change', onNobitaChange);
        mountedEl.editor?.destroy();
        mountedEl.remove();
      }
      if (elementRef.current === mountedEl) {
        elementRef.current = null;
      }
    };
  }, [fileId, shouldRenderEditor]);

  // Keep element readonly synchronized when permissions change dynamically.
  useEffect(() => {
    const el = elementRef.current;
    if (!el || !editorMounted) return;
    el.setReadonly(!canEdit);
  }, [canEdit, editorMounted]);

  // Cmd/Ctrl + S shortcut for explicit manual save.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 's') {
        if (event.isComposing || event.keyCode === 229 || !canEditRef.current) return;
        event.preventDefault();
        void handleSave();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleSave]);

  const currentVersion = snapshot?.note.currentVersionNum ?? 1;
  const previewOnlyWatermark = !canAccess(
    {
      capabilities: snapshot?.permissions.capabilities ?? fileInfo.capabilities,
      effectiveRole: snapshot?.permissions.effectiveRole ?? fileInfo.effectiveRole,
    },
    'item.download'
  );
  const requireWatermark =
    Boolean(snapshot?.requireWatermark) || previewOnlyWatermark;
  const watermarkText =
    snapshot?.watermarkText ??
    (requireWatermark ? 'CONFIDENTIAL • PROTECTED PREVIEW' : null);

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-[#efeff1]">
      <header className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-[#e7e7ea] bg-white px-4">
        <div className="flex min-w-0 items-center gap-3">
          <button
            type="button"
            onClick={onClose}
            aria-label="ワークスペースへ戻る"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-[#55565a] hover:bg-[#f2f2f4] hover:text-[#111214]"
          >
            <ArrowLeft className="h-4 w-4" />
          </button>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="truncate text-sm font-semibold text-[#111214]">
                {snapshot?.file.name ?? fileInfo.file.name}
              </h1>
              <span className="rounded bg-[#eef0fb] px-1.5 py-0.5 text-[0.6875rem] font-medium text-[#5e6ad2]">
                Files ノート
              </span>
              <ClassificationBadge
                classification={
                  snapshot?.file.classification ?? fileInfo.file.classification
                }
                compact
              />
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <span
            role="status"
            aria-live="polite"
            data-testid="note-status-badge"
            className="inline-flex items-center gap-1.5 rounded-full border border-[#e7e7ea] bg-[#f9f9fa] px-2.5 py-1 text-[0.6875rem] font-medium text-[#55565a]"
          >
            {saveState === 'saving' ? (
              <>
                <Loader2 className="h-3 w-3 animate-spin text-[#5e6ad2]" />
                保存中...
              </>
            ) : saveState === 'conflict' ? (
              <>
                <AlertTriangle className="h-3 w-3 text-amber-600" />
                バージョン競合
              </>
            ) : saveState === 'error' ? (
              <>
                <AlertTriangle className="h-3 w-3 text-red-600" />
                保存に失敗しました
              </>
            ) : !canEdit ? (
              <>
                <Lock className="h-3 w-3 text-[#676b72]" />
                閲覧専用 (v{currentVersion})
              </>
            ) : saveState === 'dirty' ? (
              <>
                <span className="h-2 w-2 rounded-full bg-amber-500" />
                未保存の変更あり (v{currentVersion})
              </>
            ) : (
              <>
                <CheckCircle2 className="h-3 w-3 text-emerald-600" />
                保存済み (v{currentVersion})
              </>
            )}
          </span>

          {canEdit && (
            <button
              type="button"
              data-testid="note-save-button"
              disabled={saveState === 'saving' || loading}
              onClick={() => void handleSave()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#5e6ad2] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#4f5ac2] disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" />
              保存
            </button>
          )}
        </div>
      </header>

      <div className="flex-1 overflow-y-auto px-4 py-6">
        <div className="mx-auto max-w-4xl space-y-3">
          {revokedReason && (
            <div
              role="alert"
              data-testid="note-revoked-banner"
              className="flex items-center justify-between gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-700"
            >
              <span className="flex items-center gap-2">
                <Lock className="h-4 w-4 shrink-0" />
                {revokedReason}
              </span>
              <button
                type="button"
                onClick={onClose}
                className="rounded-md border border-red-300 bg-white px-2.5 py-1 text-[0.6875rem] font-medium text-red-700 hover:bg-red-50"
              >
                一覧へ戻る
              </button>
            </div>
          )}

          {conflict && (
            <div
              role="alert"
              data-testid="note-conflict-banner"
              className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900"
            >
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600" />
                <span>
                  別の編集者が新しいバージョン (v{conflict.currentVersionNum}) を保存したため、保存を中断しました。
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  data-testid="note-conflict-reload"
                  disabled={loading}
                  onClick={() => void loadNote()}
                  className="inline-flex items-center gap-1 rounded-md border border-amber-300 bg-white px-2.5 py-1 text-[0.6875rem] font-medium text-amber-900 hover:bg-amber-100 disabled:opacity-50"
                >
                  <RefreshCw className="h-3 w-3" />
                  最新版を読み込む
                </button>
                <button
                  type="button"
                  data-testid="note-conflict-overwrite"
                  onClick={() =>
                    void handleSave({ expectedVersion: conflict.currentVersionNum })
                  }
                  className="rounded-md bg-amber-700 px-2.5 py-1 text-[0.6875rem] font-medium text-white hover:bg-amber-800"
                >
                  この内容で上書き保存
                </button>
              </div>
            </div>
          )}

          {loadError && snapshot && !revokedReason && (
            <div
              role="alert"
              data-testid="note-reload-error-banner"
              className="flex items-center justify-between gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-700"
            >
              <span>読み込みエラー: {loadError}</span>
              <button
                type="button"
                data-testid="note-reload-retry-button"
                onClick={() => void loadNote()}
                className="rounded-md border border-red-300 bg-white px-2.5 py-1 text-[0.6875rem] font-medium text-red-700 hover:bg-red-50"
              >
                再読み込み
              </button>
            </div>
          )}

          {saveState === 'error' && saveError && !revokedReason && (
            <div
              role="alert"
              data-testid="note-error-banner"
              className="flex items-center justify-between gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-700"
            >
              <span>保存エラー: {saveError}</span>
              <button
                type="button"
                data-testid="note-retry-button"
                onClick={() => void handleSave()}
                className="rounded-md border border-red-300 bg-white px-2.5 py-1 text-[0.6875rem] font-medium text-red-700 hover:bg-red-50"
              >
                再試行
              </button>
            </div>
          )}

          {blockedMediaNotice && (
            <div
              role="status"
              data-testid="note-blocked-media-banner"
              className="flex items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-2 text-xs text-amber-800"
            >
              <span className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 shrink-0 text-amber-600" />
                {blockedMediaNotice}
              </span>
              <button
                type="button"
                onClick={() => setBlockedMediaNotice(null)}
                className="text-[0.6875rem] font-medium underline"
              >
                閉じる
              </button>
            </div>
          )}

          {snapshot?.note.unsupportedVersion && (
            <div
              role="alert"
              data-testid="note-unsupported-version-banner"
              className="rounded-xl border border-amber-200 bg-amber-50 p-6 text-xs text-amber-900"
            >
              <p className="font-semibold">
                未対応のドキュメント形式バージョン (v{snapshot.note.docSchemaVersion}) です
              </p>
              <p className="mt-1 text-amber-800">
                元のデータは破壊せずそのまま保持しています。閲覧のみ、または対応バージョンのクライアントで開いてください。
              </p>
            </div>
          )}

          {loading && !snapshot && (
            <div className="flex items-center justify-center rounded-xl border border-[#e7e7ea] bg-white py-20 text-xs text-[#676b72]">
              <Loader2 className="mr-2 h-4 w-4 animate-spin text-[#5e6ad2]" />
              ノートを読み込み中...
            </div>
          )}

          {loadError && !snapshot && (
            <div className="rounded-xl border border-red-200 bg-white p-6 text-center text-xs text-red-700">
              <p>{loadError}</p>
              <button
                type="button"
                onClick={() => void loadNote()}
                className="mt-3 rounded-md border border-[#e7e7ea] bg-white px-3 py-1.5 text-xs font-medium text-[#111214] hover:bg-[#f2f2f4]"
              >
                再読み込み
              </button>
            </div>
          )}

          {shouldRenderEditor && (
            <div
              className="overflow-hidden rounded-xl border border-[#e7e7ea] bg-white shadow-xs"
              onContextMenu={(e) => {
                if (requireWatermark && !canEdit) {
                  e.preventDefault();
                }
              }}
            >
              <DynamicWatermarkOverlay
                enabled={requireWatermark}
                watermarkText={watermarkText}
              >
                <div ref={hostRef} />
              </DynamicWatermarkOverlay>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
