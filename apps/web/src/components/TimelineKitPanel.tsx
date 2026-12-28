'use client';

import type {
  TimelineKitElement,
  TimelineSubmissionHandle,
} from '@timelinekit/element';
import { Check, Loader2, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiClientError, registerAuthPurgeHook } from '@/lib/files-api/core';
import {
  deleteComment,
  MAX_TIMELINE_COMMENT_BYTES,
  updateComment,
  validateTimelineCommentBody,
  type ItemTargetType,
} from '@/lib/files-api/comments-activity';
import { createFilesTimelineProvider } from '@/lib/files-api/timeline-provider';

export interface TimelineKitPanelProps {
  mode: 'comments' | 'activity';
  itemType: ItemTargetType;
  itemId: string;
  tenantId: string | null;
  currentUserId: string | null;
  effectiveRole?: string | null;
  isPrivilegedAdmin?: boolean;
}

export function TimelineKitPanel({
  mode,
  itemType,
  itemId,
  tenantId,
  currentUserId,
  effectiveRole = 'viewer',
  isPrivilegedAdmin = false,
}: TimelineKitPanelProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const elementRef = useRef<TimelineKitElement | null>(null);
  const providerRef = useRef(createFilesTimelineProvider());

  const [ready, setReady] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [editingEntry, setEditingEntry] = useState<{
    id: string;
    body: string;
    projectionVersion: number;
  } | null>(null);
  const editingEntryIdRef = useRef<string | null>(null);
  editingEntryIdRef.current = editingEntry?.id ?? null;
  const generationRef = useRef(0);
  const [savingEdit, setSavingEdit] = useState(false);

  const invalidateHostMutations = useCallback(() => {
    generationRef.current += 1;
    setEditingEntry(null);
    setActionError(null);
    setSavingEdit(false);
  }, []);

  const viewerKey = `${currentUserId ?? 'anonymous'}:${effectiveRole ?? 'none'}:${isPrivilegedAdmin ? 'admin' : 'member'}`;
  const hasTenant = Boolean(tenantId);
  const contextValue = useMemo(
    () =>
      tenantId
        ? {
            scope: {
              tenantId,
              subject: {
                type: itemType,
                id: itemId,
              },
            },
            viewerKey,
          }
        : null,
    [tenantId, itemType, itemId, viewerKey]
  );

  const entryActionsResolver = useCallback(
    (entry: Parameters<NonNullable<TimelineKitElement['entryActions']>>[0]) => {
      if (mode !== 'comments') return null;
      if (entry.family !== 'comment' || entry.contentState !== 'visible') return null;
      const canModify =
        isPrivilegedAdmin ||
        (currentUserId !== null && entry.actor.id === currentUserId);
      if (!canModify) return null;

      const currentBodyText =
        entry.content.body.format === 'plain'
          ? entry.content.body.text
          : entry.content.body.plainText;

      return [
        {
          id: 'edit',
          label: '編集',
          onSelect: ({ entryId }: { entryId: string }) => {
            setActionError(null);
            setEditingEntry({
              id: entryId,
              body: currentBodyText,
              projectionVersion: entry.projectionVersion,
            });
          },
        },
        {
          id: 'delete',
          label: '削除',
          onSelect: async ({ entryId }: { entryId: string }) => {
            const mutationGen = generationRef.current;
            setActionError(null);
            try {
              await deleteComment(entryId, entry.projectionVersion);
              if (mutationGen !== generationRef.current) return;
              if (editingEntryIdRef.current === entryId) {
                setEditingEntry(null);
              }
              elementRef.current?.refresh();
            } catch (err) {
              if (mutationGen !== generationRef.current) return;
              if (
                err instanceof ApiClientError &&
                (err.status === 401 || err.status === 403 || err.status === 404)
              ) {
                setEditingEntry(null);
                elementRef.current?.refresh();
              }
              setActionError(
                err instanceof Error ? err.message : 'コメントの削除に失敗しました。'
              );
            }
          },
        },
      ];
    },
    [mode, isPrivilegedAdmin, currentUserId]
  );

  const latestContextRef = useRef(contextValue);
  const appliedContextRef = useRef<typeof contextValue>(null);
  const latestEntryActionsRef = useRef(entryActionsResolver);
  const appliedEntryActionsRef = useRef<typeof entryActionsResolver | null>(null);

  // Immediately clear host edit drafts, transient errors, and fence in-flight edit/delete
  // mutations on scope/viewer/mode change (`AC-34`).
  useEffect(() => {
    invalidateHostMutations();
  }, [tenantId, itemType, itemId, viewerKey, mode, invalidateHostMutations]);

  // Immediately wipe host comment edit drafts on 401/logout.
  useEffect(() => {
    return registerAuthPurgeHook(() => {
      invalidateHostMutations();
    });
  }, [invalidateHostMutations]);

  useEffect(() => {
    if (!hasTenant || !hostRef.current) return;
    let cancelled = false;
    let mountedEl: TimelineKitElement | null = null;
    let unsubscribeController: (() => void) | null = null;
    let subscribedHandle: TimelineSubmissionHandle | null = null;
    let lastAccessGen: number | null = null;
    let lastSessionGen: number | null = null;
    const container = hostRef.current;

    const handleControllerState = (
      state: ReturnType<TimelineSubmissionHandle['getState']>
    ) => {
      if (
        (lastAccessGen !== null && state.generations.access !== lastAccessGen) ||
        (lastSessionGen !== null && state.generations.session !== lastSessionGen)
      ) {
        invalidateHostMutations();
      }
      lastAccessGen = state.generations.access;
      lastSessionGen = state.generations.session;

      if (
        state.phase === 'destroyed' ||
        (state.phase === 'error' &&
          (state.error?.code === 'ACCESS_DENIED' ||
            state.error?.code === 'SESSION_EXPIRED' ||
            state.error?.code === 'VIEW_CHANGED'))
      ) {
        invalidateHostMutations();
      } else if (state.phase === 'ready' && editingEntryIdRef.current) {
        const stillVisible = state.entries.some(
          (entry) =>
            entry.id === editingEntryIdRef.current &&
            entry.contentState === 'visible'
        );
        if (!stillVisible) {
          invalidateHostMutations();
        }
      }
    };

    const syncControllerSubscription = () => {
      if (!mountedEl) return;
      const handle = mountedEl.submissionController;
      if (!handle || handle === subscribedHandle) return;
      unsubscribeController?.();
      subscribedHandle = handle;
      const initialState = handle.getState();
      lastAccessGen = initialState.generations.access;
      lastSessionGen = initialState.generations.session;
      unsubscribeController = handle.subscribe(handleControllerState);
    };

    const onTimelineError = (event: Event) => {
      const code = (event as CustomEvent<{ code?: string }>).detail?.code;
      if (
        code === 'ACCESS_DENIED' ||
        code === 'SESSION_EXPIRED' ||
        code === 'VIEW_CHANGED'
      ) {
        invalidateHostMutations();
      }
    };

    async function mount() {
      await import('@timelinekit/element/define');
      const { ja } = await import('@timelinekit/element/locales/ja');
      const latestContext = latestContextRef.current;
      const latestEntryActions = latestEntryActionsRef.current;
      if (cancelled || !container || !latestContext) return;

      const el = document.createElement('timeline-kit') as TimelineKitElement;
      el.className = 'files-timeline-host';
      el.setAttribute('data-testid', `timeline-kit-${mode}`);
      el.configure({
        provider: providerRef.current,
        context: latestContext,
        createSubmissionId: () => crypto.randomUUID(),
        filter: mode === 'comments' ? { eventTypes: ['comment.created'] } : {},
        dictionary: ja,
        locale: 'ja-JP',
        timeZone: 'Asia/Tokyo',
        theme: 'light',
        density: 'compact',
        readonly: mode !== 'comments',
        controls:
          mode === 'comments'
            ? { filter: false, refresh: true, details: false }
            : { filter: true, refresh: true, details: true },
        onSubmissionDetached: () => {
          invalidateHostMutations();
        },
        onComposerMount:
          mode === 'comments'
            ? ({ textarea, container: composerRegion, signal }) => {
                textarea.dataset.testid = 'comment-composer-input';
                const submitBtn = composerRegion.querySelector<HTMLElement>(
                  '[part~="submit-button"]'
                );
                if (submitBtn) {
                  submitBtn.dataset.testid = 'comment-submit-button';
                }
                signal.addEventListener(
                  'abort',
                  () => {
                    delete textarea.dataset.testid;
                    if (submitBtn) delete submitBtn.dataset.testid;
                  },
                  { once: true }
                );
              }
            : undefined,
      });
      el.entryActions = latestEntryActions;
      el.addEventListener('timeline-ready', syncControllerSubscription);
      el.addEventListener('timeline-state-change', syncControllerSubscription);
      el.addEventListener('timeline-error', onTimelineError);

      container.replaceChildren(el);
      elementRef.current = el;
      mountedEl = el;
      appliedContextRef.current = latestContext;
      appliedEntryActionsRef.current = latestEntryActions;
      syncControllerSubscription();
      setReady(true);
    }

    void mount();

    return () => {
      cancelled = true;
      generationRef.current += 1;
      appliedContextRef.current = null;
      appliedEntryActionsRef.current = null;
      setReady(false);
      unsubscribeController?.();
      unsubscribeController = null;
      subscribedHandle = null;
      if (mountedEl) {
        mountedEl.removeEventListener('timeline-ready', syncControllerSubscription);
        mountedEl.removeEventListener('timeline-state-change', syncControllerSubscription);
        mountedEl.removeEventListener('timeline-error', onTimelineError);
        mountedEl.destroy();
        mountedEl.remove();
      }
      if (elementRef.current === mountedEl) {
        elementRef.current = null;
      }
    };
    // Intentionally recreate custom element only when switching comments/activity mode or tenant availability.
    // Scope/viewer switches update the existing element via `setContext()` below (`AC-34`), and `mount()`
    // reads `latestContextRef` / `latestEntryActionsRef` after async imports complete.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, hasTenant]);

  useEffect(() => {
    latestContextRef.current = contextValue;
    const el = elementRef.current;
    if (!el || !contextValue) return;
    if (appliedContextRef.current === contextValue) return;
    appliedContextRef.current = contextValue;
    el.setContext(contextValue);
  }, [contextValue, ready]);

  useEffect(() => {
    latestEntryActionsRef.current = entryActionsResolver;
    const el = elementRef.current;
    if (!el) return;
    if (appliedEntryActionsRef.current === entryActionsResolver) return;
    appliedEntryActionsRef.current = entryActionsResolver;
    el.entryActions = entryActionsResolver;
  }, [entryActionsResolver, ready]);

  const handleSaveEdit = async () => {
    if (!editingEntry) return;
    const check = validateTimelineCommentBody(editingEntry.body);
    if (!check.valid) {
      setActionError(check.error);
      return;
    }
    const mutationGen = generationRef.current;
    setSavingEdit(true);
    setActionError(null);
    try {
      await updateComment(
        editingEntry.id,
        check.body,
        editingEntry.projectionVersion
      );
      if (mutationGen !== generationRef.current) return;
      setEditingEntry(null);
      elementRef.current?.refresh();
    } catch (err) {
      if (mutationGen !== generationRef.current) return;
      if (
        err instanceof ApiClientError &&
        (err.status === 401 || err.status === 403 || err.status === 404)
      ) {
        setEditingEntry(null);
        elementRef.current?.refresh();
      }
      setActionError(
        err instanceof Error ? err.message : 'コメントの更新に失敗しました。'
      );
    } finally {
      if (mutationGen === generationRef.current) {
        setSavingEdit(false);
      }
    }
  };

  if (!tenantId) {
    return (
      <div className="flex items-center justify-center py-6 text-xs text-slate-500">
        <Loader2 className="mr-2 h-4 w-4 animate-spin" />
        タイムラインを準備中...
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {actionError && (
        <div
          role="alert"
          className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-[0.6875rem] text-red-700"
        >
          {actionError}
        </div>
      )}

      {editingEntry && (
        <div
          data-testid="timeline-comment-edit-box"
          className="space-y-2 rounded-xl border border-blue-200 bg-blue-50/40 p-3"
        >
          <p className="text-[0.6875rem] font-semibold text-slate-700">
            コメントを編集
          </p>
          <textarea
            value={editingEntry.body}
            onChange={(e) =>
              setEditingEntry((prev) =>
                prev ? { ...prev, body: e.target.value } : null
              )
            }
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.keyCode === 229) {
                return;
              }
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault();
                if (!savingEdit && editingEntry.body.trim()) {
                  void handleSaveEdit();
                }
                return;
              }
              if (e.key === 'Escape' && !savingEdit) {
                e.preventDefault();
                generationRef.current += 1;
                setEditingEntry(null);
                setSavingEdit(false);
              }
            }}
            rows={3}
            aria-label={`コメントを編集（上限 ${MAX_TIMELINE_COMMENT_BYTES} バイト）`}
            data-testid="timeline-comment-edit-input"
            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-blue-500 focus:outline-none"
          />
          <div className="flex items-center justify-end gap-1.5">
            <button
              type="button"
              onClick={() => {
                generationRef.current += 1;
                setEditingEntry(null);
                setSavingEdit(false);
              }}
              className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-[0.6875rem] text-slate-600 hover:bg-slate-50"
            >
              <X className="h-3 w-3" />
              キャンセル
            </button>
            <button
              type="button"
              disabled={savingEdit}
              data-testid="timeline-comment-edit-save"
              onClick={() => void handleSaveEdit()}
              className="inline-flex items-center gap-1 rounded-md bg-blue-600 px-2 py-1 text-[0.6875rem] font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              {savingEdit ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <Check className="h-3 w-3" />
              )}
              保存
            </button>
          </div>
        </div>
      )}

      {!ready && (
        <div className="flex items-center justify-center py-6 text-xs text-slate-500">
          <Loader2 className="mr-2 h-4 w-4 animate-spin" />
          読み込み中...
        </div>
      )}

      <div ref={hostRef} />
    </div>
  );
}
