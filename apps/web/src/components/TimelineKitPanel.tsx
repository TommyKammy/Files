'use client';

import type { TimelineKitElement } from '@timelinekit/element';
import { Check, Loader2, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  deleteComment,
  MAX_COMMENT_LENGTH,
  updateComment,
  validateCommentBody,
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
  } | null>(null);
  const [savingEdit, setSavingEdit] = useState(false);

  const viewerKey = `${currentUserId ?? 'anonymous'}:${effectiveRole ?? 'none'}:${isPrivilegedAdmin ? 'admin' : 'member'}`;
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
            setEditingEntry({ id: entryId, body: currentBodyText });
          },
        },
        {
          id: 'delete',
          label: '削除',
          onSelect: async ({ entryId }: { entryId: string }) => {
            setActionError(null);
            try {
              await deleteComment(entryId);
              if (editingEntry?.id === entryId) {
                setEditingEntry(null);
              }
              elementRef.current?.refresh();
            } catch (err) {
              setActionError(
                err instanceof Error ? err.message : 'コメントの削除に失敗しました。'
              );
            }
          },
        },
      ];
    },
    [mode, isPrivilegedAdmin, currentUserId, editingEntry?.id]
  );

  // Immediately clear host edit drafts and transient errors on scope/viewer change (`AC-34`).
  useEffect(() => {
    setEditingEntry(null);
    setActionError(null);
  }, [tenantId, itemType, itemId, viewerKey, mode]);

  useEffect(() => {
    if (!contextValue || !hostRef.current) return;
    let cancelled = false;
    let mountedEl: TimelineKitElement | null = null;
    const container = hostRef.current;

    async function mount() {
      await import('@timelinekit/element/define');
      const { ja } = await import('@timelinekit/element/locales/ja');
      if (cancelled || !container) return;

      const el = document.createElement('timeline-kit') as TimelineKitElement;
      el.className = 'files-timeline-host';
      el.setAttribute('data-testid', `timeline-kit-${mode}`);
      el.configure({
        provider: providerRef.current,
        context: contextValue!,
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
          setEditingEntry(null);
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
      el.entryActions = entryActionsResolver;

      container.replaceChildren(el);
      elementRef.current = el;
      mountedEl = el;
      setReady(true);
    }

    void mount();

    return () => {
      cancelled = true;
      setReady(false);
      if (mountedEl) {
        mountedEl.destroy();
        mountedEl.remove();
      }
      if (elementRef.current === mountedEl) {
        elementRef.current = null;
      }
    };
    // Intentionally recreate custom element only when switching comments/activity mode.
    // Scope/viewer switches update the existing element via `setContext()` below (`AC-34`).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode]);

  useEffect(() => {
    const el = elementRef.current;
    if (!el || !contextValue) return;
    el.setContext(contextValue);
  }, [contextValue]);

  useEffect(() => {
    const el = elementRef.current;
    if (!el) return;
    el.entryActions = entryActionsResolver;
  }, [entryActionsResolver]);

  const handleSaveEdit = async () => {
    if (!editingEntry) return;
    const check = validateCommentBody(editingEntry.body);
    if (!check.valid) {
      setActionError(check.error);
      return;
    }
    setSavingEdit(true);
    setActionError(null);
    try {
      await updateComment(editingEntry.id, check.body);
      setEditingEntry(null);
      elementRef.current?.refresh();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'コメントの更新に失敗しました。'
      );
    } finally {
      setSavingEdit(false);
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
            rows={3}
            maxLength={MAX_COMMENT_LENGTH}
            data-testid="timeline-comment-edit-input"
            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-blue-500 focus:outline-none"
          />
          <div className="flex items-center justify-end gap-1.5">
            <button
              type="button"
              onClick={() => setEditingEntry(null)}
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
