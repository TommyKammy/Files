'use client';

import type {
  TimelineKitElement,
  TimelineSubmissionHandle,
} from '@timelinekit/element';
import { AlertTriangle, Check, Loader2, RefreshCw, X } from 'lucide-react';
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
import {
  applyTimelineControllerStateChange,
  createPerEntryAsyncTracker,
  fetchLatestTimelineCommentForConflict,
  handleTimelineSubmissionDetached,
  isCursorExpiredError,
  isTimelineAuthOrViewError,
  resolveCommentEditConflictInspection,
  runTimelineCommentEditSave,
  runTrackedTimelineCommentDelete,
  type CommentEditConflictState,
  type PerEntryAsyncTracker,
} from '@/lib/timeline-comment-conflict';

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
  const [revokedNotice, setRevokedNotice] = useState<string | null>(null);
  const [mountEpoch, setMountEpoch] = useState(0);
  const [editingEntry, setEditingEntry] = useState<{
    id: string;
    body: string;
    projectionVersion: number;
    audience?: 'internal' | 'participants';
  } | null>(null);
  const [editConflict, setEditConflict] = useState<CommentEditConflictState | null>(null);
  const editingEntryRef = useRef(editingEntry);
  editingEntryRef.current = editingEntry;
  const editConflictRef = useRef(editConflict);
  editConflictRef.current = editConflict;
  const editingEntryIdRef = useRef<string | null>(null);
  editingEntryIdRef.current = editingEntry?.id ?? null;
  const generationRef = useRef(0);
  const hostSessionGenRef = useRef(0);
  const deleteGenRef = useRef(0);
  const editGenRef = useRef(0);
  const deferredRefreshAfterEditRef = useRef(false);
  const deferredNoticeRef = useRef<string | null>(null);
  const editConflictAbortRef = useRef<AbortController | null>(null);
  const deleteTrackerRef = useRef<PerEntryAsyncTracker>(
    createPerEntryAsyncTracker()
  );
  const pendingDeleteConflictNoticeRef = useRef<string | null>(null);
  const [savingEdit, setSavingEdit] = useState(false);
  const savingEditRef = useRef(false);
  savingEditRef.current = savingEdit;
  const saveAttemptIdRef = useRef(0);
  const allowedAudiencesRef = useRef<ReadonlySet<string> | null>(null);
  const audienceRefreshPendingRef = useRef(false);
  const [audienceRefreshMask, setAudienceRefreshMask] = useState(false);
  const hasSubscribedControllerRef = useRef(false);
  const minRefreshListGenRef = useRef<number | null>(null);
  const confirmedDeletedIdsRef = useRef<Set<string>>(new Set());
  const conflictedCommentIdsRef = useRef<
    Map<string, { minListGen: number; conflictedVersion: number }>
  >(new Map());
  const [entryActionsEpoch, setEntryActionsEpoch] = useState(0);
  const bumpEntryActionsEpoch = useCallback(() => {
    setEntryActionsEpoch((n) => n + 1);
  }, []);
  const markCommentVersionConflicted = useCallback(
    (id: string, conflictedVersion: number) => {
      const currentListGen =
        elementRef.current?.submissionController?.getState().generations.list ??
        0;
      const requiredListGen = currentListGen + 1;
      const existing = conflictedCommentIdsRef.current.get(id);
      conflictedCommentIdsRef.current.set(id, {
        minListGen: existing
          ? Math.max(existing.minListGen, requiredListGen)
          : requiredListGen,
        conflictedVersion: existing
          ? Math.max(existing.conflictedVersion, conflictedVersion)
          : conflictedVersion,
      });
      bumpEntryActionsEpoch();
    },
    [bumpEntryActionsEpoch]
  );
  const markCommentConfirmedDeleted = useCallback(
    (id: string) => {
      if (confirmedDeletedIdsRef.current.has(id)) return;
      confirmedDeletedIdsRef.current.add(id);
      bumpEntryActionsEpoch();
    },
    [bumpEntryActionsEpoch]
  );

  const markAudienceNarrowedRefreshRequired = useCallback(() => {
    audienceRefreshPendingRef.current = true;
    setAudienceRefreshMask(true);
    if (hasSubscribedControllerRef.current) {
      const currentListGen =
        elementRef.current?.submissionController?.getState().generations.list ??
        null;
      if (currentListGen !== null) {
        const requiredGen = currentListGen + 1;
        minRefreshListGenRef.current =
          minRefreshListGenRef.current === null
            ? requiredGen
            : Math.max(minRefreshListGenRef.current, requiredGen);
      }
    }
  }, []);

  const recordObservedCommentAudiences = useCallback(
    (capabilities?: { commentAudiences?: readonly string[] }): { narrowed: boolean } => {
      if (!Array.isArray(capabilities?.commentAudiences)) {
        return { narrowed: false };
      }
      const observed = capabilities.commentAudiences;
      if (allowedAudiencesRef.current === null) {
        allowedAudiencesRef.current = new Set(observed);
        const currentEntries =
          elementRef.current?.submissionController?.getState().entries ?? [];
        const hasDisallowedVisibleEntry = currentEntries.some(
          (e) =>
            e.contentState === 'visible' &&
            'audience' in e &&
            typeof e.audience === 'string' &&
            !observed.includes(e.audience)
        );
        return { narrowed: hasDisallowedVisibleEntry };
      }
      // Out-of-band conflict checks only monotonically narrow until an
      // authoritative controller refresh reaches ready.
      const narrowedSet = new Set<string>();
      let narrowed = false;
      for (const audience of allowedAudiencesRef.current) {
        if (observed.includes(audience)) {
          narrowedSet.add(audience);
        } else {
          narrowed = true;
        }
      }
      allowedAudiencesRef.current = narrowedSet;
      return { narrowed };
    },
    []
  );

  const triggerHostRefreshForSecurityOrCoalesced = useCallback(() => {
    if (audienceRefreshPendingRef.current) {
      if (hasSubscribedControllerRef.current) {
        const currentListGen =
          elementRef.current?.submissionController?.getState().generations.list ??
          null;
        if (currentListGen !== null) {
          const requiredGen = currentListGen + 1;
          minRefreshListGenRef.current =
            minRefreshListGenRef.current === null
              ? requiredGen
              : Math.max(minRefreshListGenRef.current, requiredGen);
        }
      } else {
        audienceRefreshPendingRef.current = false;
        minRefreshListGenRef.current = null;
        setAudienceRefreshMask(false);
      }
    }
    elementRef.current?.refresh();
  }, []);

  const appendDeferredNotice = useCallback((notice: string | null) => {
    if (!notice) return;
    if (!deferredNoticeRef.current) {
      deferredNoticeRef.current = notice;
      return;
    }
    const parts = deferredNoticeRef.current.split(' / ');
    if (!parts.includes(notice)) {
      deferredNoticeRef.current = `${deferredNoticeRef.current} / ${notice}`;
    }
  }, []);

  const invalidateHostMutations = useCallback(
    (options?: {
      preserveDeleteNotice?: boolean;
      preserveActiveDeletes?: boolean;
    }) => {
      editConflictAbortRef.current?.abort();
      editConflictAbortRef.current = null;
      generationRef.current += 1;
      editGenRef.current += 1;
      saveAttemptIdRef.current += 1;
      deferredRefreshAfterEditRef.current = false;
      deferredNoticeRef.current = null;
      editingEntryRef.current = null;
      editingEntryIdRef.current = null;
      savingEditRef.current = false;
      setEditingEntry(null);
      setEditConflict(null);
      setSavingEdit(false);
      if (!options?.preserveActiveDeletes) {
        deleteTrackerRef.current.abortAll();
        deleteGenRef.current += 1;
      }
      if (!options?.preserveDeleteNotice) {
        pendingDeleteConflictNoticeRef.current = null;
        setActionError(null);
      }
    },
    []
  );

  const clearEditStateOnly = useCallback(() => {
    editConflictAbortRef.current?.abort();
    editConflictAbortRef.current = null;
    editGenRef.current += 1;
    saveAttemptIdRef.current += 1;
    editingEntryRef.current = null;
    editingEntryIdRef.current = null;
    savingEditRef.current = false;
    setEditingEntry(null);
    setEditConflict(null);
    setSavingEdit(false);
  }, []);

  const revokeTimelineSession = useCallback(
    (message: string) => {
      hostSessionGenRef.current += 1;
      allowedAudiencesRef.current = null;
      audienceRefreshPendingRef.current = false;
      setAudienceRefreshMask(false);
      hasSubscribedControllerRef.current = false;
      minRefreshListGenRef.current = null;
      confirmedDeletedIdsRef.current.clear();
      conflictedCommentIdsRef.current.clear();
      invalidateHostMutations();
      const el = elementRef.current;
      elementRef.current = null;
      if (el) {
        el.destroy();
        el.remove();
      }
      hostRef.current?.replaceChildren();
      appliedContextRef.current = null;
      appliedEntryActionsRef.current = null;
      setReady(false);
      setRevokedNotice(message);
    },
    [invalidateHostMutations]
  );

  const closeEditBox = useCallback(() => {
    if (savingEditRef.current) return;
    clearEditStateOnly();
    if (deferredRefreshAfterEditRef.current) {
      deferredRefreshAfterEditRef.current = false;
      const notice = deferredNoticeRef.current;
      deferredNoticeRef.current = null;
      if (deleteTrackerRef.current.activeCount() > 0) {
        deleteTrackerRef.current.requeueRefresh(notice);
      } else {
        if (notice !== null) {
          pendingDeleteConflictNoticeRef.current = notice;
        }
        triggerHostRefreshForSecurityOrCoalesced();
      }
    } else {
      deferredNoticeRef.current = null;
    }
  }, [clearEditStateOnly, triggerHostRefreshForSecurityOrCoalesced]);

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
      void entryActionsEpoch;
      if (mode !== 'comments') return null;
      if (entry.family !== 'comment' || entry.contentState !== 'visible') return null;
      if (confirmedDeletedIdsRef.current.has(entry.id)) {
        return null;
      }
      const conflictRec = conflictedCommentIdsRef.current.get(entry.id);
      if (
        conflictRec !== undefined &&
        entry.projectionVersion <= conflictRec.conflictedVersion
      ) {
        return null;
      }
      const canModify =
        isPrivilegedAdmin ||
        (currentUserId !== null && entry.actor.id === currentUserId);
      if (!canModify) return null;

      const isEntryBlockedOrStale = (targetEntryId: string): boolean => {
        if (!elementRef.current) return true;
        if (confirmedDeletedIdsRef.current.has(targetEntryId)) return true;
        const activeConflict =
          conflictedCommentIdsRef.current.get(targetEntryId);
        if (
          activeConflict !== undefined &&
          entry.projectionVersion <= activeConflict.conflictedVersion
        ) {
          return true;
        }
        const controllerState =
          elementRef.current.submissionController?.getState();
        if (
          controllerState &&
          (controllerState.phase === 'ready' ||
            controllerState.entries.length > 0)
        ) {
          const liveEntry = controllerState.entries.find(
            (item) => item.id === targetEntryId
          );
          if (
            !liveEntry ||
            liveEntry.contentState !== 'visible' ||
            liveEntry.projectionVersion !== entry.projectionVersion
          ) {
            return true;
          }
        }
        return false;
      };

      const currentBodyText =
        entry.content.body.format === 'plain'
          ? entry.content.body.text
          : entry.content.body.plainText;

      return [
        {
          id: 'edit',
          label: '編集',
          onSelect: ({ entryId }: { entryId: string }) => {
            if (
              editingEntryIdRef.current !== null ||
              savingEditRef.current ||
              editConflictRef.current !== null ||
              audienceRefreshPendingRef.current ||
              isEntryBlockedOrStale(entryId) ||
              (allowedAudiencesRef.current !== null &&
                !allowedAudiencesRef.current.has(entry.audience))
            ) {
              return;
            }
            const nextEntry = {
              id: entryId,
              body: currentBodyText,
              projectionVersion: entry.projectionVersion,
              audience: entry.audience,
            };
            editConflictAbortRef.current?.abort();
            editConflictAbortRef.current = null;
            editGenRef.current += 1;
            savingEditRef.current = false;
            editingEntryRef.current = nextEntry;
            editingEntryIdRef.current = entryId;
            setSavingEdit(false);
            setActionError(null);
            setEditConflict(null);
            setEditingEntry(nextEntry);
          },
        },
        {
          id: 'delete',
          label: '削除',
          onSelect: async ({ entryId }: { entryId: string }) => {
            if (
              audienceRefreshPendingRef.current ||
              isEntryBlockedOrStale(entryId) ||
              (allowedAudiencesRef.current !== null &&
                !allowedAudiencesRef.current.has(entry.audience))
            ) {
              return;
            }
            await runTrackedTimelineCommentDelete({
              tracker: deleteTrackerRef.current,
              entryId,
              projectionVersion: entry.projectionVersion,
              getHostGen: () => deleteGenRef.current,
              deleteCommentFn: deleteComment,
              inspectLatestFn: async (signal) => {
                const scope = latestContextRef.current?.scope;
                if (!scope) {
                  throw new Error('対象スコープが特定できません。');
                }
                const startDeleteGen = deleteGenRef.current;
                return fetchLatestTimelineCommentForConflict({
                  provider: providerRef.current,
                  scope,
                  entryId,
                  signal,
                  expectedAudience: entry.audience,
                  onPageCapabilities: (capabilities) => {
                    if (signal.aborted || deleteGenRef.current !== startDeleteGen) {
                      return;
                    }
                    const { narrowed } = recordObservedCommentAudiences(capabilities);
                    const deletedAudienceLost =
                      Array.isArray(capabilities?.commentAudiences) &&
                      !capabilities.commentAudiences.includes(entry.audience);
                    const activeEditingAudience = editingEntryRef.current?.audience;
                    const editingAudienceLost =
                      activeEditingAudience !== undefined &&
                      Array.isArray(capabilities?.commentAudiences) &&
                      !capabilities.commentAudiences.includes(activeEditingAudience);
                    if (narrowed || deletedAudienceLost || editingAudienceLost) {
                      markAudienceNarrowedRefreshRequired();
                    }
                    if (editingAudienceLost) {
                      const revokedEditMsg =
                        '閲覧権限が変更されたため、閲覧対象外となったコメントの編集を終了しました。';
                      const prevDeferred = deferredNoticeRef.current;
                      const merged =
                        prevDeferred && !prevDeferred.split(' / ').includes(revokedEditMsg)
                          ? `${prevDeferred} / ${revokedEditMsg}`
                          : (prevDeferred ?? revokedEditMsg);
                      deferredRefreshAfterEditRef.current = false;
                      deferredNoticeRef.current = null;
                      clearEditStateOnly();
                      deleteTrackerRef.current.requeueRefresh(merged);
                    } else if (narrowed || deletedAudienceLost) {
                      deleteTrackerRef.current.requeueRefresh(
                        '閲覧権限が変更されたため、タイムラインを再読み込みしました。'
                      );
                    }
                  },
                });
              },
              getActiveEditingEntryId: () => editingEntryIdRef.current,
              onStart: () => setActionError(null),
              onClearEditingIfMatch: (id, reason) => {
                if (reason !== 'audience_revoked') {
                  markCommentConfirmedDeleted(id);
                }
                if (editingEntryIdRef.current === id) {
                  if (
                    deferredRefreshAfterEditRef.current ||
                    deferredNoticeRef.current !== null
                  ) {
                    deleteTrackerRef.current.requeueRefresh(
                      deferredNoticeRef.current
                    );
                    deferredRefreshAfterEditRef.current = false;
                    deferredNoticeRef.current = null;
                  }
                  clearEditStateOnly();
                }
              },
              onSetActionError: (msg) => setActionError(msg),
              onSetPendingDeleteNotice: (msg) => {
                pendingDeleteConflictNoticeRef.current = msg;
              },
              onDeferRefreshUntilEditEnds: (notice) => {
                deferredRefreshAfterEditRef.current = true;
                appendDeferredNotice(notice);
                if (deferredNoticeRef.current !== null) {
                  setActionError(deferredNoticeRef.current);
                }
              },
              onRecordNoticeWhileEditing: (notice) => {
                appendDeferredNotice(notice);
              },
              onAuthOrViewRevoked: () => {
                revokeTimelineSession(
                  '対象アイテムへのアクセス権限が失効したか、対象が存在しません。再読み込みして確認してください。'
                );
              },
              onVersionConflict: (id) => {
                markCommentVersionConflicted(id, entry.projectionVersion);
              },
              onCoalescedRefresh: () => {
                triggerHostRefreshForSecurityOrCoalesced();
              },
              shouldForceImmediateRefresh: () => audienceRefreshPendingRef.current,
            });
          },
        },
      ];
    },
    [
      entryActionsEpoch,
      mode,
      isPrivilegedAdmin,
      currentUserId,
      appendDeferredNotice,
      clearEditStateOnly,
      markAudienceNarrowedRefreshRequired,
      markCommentConfirmedDeleted,
      markCommentVersionConflicted,
      recordObservedCommentAudiences,
      revokeTimelineSession,
      triggerHostRefreshForSecurityOrCoalesced,
    ]
  );

  const latestContextRef = useRef(contextValue);
  const appliedContextRef = useRef<typeof contextValue>(null);
  const latestEntryActionsRef = useRef(entryActionsResolver);
  const appliedEntryActionsRef = useRef<typeof entryActionsResolver | null>(null);

  // Immediately clear host edit drafts, transient errors, and fence in-flight edit/delete
  // mutations on scope/viewer/mode change (`AC-34`).
  useEffect(() => {
    hostSessionGenRef.current += 1;
    allowedAudiencesRef.current = null;
    audienceRefreshPendingRef.current = false;
    setAudienceRefreshMask(false);
    minRefreshListGenRef.current = null;
    const hadBlocked =
      confirmedDeletedIdsRef.current.size > 0 ||
      conflictedCommentIdsRef.current.size > 0;
    confirmedDeletedIdsRef.current.clear();
    conflictedCommentIdsRef.current.clear();
    if (hadBlocked) {
      bumpEntryActionsEpoch();
    }
    setRevokedNotice(null);
    invalidateHostMutations();
  }, [tenantId, itemType, itemId, viewerKey, mode, invalidateHostMutations]);

  // Immediately wipe host comment edit drafts and mounted rows on 401/logout.
  useEffect(() => {
    return registerAuthPurgeHook(() => {
      revokeTimelineSession('セッションが失効しました。再度サインインしてください。');
    });
  }, [revokeTimelineSession]);

  useEffect(() => {
    if (!hasTenant || revokedNotice !== null || !hostRef.current) return;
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
        state.phase === 'error' &&
        (state.error?.code === 'ACCESS_DENIED' ||
          state.error?.code === 'SESSION_EXPIRED')
      ) {
        revokeTimelineSession(
          state.error.code === 'SESSION_EXPIRED'
            ? 'セッションが失効しました。再度サインインしてください。'
            : '対象アイテムへのアクセス権限が失効しました。再読み込みして確認してください。'
        );
        return;
      }
      const requiredRefreshFailed =
        audienceRefreshPendingRef.current &&
        (minRefreshListGenRef.current === null ||
          state.generations.list >= minRefreshListGenRef.current) &&
        (state.phase === 'error' || (state.phase === 'ready' && state.stale));
      if (requiredRefreshFailed) {
        revokeTimelineSession(
          '閲覧権限の変更後に最新タイムラインの再読み込みに失敗しました。再読み込みして確認してください。'
        );
        return;
      }
      const prevAccessGen = lastAccessGen;
      const next = applyTimelineControllerStateChange({
        state,
        lastAccessGen,
        lastSessionGen,
        hasActiveDeletes: () => deleteTrackerRef.current.activeCount() > 0,
        hasPendingDeleteNotice: () =>
          pendingDeleteConflictNoticeRef.current !== null,
        hasEditConflict: () => editConflictRef.current !== null,
        getEditingEntryId: () => editingEntryIdRef.current,
        onSessionInvalidated: () => {
          hostSessionGenRef.current += 1;
          const hadBlocked =
            confirmedDeletedIdsRef.current.size > 0 ||
            conflictedCommentIdsRef.current.size > 0;
          confirmedDeletedIdsRef.current.clear();
          conflictedCommentIdsRef.current.clear();
          if (hadBlocked) {
            bumpEntryActionsEpoch();
          }
        },
        invalidateHostMutations,
        consumePendingDeleteNotice: () => {
          const notice = pendingDeleteConflictNoticeRef.current;
          pendingDeleteConflictNoticeRef.current = null;
          return notice;
        },
        onSetActionError: (msg) => setActionError(msg),
      });
      lastAccessGen = next.lastAccessGen;
      lastSessionGen = next.lastSessionGen;
      const readyAfterRequiredRefresh =
        state.phase === 'ready' &&
        !state.stale &&
        (!audienceRefreshPendingRef.current ||
          (minRefreshListGenRef.current !== null &&
            state.generations.list >= minRefreshListGenRef.current));
      const accessChanged =
        prevAccessGen !== null && state.generations.access !== prevAccessGen;
      if (readyAfterRequiredRefresh) {
        if (conflictedCommentIdsRef.current.size > 0) {
          let clearedAny = false;
          for (const [id, rec] of Array.from(
            conflictedCommentIdsRef.current.entries()
          )) {
            if (state.generations.list >= rec.minListGen) {
              conflictedCommentIdsRef.current.delete(id);
              clearedAny = true;
            }
          }
          if (clearedAny) {
            bumpEntryActionsEpoch();
          }
        }
        if (Array.isArray(state.capabilities?.commentAudiences)) {
          allowedAudiencesRef.current = new Set(
            state.capabilities.commentAudiences
          );
        } else if (accessChanged) {
          allowedAudiencesRef.current = null;
        }
        audienceRefreshPendingRef.current = false;
        setAudienceRefreshMask(false);
        minRefreshListGenRef.current = null;
      }
    };

    const syncControllerSubscription = () => {
      if (!mountedEl) return;
      const handle = mountedEl.submissionController;
      if (!handle || handle === subscribedHandle) return;
      unsubscribeController?.();
      subscribedHandle = handle;
      hasSubscribedControllerRef.current = true;
      const initialState = handle.getState();
      lastAccessGen = initialState.generations.access;
      lastSessionGen = initialState.generations.session;
      if (
        initialState.phase === 'ready' &&
        !initialState.stale &&
        Array.isArray(initialState.capabilities?.commentAudiences) &&
        allowedAudiencesRef.current === null
      ) {
        allowedAudiencesRef.current = new Set(
          initialState.capabilities.commentAudiences
        );
      }
      unsubscribeController = handle.subscribe(handleControllerState);
    };

    const onTimelineError = (event: Event) => {
      const code = (event as CustomEvent<{ code?: string }>).detail?.code;
      if (code === 'ACCESS_DENIED' || code === 'SESSION_EXPIRED') {
        revokeTimelineSession(
          code === 'SESSION_EXPIRED'
            ? 'セッションが失効しました。再度サインインしてください。'
            : '対象アイテムへのアクセス権限が失効しました。再読み込みして確認してください。'
        );
        return;
      }
      if (code === 'VIEW_CHANGED') {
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
        onSubmissionDetached: (info) => {
          handleTimelineSubmissionDetached(info, {
            hasActiveDeletes: () => deleteTrackerRef.current.activeCount() > 0,
            hasPendingDeleteNotice: () =>
              pendingDeleteConflictNoticeRef.current !== null,
            onSessionInvalidated: () => {
              hostSessionGenRef.current += 1;
              confirmedDeletedIdsRef.current.clear();
              conflictedCommentIdsRef.current.clear();
            },
            invalidateHostMutations,
          });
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
      editConflictAbortRef.current?.abort();
      editConflictAbortRef.current = null;
      deleteTrackerRef.current.abortAll();
      deleteGenRef.current += 1;
      pendingDeleteConflictNoticeRef.current = null;
      deferredRefreshAfterEditRef.current = false;
      deferredNoticeRef.current = null;
      editingEntryRef.current = null;
      editingEntryIdRef.current = null;
      hostSessionGenRef.current += 1;
      generationRef.current += 1;
      editGenRef.current += 1;
      saveAttemptIdRef.current += 1;
      allowedAudiencesRef.current = null;
      audienceRefreshPendingRef.current = false;
      hasSubscribedControllerRef.current = false;
      minRefreshListGenRef.current = null;
      confirmedDeletedIdsRef.current.clear();
      conflictedCommentIdsRef.current.clear();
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
  }, [mode, hasTenant, mountEpoch, revokedNotice]);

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

  const inspectCommentEditConflict = useCallback(
    async (
      entryId: string,
      attemptedVersion: number,
      serverReportedVersion: number | null,
      conflictReason: 'version_conflict' | 'version_required' = 'version_conflict',
      startCursor?: string,
      expectedAudience?: 'internal' | 'participants'
    ) => {
      // PATCH has already settled before conflict inspection starts; release the
      // save lock synchronously so the user can discard/abort while GET is pending.
      savingEditRef.current = false;
      setSavingEdit(false);
      const effectiveAudience =
        expectedAudience ?? editingEntryRef.current?.audience;
      const scope = latestContextRef.current?.scope;
      if (!scope) {
        if (editingEntryRef.current?.id !== entryId) return;
        setEditConflict({
          entryId,
          reloading: false,
          attemptedVersion,
          latestVersion: null,
          latestBody: null,
          serverReportedVersion,
          loadError: '対象スコープが特定できません。画面を再読み込みしてください。',
          conflictReason,
          continuationCursor: null,
        });
        return;
      }
      editConflictAbortRef.current?.abort();
      const controller = new AbortController();
      editConflictAbortRef.current = controller;
      const startHostGen = generationRef.current;
      const startHostSessionGen = hostSessionGenRef.current;
      const startEditGen = editGenRef.current;
      const nextConflictBase: CommentEditConflictState = {
        entryId,
        reloading: true,
        attemptedVersion,
        latestVersion: null,
        latestBody: null,
        serverReportedVersion,
        loadError: null,
        conflictReason,
        continuationCursor: startCursor ?? null,
      };
      const isEditStillCurrent = () =>
        !controller.signal.aborted &&
        generationRef.current === startHostGen &&
        editGenRef.current === startEditGen &&
        editingEntryRef.current?.id === entryId;
      deferredRefreshAfterEditRef.current = true;
      setEditConflict(nextConflictBase);
      setActionError(null);
      let cursorWasReset = false;
      try {
        const inspection = await fetchLatestTimelineCommentForConflict({
          provider: providerRef.current,
          scope,
          entryId,
          signal: controller.signal,
          ...(startCursor ? { startCursor } : {}),
          ...(effectiveAudience ? { expectedAudience: effectiveAudience } : {}),
          onCursorReset: () => {
            cursorWasReset = true;
          },
          onPageCapabilities: (capabilities) => {
            if (!isEditStillCurrent()) return;
            const { narrowed } = recordObservedCommentAudiences(capabilities);
            if (!narrowed) return;
            markAudienceNarrowedRefreshRequired();
            const stillAllowedForEdited =
              effectiveAudience === undefined ||
              !Array.isArray(capabilities?.commentAudiences) ||
              capabilities.commentAudiences.includes(effectiveAudience);
            if (stillAllowedForEdited) {
              const narrowedMsg =
                '閲覧権限が変更されたため、タイムラインを再読み込みしました。';
              if (deleteTrackerRef.current.activeCount() > 0) {
                deleteTrackerRef.current.requeueRefresh(narrowedMsg);
              } else {
                pendingDeleteConflictNoticeRef.current = narrowedMsg;
                triggerHostRefreshForSecurityOrCoalesced();
              }
            }
          },
        });
        if (!isEditStillCurrent()) return;
        const resolved = resolveCommentEditConflictInspection({
          conflict: nextConflictBase,
          inspection,
        });
        if (resolved.kind === 'deleted' || resolved.kind === 'audience_revoked') {
          if (resolved.kind === 'audience_revoked') {
            markAudienceNarrowedRefreshRequired();
          }
          clearEditStateOnly();
          if (resolved.kind === 'deleted') {
            markCommentConfirmedDeleted(entryId);
          }
          const prevDeferred = deferredNoticeRef.current;
          const merged = prevDeferred
            ? `${prevDeferred} / ${resolved.message}`
            : resolved.message;
          deferredRefreshAfterEditRef.current = false;
          deferredNoticeRef.current = null;
          setActionError(merged);
          if (deleteTrackerRef.current.activeCount() > 0) {
            deleteTrackerRef.current.requeueRefresh(merged);
          } else {
            pendingDeleteConflictNoticeRef.current = merged;
            triggerHostRefreshForSecurityOrCoalesced();
          }
          return;
        }
        setEditConflict(resolved.conflict);
      } catch (err) {
        if (
          isTimelineAuthOrViewError(err) &&
          hostSessionGenRef.current === startHostSessionGen
        ) {
          revokeTimelineSession(
            '対象アイテムへのアクセス権限が失効したか、更新されました。再読み込みして確認してください。'
          );
          return;
        }
        if (!isEditStillCurrent()) return;
        setEditConflict({
          entryId,
          reloading: false,
          attemptedVersion,
          latestVersion: null,
          latestBody: null,
          serverReportedVersion,
          loadError:
            err instanceof Error
              ? err.message
              : '最新版の取得に失敗しました。再読込をお試しください。',
          conflictReason,
          continuationCursor:
            cursorWasReset || isCursorExpiredError(err)
              ? null
              : (startCursor ?? null),
        });
      } finally {
        if (editConflictAbortRef.current === controller) {
          editConflictAbortRef.current = null;
        }
      }
    },
    [
      clearEditStateOnly,
      markAudienceNarrowedRefreshRequired,
      markCommentConfirmedDeleted,
      recordObservedCommentAudiences,
      revokeTimelineSession,
      triggerHostRefreshForSecurityOrCoalesced,
    ]
  );

  const handleSaveEdit = async (overrideVersion?: number) => {
    if (!editingEntry || savingEditRef.current) return;
    const attemptId = saveAttemptIdRef.current + 1;
    saveAttemptIdRef.current = attemptId;
    const activeEditingEntry = editingEntry;
    const activeConflict =
      editConflict && editConflict.entryId === activeEditingEntry.id
        ? editConflict
        : null;
    const startHostGen = generationRef.current;
    const startHostSessionGen = hostSessionGenRef.current;
    const startEditGen = editGenRef.current;
    const isEditStillCurrent = () =>
      generationRef.current === startHostGen &&
      editGenRef.current === startEditGen &&
      editingEntryRef.current?.id === activeEditingEntry.id;
    savingEditRef.current = true;
    setSavingEdit(true);
    setActionError(null);
    try {
      await runTimelineCommentEditSave({
        editingEntry: activeEditingEntry,
        editConflict: activeConflict,
        overrideVersion,
        updateCommentFn: updateComment,
        inspectConflictFn: (
          entryId,
          attemptedVersion,
          serverReportedVersion,
          reason
        ) =>
          inspectCommentEditConflict(
            entryId,
            attemptedVersion,
            serverReportedVersion,
            reason,
            undefined,
            activeEditingEntry.audience
          ),
        isStillCurrent: isEditStillCurrent,
        isHostStillCurrent: () =>
          hostSessionGenRef.current === startHostSessionGen,
        onSuccess: () => {
          clearEditStateOnly();
          const notice = deferredNoticeRef.current;
          deferredRefreshAfterEditRef.current = false;
          deferredNoticeRef.current = null;
          if (deleteTrackerRef.current.activeCount() > 0) {
            deleteTrackerRef.current.requeueRefresh(notice);
          } else if (notice !== null) {
            pendingDeleteConflictNoticeRef.current = notice;
          }
        },
        onAuthOrViewRevoked: (msg) => {
          revokeTimelineSession(msg);
        },
        onAuthOrNotFound: (msg) => {
          markCommentConfirmedDeleted(activeEditingEntry.id);
          clearEditStateOnly();
          const prevDeferred = deferredNoticeRef.current;
          const merged =
            prevDeferred && !prevDeferred.split(' / ').includes(msg)
              ? `${prevDeferred} / ${msg}`
              : (prevDeferred ?? msg);
          deferredRefreshAfterEditRef.current = false;
          deferredNoticeRef.current = null;
          setActionError(merged);
          if (deleteTrackerRef.current.activeCount() > 0) {
            deleteTrackerRef.current.requeueRefresh(merged);
          } else {
            pendingDeleteConflictNoticeRef.current = merged;
          }
        },
        onError: (msg) => setActionError(msg),
        onRefresh: () => {
          if (deleteTrackerRef.current.activeCount() > 0) {
            deleteTrackerRef.current.requeueRefresh();
          } else {
            elementRef.current?.refresh();
          }
        },
      });
    } finally {
      if (saveAttemptIdRef.current === attemptId && isEditStillCurrent()) {
        savingEditRef.current = false;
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
      {revokedNotice && (
        <div
          role="alert"
          data-testid="timeline-access-revoked"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[0.6875rem] text-amber-900"
        >
          <span>{revokedNotice}</span>
          <button
            type="button"
            data-testid="timeline-access-revoked-reload"
            onClick={() => {
              setRevokedNotice(null);
              setMountEpoch((n) => n + 1);
            }}
            className="inline-flex items-center gap-1 rounded border border-amber-300 bg-white px-2 py-0.5 font-medium text-amber-900 hover:bg-amber-100"
          >
            <RefreshCw className="h-3 w-3" />
            再読み込み
          </button>
        </div>
      )}

      {actionError && !revokedNotice && (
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
          {editConflict && editConflict.entryId === editingEntry.id && (
            <div
              role="alert"
              data-testid="timeline-comment-conflict-box"
              className="space-y-2 rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-[0.6875rem] text-amber-900"
            >
              {editConflict.reloading || editConflict.latestVersion === null ? (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5">
                    {editConflict.reloading ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin text-amber-700" />
                    ) : (
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-700" />
                    )}
                    {editConflict.loadError ??
                      '他の操作によりコメントが更新されました。最新版を読み込んでいます...'}
                  </span>
                  <button
                    type="button"
                    data-testid="timeline-comment-conflict-reload"
                    disabled={editConflict.reloading}
                    onClick={() =>
                      void inspectCommentEditConflict(
                        editingEntry.id,
                        editConflict.attemptedVersion,
                        editConflict.serverReportedVersion,
                        editConflict.conflictReason,
                        editConflict.continuationCursor ?? undefined,
                        editingEntry.audience
                      )
                    }
                    className="inline-flex items-center gap-1 rounded border border-amber-300 bg-white px-2 py-0.5 font-medium text-amber-900 hover:bg-amber-100 disabled:opacity-50"
                  >
                    <RefreshCw className="h-3 w-3" />
                    {editConflict.continuationCursor ? 'さらに探索' : '再読込'}
                  </button>
                </div>
              ) : (
                <>
                  <div className="flex items-start gap-1.5 font-medium">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-700" />
                    <span>
                      他の操作によりコメントが更新されました（最新版: v{editConflict.latestVersion}）。内容を確認してから操作を選んでください。
                    </span>
                  </div>
                  <div
                    data-testid="timeline-comment-conflict-latest"
                    className="whitespace-pre-wrap rounded border border-amber-200 bg-white px-2 py-1.5 text-slate-700"
                  >
                    {editConflict.latestBody ?? ''}
                  </div>
                  <div className="flex flex-wrap items-center justify-end gap-1.5">
                    <button
                      type="button"
                      data-testid="timeline-comment-conflict-adopt"
                      disabled={savingEdit}
                      onClick={() => {
                        if (editConflict.entryId !== editingEntry.id) return;
                        setEditingEntry((prev) =>
                          prev &&
                          prev.id === editConflict.entryId &&
                          editConflict.latestVersion !== null
                            ? {
                                ...prev,
                                body: editConflict.latestBody ?? '',
                                projectionVersion: editConflict.latestVersion,
                              }
                            : prev
                        );
                        setEditConflict(null);
                      }}
                      className="rounded-md border border-amber-300 bg-white px-2 py-1 font-medium text-amber-900 hover:bg-amber-100 disabled:opacity-50"
                    >
                      最新版をドラフトへ反映
                    </button>
                    <button
                      type="button"
                      data-testid="timeline-comment-conflict-overwrite"
                      disabled={savingEdit}
                      onClick={() => {
                        if (
                          editConflict.entryId !== editingEntry.id ||
                          editConflict.latestVersion === null
                        ) {
                          return;
                        }
                        void handleSaveEdit(editConflict.latestVersion);
                      }}
                      className="rounded-md bg-amber-600 px-2 py-1 font-medium text-white hover:bg-amber-700 disabled:opacity-50"
                    >
                      最新版 (v{editConflict.latestVersion}) へ上書き保存
                    </button>
                  </div>
                </>
              )}
            </div>
          )}
          <textarea
            value={editingEntry.body}
            readOnly={savingEdit}
            aria-busy={savingEdit}
            onChange={(e) => {
              if (savingEdit) return;
              setEditingEntry((prev) =>
                prev ? { ...prev, body: e.target.value } : null
              );
            }}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.keyCode === 229) {
                return;
              }
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault();
                if (!savingEdit && editConflict === null && editingEntry.body.trim()) {
                  void handleSaveEdit();
                }
                return;
              }
              if (e.key === 'Escape' && !savingEdit) {
                e.preventDefault();
                closeEditBox();
              }
            }}
            rows={3}
            aria-label={`コメントを編集（上限 ${MAX_TIMELINE_COMMENT_BYTES} バイト）`}
            data-testid="timeline-comment-edit-input"
            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-blue-500 focus:outline-none read-only:bg-slate-100 disabled:bg-slate-100"
          />
          <div className="flex items-center justify-end gap-1.5">
            <button
              type="button"
              disabled={savingEdit}
              onClick={closeEditBox}
              className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-[0.6875rem] text-slate-600 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <X className="h-3 w-3" />
              {editConflict ? '編集を破棄' : 'キャンセル'}
            </button>
            {!editConflict && (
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
            )}
          </div>
        </div>
      )}

      {audienceRefreshMask && !revokedNotice && (
        <div
          role="status"
          data-testid="timeline-audience-refreshing"
          className="flex items-center justify-center py-6 text-xs text-slate-500"
        >
          <Loader2 className="mr-2 h-4 w-4 animate-spin" />
          閲覧権限の変更を反映してタイムラインを再読み込みしています...
        </div>
      )}

      {!ready && !revokedNotice && !audienceRefreshMask && (
        <div className="flex items-center justify-center py-6 text-xs text-slate-500">
          <Loader2 className="mr-2 h-4 w-4 animate-spin" />
          読み込み中...
        </div>
      )}

      <div
        ref={hostRef}
        hidden={audienceRefreshMask}
        aria-hidden={audienceRefreshMask || undefined}
      />
    </div>
  );
}
