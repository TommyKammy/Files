import type { Scope } from '@timelinekit/core';
import type { CommentingTimelineProvider } from '@timelinekit/core/controller';
import {
  deleteComment,
  updateComment,
  validateTimelineCommentBody,
} from './files-api/comments-activity';
import { ApiClientError } from './files-api/core';

export interface CommentEditConflictState {
  entryId: string;
  reloading: boolean;
  attemptedVersion: number;
  latestVersion: number | null;
  latestBody: string | null;
  serverReportedVersion: number | null;
  loadError: string | null;
  conflictReason?: 'version_conflict' | 'version_required';
  continuationCursor?: string | null;
}

export function classifyCommentVersionConflictReason(
  err: unknown
): 'version_conflict' | 'version_required' | null {
  if (!(err instanceof ApiClientError)) return null;
  const code = err.code?.toUpperCase();
  if (err.status === 409 && code === 'VERSION_CONFLICT') {
    return 'version_conflict';
  }
  if (err.status === 400 && code === 'EXPECTED_VERSION_REQUIRED') {
    return 'version_required';
  }
  return null;
}

export type LatestTimelineCommentInspection =
  | { kind: 'found_visible'; version: number; body: string }
  | { kind: 'found_deleted' }
  | { kind: 'audience_revoked' }
  | { kind: 'not_found_complete' }
  | { kind: 'not_found_truncated'; nextCursor?: string }
  | { kind: 'view_changed_retry_needed' }
  | { kind: 'cursor_expired_retry_needed' };

export function isCommentVersionConflictError(err: unknown): boolean {
  return classifyCommentVersionConflictReason(err) !== null;
}

export function extractServerCurrentVersion(err: unknown): number | null {
  if (!(err instanceof ApiClientError)) return null;
  const current = err.details?.currentVersion;
  if (typeof current === 'number' && Number.isInteger(current) && current >= 1) {
    return current;
  }
  return null;
}

export function formatCommentDeleteConflictMessage(): string {
  return '他の操作によりコメントが更新されたため、最新のコメントを再読み込みしました。内容を確認してから再度削除してください。';
}

export function formatCommentDeleteConflictWhileEditingMessage(): string {
  return '他の操作によりコメントが更新されました。編集中の内容を保存またはキャンセルした後にタイムラインを再読み込みしてから削除してください。';
}

export function formatCommentDeleteConflictReloadFailedMessage(): string {
  return '他の操作によりコメントが更新されましたが、最新版の再読み込みに失敗しました。再読み込みボタンから確認してください。';
}

export function formatCommentAlreadyDeletedMessage(): string {
  return 'このコメントは他の操作によりすでに削除されています。';
}

export function isTimelineAuthOrViewError(err: unknown): boolean {
  if (!err || typeof err !== 'object' || !('code' in err)) return false;
  const code = (err as { code?: unknown }).code;
  return (
    code === 'ACCESS_DENIED' ||
    code === 'SESSION_EXPIRED' ||
    code === 'VIEW_CHANGED'
  );
}

export function isCursorExpiredError(err: unknown): boolean {
  return Boolean(
    err &&
      typeof err === 'object' &&
      'code' in err &&
      (err as { code?: unknown }).code === 'CURSOR_EXPIRED'
  );
}

function isViewChangedError(err: unknown): boolean {
  return Boolean(
    err &&
      typeof err === 'object' &&
      'code' in err &&
      (err as { code?: unknown }).code === 'VIEW_CHANGED'
  );
}

function extractEntryBodyText(content: unknown): string {
  const body =
    content && typeof content === 'object' && 'body' in content
      ? (content as { body?: unknown }).body
      : undefined;
  if (!body || typeof body !== 'object') return '';
  if (
    'format' in body &&
    body.format === 'plain' &&
    'text' in body &&
    typeof body.text === 'string'
  ) {
    return body.text;
  }
  if ('plainText' in body && typeof body.plainText === 'string') {
    return body.plainText;
  }
  return '';
}

export async function fetchLatestTimelineCommentForConflict(input: {
  provider: Pick<CommentingTimelineProvider, 'list'>;
  scope: Scope;
  entryId: string;
  signal?: AbortSignal;
  maxPages?: number;
  pageLimit?: number;
  startCursor?: string;
  expectedAudience?: 'internal' | 'participants';
  onCursorReset?: () => void;
  onPageCapabilities?: (
    capabilities: { commentAudiences?: readonly string[] } | undefined
  ) => void;
}): Promise<LatestTimelineCommentInspection> {
  const maxPages = Math.max(1, input.maxPages ?? 20);
  const pageLimit = input.pageLimit ?? 50;
  let cursor: string | undefined = input.startCursor;
  let cursorResetRetries = 0;

  for (let pageIdx = 0; pageIdx < maxPages; pageIdx += 1) {
    const signal = input.signal ?? new AbortController().signal;
    let page: Awaited<ReturnType<CommentingTimelineProvider['list']>>;
    try {
      page = await input.provider.list({
        scope: input.scope,
        limit: pageLimit,
        filter: { eventTypes: ['comment.created'] },
        ...(cursor ? { cursor } : {}),
        signal,
      });
    } catch (err) {
      if (
        cursor !== undefined &&
        (isViewChangedError(err) || isCursorExpiredError(err))
      ) {
        if (cursorResetRetries < 1) {
          cursorResetRetries += 1;
          cursor = undefined;
          pageIdx = -1;
          input.onCursorReset?.();
          continue;
        }
        return isCursorExpiredError(err)
          ? { kind: 'cursor_expired_retry_needed' }
          : { kind: 'view_changed_retry_needed' };
      }
      throw err;
    }

    input.onPageCapabilities?.(page.capabilities);
    if (
      input.expectedAudience !== undefined &&
      Array.isArray(page.capabilities?.commentAudiences) &&
      !page.capabilities.commentAudiences.includes(input.expectedAudience)
    ) {
      return { kind: 'audience_revoked' };
    }

    const match = page.entries.find((entry) => entry.id === input.entryId);
    if (match) {
      if (match.contentState === 'visible') {
        const content =
          'content' in match ? (match as { content?: unknown }).content : undefined;
        return {
          kind: 'found_visible',
          version: match.projectionVersion,
          body: extractEntryBodyText(content),
        };
      }
      return { kind: 'found_deleted' };
    }

    if (!page.nextCursor) {
      return { kind: 'not_found_complete' };
    }
    cursor = page.nextCursor;
  }

  return {
    kind: 'not_found_truncated',
    ...(cursor ? { nextCursor: cursor } : {}),
  };
}

export function resolveCommentEditConflictInspection(input: {
  conflict: CommentEditConflictState;
  inspection: LatestTimelineCommentInspection;
}):
  | { kind: 'deleted'; message: string }
  | { kind: 'audience_revoked'; message: string }
  | { kind: 'resolved'; conflict: CommentEditConflictState }
  | { kind: 'retry_needed'; conflict: CommentEditConflictState } {
  const { conflict, inspection } = input;
  if (inspection.kind === 'audience_revoked') {
    return {
      kind: 'audience_revoked',
      message:
        '閲覧権限が変更されたため、このコメントの編集を終了しタイムラインを再読み込みしました。',
    };
  }
  if (
    inspection.kind === 'found_deleted' ||
    inspection.kind === 'not_found_complete'
  ) {
    return {
      kind: 'deleted',
      message: 'このコメントは他の操作により削除されたため、編集を終了しました。',
    };
  }
  if (inspection.kind === 'cursor_expired_retry_needed') {
    return {
      kind: 'retry_needed',
      conflict: {
        ...conflict,
        entryId: conflict.entryId,
        reloading: false,
        latestVersion: null,
        latestBody: null,
        continuationCursor: null,
        loadError:
          '表示位置の有効期限が切れたため探索をリセットしました。「再読込」を押して先頭から再度確認してください。',
      },
    };
  }
  if (inspection.kind === 'view_changed_retry_needed') {
    return {
      kind: 'retry_needed',
      conflict: {
        ...conflict,
        entryId: conflict.entryId,
        reloading: false,
        latestVersion: null,
        latestBody: null,
        ...(conflict.continuationCursor !== undefined
          ? { continuationCursor: null }
          : {}),
        loadError:
          'タイムラインが更新されたため取得を中断しました。「再読込」を押して再度確認してください。',
      },
    };
  }
  if (inspection.kind === 'not_found_truncated') {
    return {
      kind: 'retry_needed',
      conflict: {
        ...conflict,
        entryId: conflict.entryId,
        reloading: false,
        latestVersion: null,
        latestBody: null,
        continuationCursor: inspection.nextCursor ?? null,
        loadError: inspection.nextCursor
          ? 'コメント件数が多いため自動取得を中断しました。「さらに探索」を押して続きを確認してください。'
          : 'コメント件数が多いため最新版を自動取得できませんでした。タイムラインを再読み込みして確認してください。',
      },
    };
  }
  const isStale =
    conflict.serverReportedVersion !== null
      ? inspection.version < conflict.serverReportedVersion
      : conflict.conflictReason === 'version_required'
        ? false
        : inspection.version <= conflict.attemptedVersion;
  if (isStale) {
    return {
      kind: 'retry_needed',
      conflict: {
        ...conflict,
        entryId: conflict.entryId,
        reloading: false,
        latestVersion: null,
        latestBody: null,
        ...(conflict.continuationCursor !== undefined
          ? { continuationCursor: null }
          : {}),
        loadError:
          '最新版がまだ反映されていません。「再読込」を押して再度確認してください。',
      },
    };
  }
  return {
    kind: 'resolved',
    conflict: {
      entryId: conflict.entryId,
      reloading: false,
      attemptedVersion: conflict.attemptedVersion,
      latestVersion: inspection.version,
      latestBody: inspection.body,
      serverReportedVersion: conflict.serverReportedVersion,
      loadError: null,
      ...(conflict.continuationCursor !== undefined
        ? { continuationCursor: null }
        : {}),
      ...(conflict.conflictReason !== undefined
        ? { conflictReason: conflict.conflictReason }
        : {}),
    },
  };
}

export async function runTimelineCommentEditSave(input: {
  editingEntry: { id: string; body: string; projectionVersion: number };
  editConflict: CommentEditConflictState | null;
  overrideVersion?: number;
  updateCommentFn?: typeof updateComment;
  inspectConflictFn: (
    entryId: string,
    attemptedVersion: number,
    serverReportedVersion: number | null,
    reason?: 'version_conflict' | 'version_required'
  ) => Promise<void> | void;
  isStillCurrent: () => boolean;
  isHostStillCurrent?: () => boolean;
  onSuccess: () => void;
  onAuthOrViewRevoked?: (message: string) => void;
  onAuthOrNotFound: (message: string) => void;
  onError: (message: string) => void;
  onRefresh: () => void;
}): Promise<'saved' | 'conflict' | 'auth_cleared' | 'error' | 'ignored' | 'stale'> {
  if (input.overrideVersion === undefined && input.editConflict !== null) {
    return 'ignored';
  }
  if (
    input.overrideVersion !== undefined &&
    input.editConflict !== null &&
    input.editConflict.entryId !== input.editingEntry.id
  ) {
    return 'ignored';
  }
  const check = validateTimelineCommentBody(input.editingEntry.body);
  if (!check.valid) {
    input.onError(check.error);
    return 'ignored';
  }
  const updateCommentFn = input.updateCommentFn ?? updateComment;
  const targetVersion = input.overrideVersion ?? input.editingEntry.projectionVersion;
  try {
    await updateCommentFn(input.editingEntry.id, check.body, targetVersion);
    if (!input.isStillCurrent()) return 'stale';
    input.onSuccess();
    input.onRefresh();
    return 'saved';
  } catch (err) {
    const isRevokedOrParentGone =
      err instanceof ApiClientError &&
      (err.status === 401 ||
        err.status === 403 ||
        (err.status === 404 && err.code?.toUpperCase() === 'ITEM_NOT_FOUND'));
    if (isRevokedOrParentGone) {
      const hostCurrent = input.isHostStillCurrent
        ? input.isHostStillCurrent()
        : input.isStillCurrent();
      if (!hostCurrent) return 'stale';
      const msg =
        err instanceof Error ? err.message : 'コメントの更新に失敗しました。';
      if (input.onAuthOrViewRevoked) {
        input.onAuthOrViewRevoked(msg);
      } else {
        input.onAuthOrNotFound(msg);
        input.onRefresh();
      }
      return 'auth_cleared';
    }
    if (!input.isStillCurrent()) return 'stale';
    const conflictReason = classifyCommentVersionConflictReason(err);
    if (conflictReason !== null) {
      // Never call onRefresh() here: TimelineKit's accessVersion recovery would wipe the draft.
      await input.inspectConflictFn(
        input.editingEntry.id,
        targetVersion,
        extractServerCurrentVersion(err),
        conflictReason
      );
      return 'conflict';
    }
    if (err instanceof ApiClientError && err.status === 404) {
      input.onAuthOrNotFound(
        err instanceof Error ? err.message : 'コメントの更新に失敗しました。'
      );
      input.onRefresh();
      return 'auth_cleared';
    }
    input.onError(
      err instanceof Error ? err.message : 'コメントの更新に失敗しました。'
    );
    return 'error';
  }
}

export interface PerEntryAsyncTracker {
  start: (entryId: string) => { seq: number; controller: AbortController };
  tryStart: (entryId: string) => { seq: number; controller: AbortController } | null;
  isCurrent: (entryId: string, seq: number, controller: AbortController) => boolean;
  finish: (entryId: string, seq: number) => void;
  finishBatchEntry: (
    entryId: string,
    seq: number,
    outcome: { requestRefresh: boolean; notice?: string | null }
  ) => { completed: boolean; shouldRefresh: boolean; combinedNotice: string | null };
  finishAndConsumeRefresh: (
    entryId: string,
    seq: number,
    requestRefresh: boolean
  ) => boolean;
  requeueRefresh: (notice?: string | null) => void;
  activeCount: () => number;
  abortAll: () => void;
}

export function createPerEntryAsyncTracker(): PerEntryAsyncTracker {
  let nextSeq = 0;
  let pendingRefresh = false;
  const pendingNotices: string[] = [];
  const active = new Map<string, { seq: number; controller: AbortController }>();
  const allocate = (entryId: string) => {
    nextSeq += 1;
    const seq = nextSeq;
    const controller = new AbortController();
    active.set(entryId, { seq, controller });
    return { seq, controller };
  };
  const finishBatchEntry = (
    entryId: string,
    seq: number,
    outcome: { requestRefresh: boolean; notice?: string | null }
  ) => {
    if (active.get(entryId)?.seq !== seq) {
      return { completed: false, shouldRefresh: false, combinedNotice: null };
    }
    active.delete(entryId);
    if (outcome.requestRefresh) {
      pendingRefresh = true;
    }
    if (outcome.notice && !pendingNotices.includes(outcome.notice)) {
      pendingNotices.push(outcome.notice);
    }
    if (active.size > 0) {
      return { completed: true, shouldRefresh: false, combinedNotice: null };
    }
    const shouldRefresh = pendingRefresh;
    pendingRefresh = false;
    const combinedNotice =
      pendingNotices.length > 0 ? pendingNotices.join(' / ') : null;
    pendingNotices.length = 0;
    return { completed: true, shouldRefresh, combinedNotice };
  };
  return {
    start: (entryId: string) => {
      const prev = active.get(entryId);
      if (prev) {
        prev.controller.abort();
      }
      return allocate(entryId);
    },
    tryStart: (entryId: string) => {
      if (active.has(entryId)) {
        return null;
      }
      return allocate(entryId);
    },
    isCurrent: (entryId: string, seq: number, controller: AbortController) => {
      const current = active.get(entryId);
      return !controller.signal.aborted && current?.seq === seq;
    },
    finish: (entryId: string, seq: number) => {
      if (active.get(entryId)?.seq === seq) {
        active.delete(entryId);
      }
    },
    finishBatchEntry,
    finishAndConsumeRefresh: (
      entryId: string,
      seq: number,
      requestRefresh: boolean
    ) => finishBatchEntry(entryId, seq, { requestRefresh }).shouldRefresh,
    requeueRefresh: (notice?: string | null) => {
      pendingRefresh = true;
      if (notice && !pendingNotices.includes(notice)) {
        pendingNotices.push(notice);
      }
    },
    activeCount: () => active.size,
    abortAll: () => {
      pendingRefresh = false;
      pendingNotices.length = 0;
      for (const entry of active.values()) {
        entry.controller.abort();
      }
      active.clear();
    },
  };
}

export async function runTrackedTimelineCommentDelete(input: {
  tracker: PerEntryAsyncTracker;
  entryId: string;
  projectionVersion: number;
  getHostGen: () => number;
  deleteCommentFn?: typeof deleteComment;
  inspectLatestFn: (signal: AbortSignal) => Promise<LatestTimelineCommentInspection>;
  getActiveEditingEntryId: () => string | null;
  onStart?: () => void;
  onClearEditingIfMatch: (
    entryId: string,
    reason?: 'deleted' | 'audience_revoked'
  ) => void;
  onSetActionError: (message: string | null) => void;
  onSetPendingDeleteNotice: (message: string | null) => void;
  onDeferRefreshUntilEditEnds: (notice: string | null) => void;
  onRecordNoticeWhileEditing?: (notice: string) => void;
  onAuthOrViewRevoked: () => void;
  onVersionConflict?: (entryId: string) => void;
  onCoalescedRefresh: () => void;
  shouldForceImmediateRefresh?: () => boolean;
}): Promise<
  | 'deleted'
  | 'conflict_refresh_queued'
  | 'conflict_notice_only'
  | 'conflict_reload_failed'
  | 'auth_cleared'
  | 'not_found'
  | 'error'
  | 'stale'
  | 'in_flight_ignored'
> {
  const started = input.tracker.tryStart(input.entryId);
  if (!started) {
    return 'in_flight_ignored';
  }
  const { seq, controller } = started;
  const startHostGen = input.getHostGen();
  if (input.tracker.activeCount() === 1) {
    input.onStart?.();
  }
  let needsRefresh = false;
  let entryNotice: string | null = null;
  try {
    const outcome = await runTimelineCommentDeleteWithConflict({
      entryId: input.entryId,
      projectionVersion: input.projectionVersion,
      deleteCommentFn: input.deleteCommentFn ?? deleteComment,
      inspectLatestFn: () => input.inspectLatestFn(controller.signal),
      isStillCurrent: () =>
        input.getHostGen() === startHostGen &&
        input.tracker.isCurrent(input.entryId, seq, controller),
      getActiveEditingEntryId: input.getActiveEditingEntryId,
      onDeleted: () => {
        input.onClearEditingIfMatch(input.entryId, 'deleted');
        needsRefresh = true;
      },
      onLoadingNotice: (msg) => {
        input.onSetActionError(msg);
      },
      onQueueRefreshWithNotice: (msg) => {
        input.onVersionConflict?.(input.entryId);
        entryNotice = msg;
        needsRefresh = true;
      },
      onNoticeWithoutRefresh: (msg) => {
        input.onVersionConflict?.(input.entryId);
        entryNotice = msg;
        needsRefresh = true;
      },
      onAuthOrViewRevoked: () => {
        input.onAuthOrViewRevoked();
      },
      onAudienceRevoked: (msg) => {
        input.onClearEditingIfMatch(input.entryId, 'audience_revoked');
        entryNotice = msg;
        needsRefresh = true;
      },
      onNotFound: (msg) => {
        input.onClearEditingIfMatch(input.entryId, 'deleted');
        entryNotice = msg;
        needsRefresh = true;
      },
      onAuthOrNotFound: (msg) => {
        input.onClearEditingIfMatch(input.entryId, 'deleted');
        entryNotice = msg;
        needsRefresh = true;
      },
      onError: (msg) => {
        entryNotice = msg;
      },
    });
    if (outcome === 'conflict_reload_failed') {
      input.onVersionConflict?.(input.entryId);
    }
    return outcome;
  } finally {
    const batch = input.tracker.finishBatchEntry(input.entryId, seq, {
      requestRefresh: needsRefresh,
      notice: entryNotice,
    });
    if (batch.completed && input.getHostGen() === startHostGen) {
      const forceRefresh = Boolean(input.shouldForceImmediateRefresh?.());
      if (input.tracker.activeCount() > 0) {
        if (entryNotice !== null) {
          input.onSetActionError(entryNotice);
        }
      } else if (
        batch.shouldRefresh &&
        !forceRefresh &&
        input.getActiveEditingEntryId() !== null
      ) {
        input.onDeferRefreshUntilEditEnds(batch.combinedNotice);
      } else if (batch.shouldRefresh) {
        if (batch.combinedNotice !== null) {
          input.onSetPendingDeleteNotice(batch.combinedNotice);
        }
        input.onCoalescedRefresh();
      } else {
        if (batch.combinedNotice !== null) {
          if (input.getActiveEditingEntryId() !== null) {
            input.onRecordNoticeWhileEditing?.(batch.combinedNotice);
          }
          input.onSetActionError(batch.combinedNotice);
        }
      }
    }
  }
}

export function applyTimelineControllerStateChange(input: {
  state: {
    phase: string;
    generations: { access: number; session: number };
    error?: { code?: string } | null;
    entries: ReadonlyArray<{ id: string; contentState: string }>;
  };
  lastAccessGen: number | null;
  lastSessionGen: number | null;
  hasActiveDeletes: () => boolean;
  hasPendingDeleteNotice: () => boolean;
  hasEditConflict: () => boolean;
  getEditingEntryId: () => string | null;
  invalidateHostMutations: (options?: {
    preserveDeleteNotice?: boolean;
    preserveActiveDeletes?: boolean;
  }) => void;
  onSessionInvalidated?: () => void;
  consumePendingDeleteNotice: () => string | null;
  onSetActionError: (message: string | null) => void;
}): { lastAccessGen: number; lastSessionGen: number } {
  const { state, lastAccessGen, lastSessionGen } = input;
  const sessionChanged =
    lastSessionGen !== null && state.generations.session !== lastSessionGen;
  const generationChanged =
    (lastAccessGen !== null && state.generations.access !== lastAccessGen) ||
    sessionChanged;
  if (sessionChanged || state.phase === 'destroyed') {
    input.onSessionInvalidated?.();
  }
  if (generationChanged) {
    const isAccessOnlySameViewer =
      lastSessionGen !== null &&
      state.generations.session === lastSessionGen &&
      state.phase !== 'error' &&
      state.phase !== 'destroyed';
    const preserveActiveDeletes =
      isAccessOnlySameViewer && input.hasActiveDeletes();
    const preserveDeleteNotice =
      isAccessOnlySameViewer &&
      (input.hasPendingDeleteNotice() || preserveActiveDeletes);
    input.invalidateHostMutations({
      preserveActiveDeletes,
      preserveDeleteNotice,
    });
  }

  if (
    state.phase === 'destroyed' ||
    (state.phase === 'error' &&
      (state.error?.code === 'ACCESS_DENIED' ||
        state.error?.code === 'SESSION_EXPIRED' ||
        state.error?.code === 'VIEW_CHANGED'))
  ) {
    input.invalidateHostMutations();
  } else if (state.phase === 'error') {
    if (input.hasPendingDeleteNotice()) {
      input.consumePendingDeleteNotice();
      input.onSetActionError(formatCommentDeleteConflictReloadFailedMessage());
    }
  } else if (state.phase === 'ready') {
    if (!input.hasActiveDeletes() && input.hasPendingDeleteNotice()) {
      const notice = input.consumePendingDeleteNotice();
      if (notice !== null) {
        input.onSetActionError(notice);
      }
    }
    const editingId = input.getEditingEntryId();
    if (!input.hasEditConflict() && editingId) {
      const stillVisible = state.entries.some(
        (entry) => entry.id === editingId && entry.contentState === 'visible'
      );
      if (!stillVisible) {
        const keepDeletes = input.hasActiveDeletes();
        input.invalidateHostMutations({
          preserveActiveDeletes: keepDeletes,
          preserveDeleteNotice: keepDeletes || input.hasPendingDeleteNotice(),
        });
      }
    }
  }

  return {
    lastAccessGen: state.generations.access,
    lastSessionGen: state.generations.session,
  };
}

export function handleTimelineSubmissionDetached(
  info: { reason: string },
  deps: {
    hasActiveDeletes: () => boolean;
    hasPendingDeleteNotice?: () => boolean;
    onSessionInvalidated?: () => void;
    invalidateHostMutations: (options?: {
      preserveActiveDeletes?: boolean;
      preserveDeleteNotice?: boolean;
    }) => void;
  }
): void {
  if (info.reason === 'context-change' || info.reason === 'destroy') {
    deps.onSessionInvalidated?.();
  }
  if (
    info.reason === 'access' &&
    (deps.hasActiveDeletes() || Boolean(deps.hasPendingDeleteNotice?.()))
  ) {
    deps.invalidateHostMutations({
      preserveActiveDeletes: deps.hasActiveDeletes(),
      preserveDeleteNotice: true,
    });
    return;
  }
  deps.invalidateHostMutations();
}

export async function runTimelineCommentDeleteWithConflict(input: {
  entryId: string;
  projectionVersion: number;
  deleteCommentFn?: typeof deleteComment;
  inspectLatestFn: () => Promise<LatestTimelineCommentInspection>;
  isStillCurrent: () => boolean;
  getActiveEditingEntryId: () => string | null;
  onDeleted: () => void;
  onLoadingNotice: (message: string) => void;
  onQueueRefreshWithNotice: (message: string) => void;
  onNoticeWithoutRefresh: (message: string) => void;
  onAuthOrViewRevoked: () => void;
  onAudienceRevoked?: (message: string) => void;
  onNotFound?: (message: string) => void;
  onAuthOrNotFound: (message: string) => void;
  onError: (message: string) => void;
}): Promise<
  | 'deleted'
  | 'conflict_refresh_queued'
  | 'conflict_notice_only'
  | 'conflict_reload_failed'
  | 'auth_cleared'
  | 'not_found'
  | 'error'
  | 'stale'
> {
  const deleteCommentFn = input.deleteCommentFn ?? deleteComment;
  try {
    await deleteCommentFn(input.entryId, input.projectionVersion);
    if (!input.isStillCurrent()) return 'stale';
    input.onDeleted();
    return 'deleted';
  } catch (err) {
    if (!input.isStillCurrent()) return 'stale';
    if (isCommentVersionConflictError(err)) {
      input.onLoadingNotice(
        '他の操作によりコメントが更新されました。最新のコメントを再読み込みしています...'
      );
      try {
        const inspection = await input.inspectLatestFn();
        if (!input.isStillCurrent()) return 'stale';
        if (inspection.kind === 'audience_revoked') {
          const msg =
            '閲覧権限が変更されたため、タイムラインを再読み込みしました。';
          if (input.onAudienceRevoked) {
            input.onAudienceRevoked(msg);
          } else if (input.onNotFound) {
            input.onNotFound(msg);
          } else {
            input.onAuthOrNotFound(msg);
          }
          return 'not_found';
        }
        const alreadyDeleted =
          inspection.kind === 'found_deleted' ||
          inspection.kind === 'not_found_complete';
        const activeEditingId = input.getActiveEditingEntryId();
        if (alreadyDeleted) {
          const msg = formatCommentAlreadyDeletedMessage();
          if (input.onNotFound) {
            input.onNotFound(msg);
          } else {
            input.onAuthOrNotFound(msg);
          }
          return 'not_found';
        }
        if (activeEditingId !== null) {
          input.onNoticeWithoutRefresh(
            formatCommentDeleteConflictWhileEditingMessage()
          );
          return 'conflict_notice_only';
        }
        const nextNotice = alreadyDeleted
          ? formatCommentAlreadyDeletedMessage()
          : inspection.kind === 'not_found_truncated' ||
              inspection.kind === 'view_changed_retry_needed' ||
              inspection.kind === 'cursor_expired_retry_needed'
            ? '他の操作によりコメントが更新されました。最新状態を確認するためタイムラインを再読み込みしました。'
            : formatCommentDeleteConflictMessage();
        input.onQueueRefreshWithNotice(nextNotice);
        return 'conflict_refresh_queued';
      } catch (inspectErr) {
        if (!input.isStillCurrent()) return 'stale';
        if (isTimelineAuthOrViewError(inspectErr)) {
          input.onAuthOrViewRevoked();
          return 'auth_cleared';
        }
        input.onError(formatCommentDeleteConflictReloadFailedMessage());
        return 'conflict_reload_failed';
      }
    }
    if (
      err instanceof ApiClientError &&
      (err.status === 401 ||
        err.status === 403 ||
        (err.status === 404 && err.code?.toUpperCase() === 'ITEM_NOT_FOUND'))
    ) {
      input.onAuthOrViewRevoked();
      return 'auth_cleared';
    }
    if (err instanceof ApiClientError && err.status === 404) {
      const msg =
        err instanceof Error ? err.message : 'コメントの削除に失敗しました。';
      if (input.onNotFound) {
        input.onNotFound(msg);
      } else {
        input.onAuthOrNotFound(msg);
      }
      return 'not_found';
    }
    input.onError(
      err instanceof Error ? err.message : 'コメントの削除に失敗しました。'
    );
    return 'error';
  }
}
