import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import type * as TimelineControllerMod from '@timelinekit/core/controller';
import {
  createItemComment,
  deleteComment,
  listItemActivity,
  listItemComments,
  MAX_COMMENT_LENGTH,
  MAX_TIMELINE_COMMENT_BYTES,
  parseMentionSegments,
  updateComment,
  validateCommentBody,
  validateTimelineCommentBody,
} from '@/lib/files-api/comments-activity';
import { ApiClientError } from '@/lib/files-api/core';
import { mapTimelineHttpFailureToProviderError } from '@/lib/files-api/timeline-provider-errors';
import {
  applyTimelineControllerStateChange,
  createPerEntryAsyncTracker,
  extractServerCurrentVersion,
  fetchLatestTimelineCommentForConflict,
  formatCommentAlreadyDeletedMessage,
  formatCommentDeleteConflictMessage,
  formatCommentDeleteConflictReloadFailedMessage,
  handleTimelineSubmissionDetached,
  isCommentVersionConflictError,
  isTimelineAuthOrViewError,
  resolveCommentEditConflictInspection,
  runTimelineCommentDeleteWithConflict,
  runTimelineCommentEditSave,
  runTrackedTimelineCommentDelete,
} from '@/lib/timeline-comment-conflict';

test('parseMentionSegments splits @mentions safely without HTML injection', () => {
  assert.deepEqual(parseMentionSegments(''), []);
  assert.deepEqual(parseMentionSegments('Plain text only'), [
    { text: 'Plain text only', isMention: false },
  ]);

  assert.deepEqual(
    parseMentionSegments('@alice 確認お願いします @bob@example.com です'),
    [
      { text: '@alice', isMention: true },
      { text: ' 確認お願いします ', isMention: false },
      { text: '@bob@example.com', isMention: true },
      { text: ' です', isMention: false },
    ]
  );

  // Email address mid-word should not be treated as a @mention
  assert.deepEqual(parseMentionSegments('contact foo@bar.com please'), [
    { text: 'contact foo@bar.com please', isMention: false },
  ]);

  // Script tags remain plain text segments
  assert.deepEqual(parseMentionSegments('<script>alert(1)</script> @alice'), [
    { text: '<script>alert(1)</script> ', isMention: false },
    { text: '@alice', isMention: true },
  ]);
});

test('validateCommentBody trims and enforces 1..2000 character bounds', () => {
  assert.equal(validateCommentBody('   ').valid, false);
  assert.equal(validateCommentBody('').valid, false);
  assert.equal(validateCommentBody('a'.repeat(MAX_COMMENT_LENGTH + 1)).valid, false);

  const ok = validateCommentBody('  こんにちは @alice  ');
  assert.deepEqual(ok, { valid: true, body: 'こんにちは @alice' });
});

test('validateTimelineCommentBody aligns edit limits with 8192 UTF-8 byte creation limit', () => {
  assert.equal(validateTimelineCommentBody('   \n  ').valid, false);
  const okLongAscii = validateTimelineCommentBody('x'.repeat(2500));
  assert.deepEqual(okLongAscii, { valid: true, body: 'x'.repeat(2500) });

  // CRLF is normalized to LF without stripping surrounding spaces
  assert.deepEqual(validateTimelineCommentBody(' a\r\nb '), {
    valid: true,
    body: ' a\nb ',
  });

  // 2731 Japanese characters * 3 UTF-8 bytes = 8193 bytes > MAX_TIMELINE_COMMENT_BYTES (8192)
  assert.equal(
    validateTimelineCommentBody('あ'.repeat(2731)).valid,
    false
  );
  assert.equal(
    new TextEncoder().encode('x'.repeat(MAX_TIMELINE_COMMENT_BYTES)).length,
    MAX_TIMELINE_COMMENT_BYTES
  );
});

test('comments and activity API client functions call expected endpoints', async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string; body?: string }> = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = init?.method ?? 'GET';
    const body = typeof init?.body === 'string' ? init.body : undefined;
    calls.push({ url, method, body });
    return new Response(JSON.stringify({ ok: true, comments: [], activities: [] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    await listItemComments('file', 'f-1', { limit: 20, offset: 10 });
    await createItemComment('folder', 'fld-2', 'Hello @alice');
    await updateComment('c-1', 'Updated', 3);
    await deleteComment('c-1', 4);
    await listItemActivity('file', 'f-1');

    assert.equal(calls.length, 5);
    assert.deepEqual(calls[0], {
      url: '/api/items/file/f-1/comments?limit=20&offset=10',
      method: 'GET',
      body: undefined,
    });
    assert.deepEqual(calls[1], {
      url: '/api/items/folder/fld-2/comments',
      method: 'POST',
      body: JSON.stringify({ body: 'Hello @alice' }),
    });
    assert.deepEqual(calls[2], {
      url: '/api/comments/c-1',
      method: 'PATCH',
      body: JSON.stringify({ body: 'Updated', expectedVersion: 3 }),
    });
    assert.deepEqual(calls[3], {
      url: '/api/comments/c-1?expectedVersion=4',
      method: 'DELETE',
      body: undefined,
    });
    assert.deepEqual(calls[4], {
      url: '/api/items/file/f-1/activity',
      method: 'GET',
      body: undefined,
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('mapTimelineHttpFailureToProviderError distinguishes VIEW_CHANGED from CURSOR_EXPIRED and ACCESS_DENIED', () => {
  assert.equal(
    mapTimelineHttpFailureToProviderError(409, 'VIEW_CHANGED', 'Access version changed').code,
    'VIEW_CHANGED'
  );
  assert.equal(
    mapTimelineHttpFailureToProviderError(409, 'CURSOR_EXPIRED', 'Cursor expired').code,
    'CURSOR_EXPIRED'
  );
  assert.equal(
    mapTimelineHttpFailureToProviderError(409, undefined, 'Fallback').code,
    'CURSOR_EXPIRED'
  );
  assert.equal(
    mapTimelineHttpFailureToProviderError(409, 'IDEMPOTENCY_CONFLICT', 'Conflict').code,
    'IDEMPOTENCY_CONFLICT'
  );
  assert.equal(
    mapTimelineHttpFailureToProviderError(403, undefined, 'Denied').code,
    'ACCESS_DENIED'
  );
});

test('comment 409 VERSION_CONFLICT helpers paginate, preserve off-page drafts, and isolate from TimelineController accessVersion recovery', async () => {
  const errWithVer = new ApiClientError(409, 'conflict', 'VERSION_CONFLICT', {
    currentVersion: 3,
  });
  assert.equal(isCommentVersionConflictError(errWithVer), true);
  assert.equal(
    isCommentVersionConflictError(new ApiClientError(409, 'other', 'VIEW_CHANGED')),
    false
  );
  assert.equal(isCommentVersionConflictError(new Error('boom')), false);
  assert.equal(extractServerCurrentVersion(errWithVer), 3);
  assert.equal(
    extractServerCurrentVersion(
      new ApiClientError(409, 'bad', 'VERSION_CONFLICT', { currentVersion: 0 })
    ),
    null
  );
  assert.equal(
    extractServerCurrentVersion(
      new ApiClientError(409, 'bad', 'VERSION_CONFLICT', { currentVersion: 1.5 })
    ),
    null
  );
  assert.match(formatCommentDeleteConflictMessage(), /再読み込みしました/);
  assert.match(formatCommentDeleteConflictReloadFailedMessage(), /再読み込みに失敗/);
  assert.match(formatCommentAlreadyDeletedMessage(), /削除されています/);
  assert.equal(isTimelineAuthOrViewError({ code: 'ACCESS_DENIED' }), true);
  assert.equal(isTimelineAuthOrViewError({ code: 'SESSION_EXPIRED' }), true);
  assert.equal(isTimelineAuthOrViewError({ code: 'VIEW_CHANGED' }), true);
  assert.equal(isTimelineAuthOrViewError({ code: 'UNAVAILABLE' }), false);

  const scope = {
    tenantId: 'ten-1',
    subject: { type: 'file' as const, id: 'file-1' },
  };
  let accessVersion = 'av-1';
  let page2CommentVersion = 1;
  let page2CommentBody = 'v1 body';

  let viewSeq = 0;
  const makeEntry = (id: string, version: number, text: string, contentState: 'visible' | 'deleted' = 'visible') =>
    contentState === 'deleted'
      ? {
          schemaVersion: 1 as const,
          id,
          scope,
          projectionVersion: version,
          family: 'comment' as const,
          eventType: 'comment.created' as const,
          recordedAt: '2026-12-28T07:00:00.000Z',
          audience: 'internal' as const,
          actor: { kind: 'user' as const, id: 'u1', label: 'User 1' },
          summary: 'Comment',
          source: { name: 'files' },
          contentState: 'deleted' as const,
        }
      : {
          schemaVersion: 1 as const,
          id,
          scope,
          projectionVersion: version,
          family: 'comment' as const,
          eventType: 'comment.created' as const,
          recordedAt: '2026-12-28T07:00:00.000Z',
          audience: 'internal' as const,
          actor: { kind: 'user' as const, id: 'u1', label: 'User 1' },
          summary: 'Comment',
          source: { name: 'files' },
          contentState: 'visible' as const,
          content: {
            kind: 'comment' as const,
            body: { format: 'plain' as const, text },
          },
        };

  const provider = {
    list: async (req: { cursor?: string }) => {
      if (!req.cursor) {
        viewSeq += 1;
        return {
          viewId: `view-${viewSeq}`,
          accessVersion,
          scope,
          entries: [makeEntry('c-page1', 1, 'page 1')],
          nextCursor: 'cursor-p2',
          capabilities: {
            commentAudiences: ['internal' as const],
            maxCommentBytes: 8192,
          },
        };
      }
      return {
        viewId: `view-${viewSeq}`,
        accessVersion,
        scope,
        entries: [makeEntry('c-page2', page2CommentVersion, page2CommentBody)],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['internal' as const],
          maxCommentBytes: 8192,
        },
      };
    },
  };

  // P1 #1 reproduction using real @timelinekit/core controller (ESM-only package loaded via native dynamic import):
  // Mount controller at av-1, bump accessVersion to av-2 on server edit, and verify
  // direct conflict inspection finds c-page2 v2 without bumping controller's access generation.
  const controllerEntryUrl = pathToFileURL(
    path.join(process.cwd(), 'node_modules/@timelinekit/core/dist/controller/index.js')
  ).href;
  const loadEsm = new Function('u', 'return import(u)') as (
    u: string
  ) => Promise<typeof TimelineControllerMod>;
  const { createTimelineController } = await loadEsm(controllerEntryUrl);
  const controller = createTimelineController({
    provider: provider as unknown as Parameters<typeof TimelineControllerMod.createTimelineController>[0]['provider'],
    context: { scope, viewerKey: 'u1' },
    createSubmissionId: () => 'sub-1',
    pageSize: 1,
  });
  try {
    await controller.refresh();
    assert.equal(controller.getState().phase, 'ready');
    const initialAccessGen = controller.getState().generations.access;

    accessVersion = 'av-2';
    page2CommentVersion = 2;
    page2CommentBody = 'v2 updated by bob';

    // P2 #6: Comment on page 2 is found via pagination (never falsely marked deleted).
    const inspection = await fetchLatestTimelineCommentForConflict({
      provider: provider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
      scope,
      entryId: 'c-page2',
      pageLimit: 1,
    });
    assert.deepEqual(inspection, {
      kind: 'found_visible',
      version: 2,
      body: 'v2 updated by bob',
    });
    // Controller's access generation stayed unchanged because we did not call controller.refresh().
    assert.equal(controller.getState().generations.access, initialAccessGen);

    const resolved = resolveCommentEditConflictInspection({
      conflict: {
        entryId: 'c-page2',
        reloading: true,
        attemptedVersion: 1,
        latestVersion: null,
        latestBody: null,
        serverReportedVersion: 2,
        loadError: null,
      },
      inspection,
    });
    assert.deepEqual(resolved, {
      kind: 'resolved',
      conflict: {
        entryId: 'c-page2',
        reloading: false,
        attemptedVersion: 1,
        latestVersion: 2,
        latestBody: 'v2 updated by bob',
        serverReportedVersion: 2,
        loadError: null,
      },
    });

    // Confirm calling controller.refresh() DOES bump generations.access (proving why direct fetch was required).
    await controller.refresh();
    assert.equal(controller.getState().generations.access, initialAccessGen + 1);
  } finally {
    controller.destroy();
  }

  // Truncated pagination returns retry_needed (never false-positive delete)
  const truncatedInspection = await fetchLatestTimelineCommentForConflict({
    provider: provider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
    scope,
    entryId: 'c-page2',
    maxPages: 1,
    pageLimit: 1,
  });
  assert.deepEqual(truncatedInspection, {
    kind: 'not_found_truncated',
    nextCursor: 'cursor-p2',
  });
  const truncatedResolved = resolveCommentEditConflictInspection({
    conflict: {
      entryId: 'c-page2',
      reloading: true,
      attemptedVersion: 1,
      latestVersion: null,
      latestBody: null,
      serverReportedVersion: 2,
      loadError: null,
    },
    inspection: truncatedInspection,
  });
  assert.equal(truncatedResolved.kind, 'retry_needed');
  assert.equal(truncatedResolved.conflict.continuationCursor, 'cursor-p2');

  // Consecutive 409 without serverReportedVersion requires version > attemptedVersion
  const staleNoServer = resolveCommentEditConflictInspection({
    conflict: {
      entryId: 'c-page2',
      reloading: true,
      attemptedVersion: 2,
      latestVersion: null,
      latestBody: null,
      serverReportedVersion: null,
      loadError: null,
    },
    inspection: { kind: 'found_visible', version: 2, body: 'still v2' },
  });
  assert.equal(staleNoServer.kind, 'retry_needed');

  const freshNoServer = resolveCommentEditConflictInspection({
    conflict: {
      entryId: 'c-page2',
      reloading: true,
      attemptedVersion: 2,
      latestVersion: null,
      latestBody: null,
      serverReportedVersion: null,
      loadError: null,
    },
    inspection: { kind: 'found_visible', version: 3, body: 'now v3' },
  });
  assert.equal(freshNoServer.kind, 'resolved');

  // Complete scan missing or tombstone returns deleted
  const deletedResult = resolveCommentEditConflictInspection({
    conflict: {
      entryId: 'c-page2',
      reloading: true,
      attemptedVersion: 1,
      latestVersion: null,
      latestBody: null,
      serverReportedVersion: null,
      loadError: null,
    },
    inspection: { kind: 'found_deleted' },
  });
  assert.equal(deletedResult.kind, 'deleted');
  const notFoundComplete = await fetchLatestTimelineCommentForConflict({
    provider: provider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
    scope,
    entryId: 'c-missing',
    pageLimit: 1,
  });
  assert.deepEqual(notFoundComplete, { kind: 'not_found_complete' });

  // R2-01 & R2-02: Real edit save & delete orchestrators (with deferred / failure simulation)
  let editRefreshCalls = 0;
  let inspectCalledWith: [string, number, number | null] | null = null;
  const editConflictOutcome = await runTimelineCommentEditSave({
    editingEntry: { id: 'c-A', body: 'draft A', projectionVersion: 1 },
    editConflict: null,
    updateCommentFn: async () => {
      throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT', { currentVersion: 2 });
    },
    inspectConflictFn: (id, attempted, serverVer) => {
      inspectCalledWith = [id, attempted, serverVer];
    },
    isStillCurrent: () => true,
    onSuccess: () => {
      throw new Error('must not succeed');
    },
    onAuthOrNotFound: () => {
      throw new Error('must not clear');
    },
    onError: () => {
      throw new Error('must not error');
    },
    onRefresh: () => {
      editRefreshCalls += 1;
    },
  });
  assert.equal(editConflictOutcome, 'conflict');
  assert.equal(editRefreshCalls, 0);
  assert.deepEqual(inspectCalledWith, ['c-A', 1, 2]);

  // R2-01: Conflict state for comment A MUST NOT allow overwriting comment B
  let updateCallsForB = 0;
  const crossEntryBlocked = await runTimelineCommentEditSave({
    editingEntry: { id: 'c-B', body: 'draft B', projectionVersion: 1 },
    editConflict: {
      entryId: 'c-A',
      reloading: false,
      attemptedVersion: 1,
      latestVersion: 2,
      latestBody: 'A v2',
      serverReportedVersion: 2,
      loadError: null,
    },
    overrideVersion: 2,
    updateCommentFn: async () => {
      updateCallsForB += 1;
      throw new Error('should never call updateComment');
    },
    inspectConflictFn: () => {},
    isStillCurrent: () => true,
    onSuccess: () => {},
    onAuthOrNotFound: () => {},
    onError: () => {},
    onRefresh: () => {},
  });
  assert.equal(crossEntryBlocked, 'ignored');
  assert.equal(updateCallsForB, 0);

  // R2-02(a): Single VIEW_CHANGED between page 1 and page 2 retries from page 1 cleanly;
  // second VIEW_CHANGED returns view_changed_retry_needed; page 1 ACCESS_DENIED propagates.
  let viewChangedOnce = false;
  const flakyPaginationProvider = {
    list: async (req: { cursor?: string }) => {
      if (!req.cursor) {
        return {
          viewId: 'v-1',
          accessVersion,
          scope,
          entries: [makeEntry('c-page1', 1, 'p1')],
          nextCursor: 'cursor-p2',
          capabilities: { commentAudiences: ['internal' as const], maxCommentBytes: 8192 },
        };
      }
      if (!viewChangedOnce) {
        viewChangedOnce = true;
        throw { code: 'VIEW_CHANGED', message: 'projection epoch bumped' };
      }
      return {
        viewId: 'v-1',
        accessVersion,
        scope,
        entries: [makeEntry('c-page2', 3, 'p2 after retry')],
        nextCursor: null,
        capabilities: { commentAudiences: ['internal' as const], maxCommentBytes: 8192 },
      };
    },
  };
  assert.deepEqual(
    await fetchLatestTimelineCommentForConflict({
      provider: flakyPaginationProvider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
      scope,
      entryId: 'c-page2',
      pageLimit: 1,
    }),
    { kind: 'found_visible', version: 3, body: 'p2 after retry' }
  );
  const alwaysViewChangedProvider = {
    list: async (req: { cursor?: string }) => {
      if (!req.cursor) {
        return {
          viewId: 'v-1',
          accessVersion,
          scope,
          entries: [makeEntry('c-page1', 1, 'p1')],
          nextCursor: 'cursor-p2',
          capabilities: { commentAudiences: ['internal' as const], maxCommentBytes: 8192 },
        };
      }
      throw { code: 'VIEW_CHANGED', message: 'still changing' };
    },
  };
  const vcResult = await fetchLatestTimelineCommentForConflict({
    provider: alwaysViewChangedProvider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
    scope,
    entryId: 'c-page2',
    pageLimit: 1,
  });
  assert.deepEqual(vcResult, { kind: 'view_changed_retry_needed' });
  assert.equal(
    resolveCommentEditConflictInspection({
      conflict: {
        entryId: 'c-page2',
        reloading: true,
        attemptedVersion: 1,
        latestVersion: null,
        latestBody: null,
        serverReportedVersion: 2,
        loadError: null,
      },
      inspection: vcResult,
    }).kind,
    'retry_needed'
  );
  await assert.rejects(
    () =>
      fetchLatestTimelineCommentForConflict({
        provider: {
          list: async () => {
            throw { code: 'ACCESS_DENIED', message: 'revoked' };
          },
        } as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
        scope,
        entryId: 'c-page2',
      }),
    (err: unknown) => isTimelineAuthOrViewError(err)
  );

  // R2-02(b): Deleting comment B (409) while editing comment A does NOT refresh TimelineKit (preserves A draft)
  let deleteRefreshQueued = false;
  let deleteNoticeOnly = '';
  const deleteWhileEditing = await runTimelineCommentDeleteWithConflict({
    entryId: 'c-B',
    projectionVersion: 1,
    deleteCommentFn: async () => {
      throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
    },
    inspectLatestFn: async () => ({ kind: 'found_visible', version: 2, body: 'B v2' }),
    isStillCurrent: () => true,
    getActiveEditingEntryId: () => 'c-A',
    onDeleted: () => {},
    onLoadingNotice: () => {},
    onQueueRefreshWithNotice: () => {
      deleteRefreshQueued = true;
    },
    onNoticeWithoutRefresh: (msg) => {
      deleteNoticeOnly = msg;
    },
    onAuthOrViewRevoked: () => {},
    onAuthOrNotFound: () => {},
    onError: () => {},
  });
  assert.equal(deleteWhileEditing, 'conflict_notice_only');
  assert.equal(deleteRefreshQueued, false);
  assert.match(deleteNoticeOnly, /編集中の内容/);

  // Normal delete 409 with no active edit queues refresh with honest message
  let queuedDeleteMsg = '';
  const deleteIdle = await runTimelineCommentDeleteWithConflict({
    entryId: 'c-B',
    projectionVersion: 1,
    deleteCommentFn: async () => {
      throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
    },
    inspectLatestFn: async () => ({ kind: 'found_visible', version: 2, body: 'B v2' }),
    isStillCurrent: () => true,
    getActiveEditingEntryId: () => null,
    onDeleted: () => {},
    onLoadingNotice: () => {},
    onQueueRefreshWithNotice: (msg) => {
      queuedDeleteMsg = msg;
    },
    onNoticeWithoutRefresh: () => {},
    onAuthOrViewRevoked: () => {},
    onAuthOrNotFound: () => {},
    onError: () => {},
  });
  assert.equal(deleteIdle, 'conflict_refresh_queued');
  assert.match(queuedDeleteMsg, /再読み込みしました/);

  // Verify TimelineKitPanel enforces entryId equality and readOnly during save
  const panelSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/TimelineKitPanel.tsx'),
    'utf8'
  );
  assert.match(panelSrc, /editConflict\.entryId === editingEntry\.id/);
  assert.match(panelSrc, /runTimelineCommentEditSave/);
  assert.match(panelSrc, /runTrackedTimelineCommentDelete/);
  assert.match(panelSrc, /readOnly=\{savingEdit\}/);

  // Stale 409 response after switching away must not trigger inspectConflictFn or onRefresh
  let staleInspectCalls = 0;
  let staleRefreshCalls = 0;
  const staleConflictOutcome = await runTimelineCommentEditSave({
    editingEntry: { id: 'c-A', body: 'draft A', projectionVersion: 1 },
    editConflict: null,
    updateCommentFn: async () => {
      throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT', { currentVersion: 2 });
    },
    inspectConflictFn: () => {
      staleInspectCalls += 1;
    },
    isStillCurrent: () => false,
    onSuccess: () => {},
    onAuthOrNotFound: () => {},
    onError: () => {},
    onRefresh: () => {
      staleRefreshCalls += 1;
    },
  });
  assert.equal(staleConflictOutcome, 'stale');
  assert.equal(staleInspectCalls, 0);
  assert.equal(staleRefreshCalls, 0);

  // R4-03: Per-entry delete tracker keeps comment A's in-flight delete alive when comment B starts & fails
  const tracker = createPerEntryAsyncTracker();
  let resolveA!: () => void;
  let rejectB!: (err: unknown) => void;
  let deletedA = 0;
  let errorB = 0;

  const delA = tracker.start('c-A');
  const promiseA = runTimelineCommentDeleteWithConflict({
    entryId: 'c-A',
    projectionVersion: 1,
    deleteCommentFn: () =>
      new Promise<void>((res) => {
        resolveA = res;
      }) as unknown as ReturnType<typeof deleteComment>,
    inspectLatestFn: async () => ({ kind: 'found_deleted' }),
    isStillCurrent: () => tracker.isCurrent('c-A', delA.seq, delA.controller),
    getActiveEditingEntryId: () => null,
    onDeleted: () => {
      deletedA += 1;
    },
    onLoadingNotice: () => {},
    onQueueRefreshWithNotice: () => {},
    onNoticeWithoutRefresh: () => {},
    onAuthOrViewRevoked: () => {},
    onAuthOrNotFound: () => {},
    onError: () => {},
  }).finally(() => tracker.finish('c-A', delA.seq));

  const delB = tracker.start('c-B');
  const promiseB = runTimelineCommentDeleteWithConflict({
    entryId: 'c-B',
    projectionVersion: 1,
    deleteCommentFn: () =>
      new Promise<void>((_res, rej) => {
        rejectB = rej;
      }) as unknown as ReturnType<typeof deleteComment>,
    inspectLatestFn: async () => ({ kind: 'found_deleted' }),
    isStillCurrent: () => tracker.isCurrent('c-B', delB.seq, delB.controller),
    getActiveEditingEntryId: () => null,
    onDeleted: () => {},
    onLoadingNotice: () => {},
    onQueueRefreshWithNotice: () => {},
    onNoticeWithoutRefresh: () => {},
    onAuthOrViewRevoked: () => {},
    onAuthOrNotFound: () => {},
    onError: () => {
      errorB += 1;
    },
  }).finally(() => tracker.finish('c-B', delB.seq));

  rejectB(new Error('network fail on B'));
  assert.equal(await promiseB, 'error');
  assert.equal(errorB, 1);

  resolveA();
  assert.equal(await promiseA, 'deleted');
  assert.equal(deletedA, 1);

  // Starting a second delete for the SAME comment A aborts the first A, and abortAll aborts everything
  const delA1 = tracker.start('c-A');
  const delA2 = tracker.start('c-A');
  assert.equal(delA1.controller.signal.aborted, true);
  assert.equal(tracker.isCurrent('c-A', delA1.seq, delA1.controller), false);
  assert.equal(tracker.isCurrent('c-A', delA2.seq, delA2.controller), true);
  tracker.abortAll();
  assert.equal(delA2.controller.signal.aborted, true);
  assert.equal(tracker.isCurrent('c-A', delA2.seq, delA2.controller), false);

  // R5-01 / R5-02: Verify TimelineKitPanel delegates delete handling to runTrackedTimelineCommentDelete
  assert.match(panelSrc, /runTrackedTimelineCommentDelete/);
});

test('R5-01: concurrent comment deletes coalesce refreshes across real TimelineController accessVersion bumps', async () => {
  const controllerEntryUrl = pathToFileURL(
    path.join(process.cwd(), 'node_modules/@timelinekit/core/dist/controller/index.js')
  ).href;
  const loadEsm = new Function('u', 'return import(u)') as (
    u: string
  ) => Promise<typeof TimelineControllerMod>;
  const { createTimelineController } = await loadEsm(controllerEntryUrl);

  const scope = {
    tenantId: 't-1',
    subject: { type: 'file' as const, id: 'f-1' },
  };
  const makeEntry = (id: string, version: number, text: string) => ({
    schemaVersion: 1 as const,
    id,
    scope,
    projectionVersion: version,
    family: 'comment' as const,
    eventType: 'comment.created' as const,
    recordedAt: '2026-12-28T07:00:00.000Z',
    audience: 'internal' as const,
    actor: { kind: 'user' as const, id: 'u1', label: 'Alice' },
    summary: 'Comment',
    source: { name: 'files' },
    contentState: 'visible' as const,
    content: {
      kind: 'comment' as const,
      body: { format: 'plain' as const, text },
    },
  });

  async function createWiredHarness(
    initialEntries: Array<{ id: string; version: number; text: string }>
  ) {
    let serverEntries = initialEntries.map((e) => ({ ...e }));
    let accessVersion = 'av-1';
    let viewSeq = 0;
    let refreshCalls = 0;
    let listCalls = 0;
    const tracker = createPerEntryAsyncTracker();
    let deleteGen = 0;
    let actionError: string | null = null;
    let pendingDeleteNotice: string | null = null;
    let editingEntryId: string | null = null;
    let deferredRefreshAfterEdit = false;
    const clearedEditingIds: string[] = [];

    const provider = {
      list: async () => {
        listCalls += 1;
        viewSeq += 1;
        return {
          viewId: `v-${viewSeq}`,
          accessVersion,
          scope,
          entries: serverEntries.map((e) => makeEntry(e.id, e.version, e.text)),
          nextCursor: null,
          capabilities: {
            commentAudiences: ['internal' as const],
            maxCommentBytes: 8192,
          },
        };
      },
    };

    const controller = createTimelineController({
      provider: provider as unknown as Parameters<typeof TimelineControllerMod.createTimelineController>[0]['provider'],
      context: { scope, viewerKey: 'u1' },
      createSubmissionId: () => 'sub-1',
      pageSize: 20,
    });

    let lastAccessGen: number | null = null;
    let lastSessionGen: number | null = null;
    const invalidateHostMutations = (options?: {
      preserveDeleteNotice?: boolean;
      preserveActiveDeletes?: boolean;
    }) => {
      editingEntryId = null;
      deferredRefreshAfterEdit = false;
      if (!options?.preserveActiveDeletes) {
        tracker.abortAll();
        deleteGen += 1;
      }
      if (!options?.preserveDeleteNotice) {
        pendingDeleteNotice = null;
        actionError = null;
      }
    };

    const unsubscribe = controller.subscribe((state) => {
      const next = applyTimelineControllerStateChange({
        state,
        lastAccessGen,
        lastSessionGen,
        hasActiveDeletes: () => tracker.activeCount() > 0,
        hasPendingDeleteNotice: () => pendingDeleteNotice !== null,
        hasEditConflict: () => false,
        getEditingEntryId: () => editingEntryId,
        invalidateHostMutations,
        consumePendingDeleteNotice: () => {
          const notice = pendingDeleteNotice;
          pendingDeleteNotice = null;
          return notice;
        },
        onSetActionError: (msg) => {
          actionError = msg;
        },
      });
      lastAccessGen = next.lastAccessGen;
      lastSessionGen = next.lastSessionGen;
    });

    let refreshPromise: Promise<void> | null = null;
    const triggerRefresh = () => {
      refreshCalls += 1;
      refreshPromise = controller.refresh();
    };

    await controller.refresh();
    assert.equal(controller.getState().phase, 'ready');
    const initialListCalls = listCalls;

    const startDelete = (
      entryId: string,
      projectionVersion: number,
      deleteCommentFn: typeof deleteComment
    ) =>
      runTrackedTimelineCommentDelete({
        tracker,
        entryId,
        projectionVersion,
        getHostGen: () => deleteGen,
        deleteCommentFn,
        inspectLatestFn: (signal) =>
          fetchLatestTimelineCommentForConflict({
            provider: provider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
            scope,
            entryId,
            signal,
          }),
        getActiveEditingEntryId: () => editingEntryId,
        onStart: () => {
          actionError = null;
        },
        onClearEditingIfMatch: (id) => {
          clearedEditingIds.push(id);
          if (editingEntryId === id) {
            editingEntryId = null;
            deferredRefreshAfterEdit = false;
          }
        },
        onSetActionError: (msg) => {
          actionError = msg;
        },
        onSetPendingDeleteNotice: (msg) => {
          pendingDeleteNotice = msg;
        },
        onDeferRefreshUntilEditEnds: (notice) => {
          deferredRefreshAfterEdit = true;
          if (notice !== null) {
            actionError = notice;
          }
        },
        onAuthOrViewRevoked: () => {
          invalidateHostMutations();
          triggerRefresh();
        },
        onCoalescedRefresh: () => {
          triggerRefresh();
        },
      });

    const closeEditBox = () => {
      editingEntryId = null;
      if (deferredRefreshAfterEdit) {
        deferredRefreshAfterEdit = false;
        if (tracker.activeCount() === 0) {
          triggerRefresh();
        }
      }
    };

    return {
      controller,
      tracker,
      startDelete,
      invalidateHostMutations,
      setEditingEntryId: (id: string | null) => {
        editingEntryId = id;
      },
      closeEditBox,
      triggerManualRefresh: async () => {
        await controller.refresh();
      },
      setServerState: (next: {
        accessVersion: string;
        entries: Array<{ id: string; version: number; text: string }>;
      }) => {
        accessVersion = next.accessVersion;
        serverEntries = next.entries.map((e) => ({ ...e }));
      },
      waitForRefresh: async () => {
        if (refreshPromise) await refreshPromise;
      },
      snapshot: () => ({
        refreshCalls,
        extraListCalls: listCalls - initialListCalls,
        actionError,
        pendingDeleteNotice,
        editingEntryId,
        deferredRefreshAfterEdit,
        clearedEditingIds: [...clearedEditingIds],
        entryIds: controller.getState().entries.map((e) => e.id),
      }),
      dispose: () => {
        unsubscribe();
        controller.destroy();
      },
    };
  }

  // Scenario 1: A in-flight + B hits 409 VERSION_CONFLICT (accessVersion bumped av-1 -> av-2 -> av-3)
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-B', version: 1, text: 'B v1' },
    ]);
    try {
      let resolveA!: () => void;
      const pA = h.startDelete('c-A', 1, () =>
        new Promise<void>((res) => {
          resolveA = res;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pB = h.startDelete('c-B', 1, async () => {
        h.setServerState({
          accessVersion: 'av-2',
          entries: [
            { id: 'c-A', version: 1, text: 'A v1' },
            { id: 'c-B', version: 2, text: 'B v2' },
          ],
        });
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      });

      assert.equal(await pB, 'conflict_refresh_queued');
      // Must NOT eagerly refresh while A is still in-flight (would bump generations.access & abort A).
      assert.equal(h.snapshot().refreshCalls, 0);

      h.setServerState({
        accessVersion: 'av-3',
        entries: [{ id: 'c-B', version: 2, text: 'B v2' }],
      });
      resolveA();
      assert.equal(await pA, 'deleted');
      assert.deepEqual(h.snapshot().clearedEditingIds, ['c-A']);
      assert.equal(h.snapshot().refreshCalls, 1);

      await h.waitForRefresh();
      assert.deepEqual(h.snapshot().entryIds, ['c-B']);
      assert.equal(h.snapshot().actionError, formatCommentDeleteConflictMessage());
    } finally {
      h.dispose();
    }
  }

  // Scenario 2: A in-flight + B succeeds 200 (accessVersion bumped av-1 -> av-2 -> av-3)
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-B', version: 1, text: 'B v1' },
    ]);
    try {
      let resolveA!: () => void;
      const pA = h.startDelete('c-A', 1, () =>
        new Promise<void>((res) => {
          resolveA = res;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pB = h.startDelete('c-B', 1, async () => {
        h.setServerState({
          accessVersion: 'av-2',
          entries: [{ id: 'c-A', version: 1, text: 'A v1' }],
        });
        return { ok: true, id: 'c-B' } as unknown as Awaited<ReturnType<typeof deleteComment>>;
      });

      assert.equal(await pB, 'deleted');
      assert.equal(h.snapshot().refreshCalls, 0);

      h.setServerState({
        accessVersion: 'av-3',
        entries: [],
      });
      resolveA();
      assert.equal(await pA, 'deleted');
      assert.deepEqual(h.snapshot().clearedEditingIds, ['c-B', 'c-A']);
      assert.equal(h.snapshot().refreshCalls, 1);

      await h.waitForRefresh();
      assert.deepEqual(h.snapshot().entryIds, []);
    } finally {
      h.dispose();
    }
  }

  // Scenario 3: A succeeds (pendingRefresh=true) + C fails with network error -> error preserved across refresh
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-C', version: 1, text: 'C v1' },
    ]);
    try {
      let rejectC!: (err: unknown) => void;
      const pC = h.startDelete('c-C', 1, () =>
        new Promise<void>((_res, rej) => {
          rejectC = rej;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pA = h.startDelete('c-A', 1, async () => {
        h.setServerState({
          accessVersion: 'av-2',
          entries: [{ id: 'c-C', version: 1, text: 'C v1' }],
        });
        return { ok: true, id: 'c-A' } as unknown as Awaited<ReturnType<typeof deleteComment>>;
      });

      assert.equal(await pA, 'deleted');
      assert.equal(h.snapshot().refreshCalls, 0);

      rejectC(new Error('network error on C'));
      assert.equal(await pC, 'error');
      assert.equal(h.snapshot().refreshCalls, 1);

      await h.waitForRefresh();
      assert.deepEqual(h.snapshot().entryIds, ['c-C']);
      assert.equal(h.snapshot().actionError, 'network error on C');
    } finally {
      h.dispose();
    }
  }

  // Scenario 4: abortAll() clears pendingRefresh so settling aborted delete does not trigger refresh
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-B', version: 1, text: 'B v1' },
    ]);
    try {
      let resolveA!: () => void;
      const pA = h.startDelete('c-A', 1, () =>
        new Promise<void>((res) => {
          resolveA = res;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pB = h.startDelete('c-B', 1, async () => {
        h.setServerState({
          accessVersion: 'av-2',
          entries: [{ id: 'c-A', version: 1, text: 'A v1' }],
        });
        return { ok: true, id: 'c-B' } as unknown as Awaited<ReturnType<typeof deleteComment>>;
      });

      assert.equal(await pB, 'deleted');
      assert.equal(h.snapshot().refreshCalls, 0);

      h.invalidateHostMutations();
      resolveA();
      assert.equal(await pA, 'stale');
      assert.equal(h.snapshot().refreshCalls, 0);
      assert.equal(h.snapshot().pendingDeleteNotice, null);

      // R6-08: After abortAll(), starting a new non-refreshing failing delete MUST NOT trigger refresh
      const pC = h.startDelete('c-C', 1, async () => {
        throw new Error('non-refreshing fail on C');
      });
      assert.equal(await pC, 'error');
      assert.equal(h.snapshot().refreshCalls, 0);
      assert.equal(h.snapshot().actionError, 'non-refreshing fail on C');
    } finally {
      h.dispose();
    }
  }

  // R6-02: DELETE 403 immediately invalidates active edit draft, aborts sibling deletes, and refreshes;
  // DELETE 404 enters onNotFound without aborting sibling delete.
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-B', version: 1, text: 'B v1' },
      { id: 'c-C', version: 1, text: 'C v1' },
    ]);
    try {
      h.setEditingEntryId('c-A');
      let resolveC!: () => void;
      const pC = h.startDelete('c-C', 1, () =>
        new Promise<void>((res) => {
          resolveC = res;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pB = h.startDelete('c-B', 1, async () => {
        throw new ApiClientError(403, 'forbidden');
      });

      assert.equal(await pB, 'auth_cleared');
      assert.equal(h.snapshot().editingEntryId, null);
      assert.equal(h.snapshot().refreshCalls, 1);

      resolveC();
      assert.equal(await pC, 'stale');
      await h.waitForRefresh();
    } finally {
      h.dispose();
    }
  }
  {
    const h = await createWiredHarness([
      { id: 'c-B', version: 1, text: 'B v1' },
      { id: 'c-C', version: 1, text: 'C v1' },
    ]);
    try {
      let resolveC!: () => void;
      const pC = h.startDelete('c-C', 1, () =>
        new Promise<void>((res) => {
          resolveC = res;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pB = h.startDelete('c-B', 1, async () => {
        throw new ApiClientError(404, 'already gone');
      });

      assert.equal(await pB, 'not_found');
      assert.equal(h.snapshot().refreshCalls, 0);

      h.setServerState({ accessVersion: 'av-2', entries: [] });
      resolveC();
      assert.equal(await pC, 'deleted');
      assert.equal(h.snapshot().refreshCalls, 1);
      await h.waitForRefresh();
      assert.deepEqual(h.snapshot().entryIds, []);
      assert.match(h.snapshot().actionError ?? '', /already gone/);
    } finally {
      h.dispose();
    }
  }

  // R6-03: Reverse completion orders preserve ALL failure and conflict notices across refresh
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-B', version: 1, text: 'B v1' },
    ]);
    try {
      let resolveA!: () => void;
      const pA = h.startDelete('c-A', 1, () =>
        new Promise<void>((res) => {
          resolveA = res;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pB = h.startDelete('c-B', 1, async () => {
        throw new Error('network error on B first');
      });

      assert.equal(await pB, 'error');
      assert.equal(h.snapshot().refreshCalls, 0);

      h.setServerState({
        accessVersion: 'av-2',
        entries: [{ id: 'c-B', version: 1, text: 'B v1' }],
      });
      resolveA();
      assert.equal(await pA, 'deleted');
      assert.equal(h.snapshot().refreshCalls, 1);
      await h.waitForRefresh();
      assert.deepEqual(h.snapshot().entryIds, ['c-B']);
      assert.equal(h.snapshot().actionError, 'network error on B first');
    } finally {
      h.dispose();
    }
  }
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-B', version: 1, text: 'B v1' },
    ]);
    try {
      let rejectA!: (err: unknown) => void;
      const pA = h.startDelete('c-A', 1, () =>
        new Promise<void>((_res, rej) => {
          rejectA = rej;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pB = h.startDelete('c-B', 1, async () => {
        h.setServerState({
          accessVersion: 'av-2',
          entries: [
            { id: 'c-A', version: 1, text: 'A v1' },
            { id: 'c-B', version: 2, text: 'B v2' },
          ],
        });
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      });

      assert.equal(await pB, 'conflict_refresh_queued');
      assert.equal(h.snapshot().refreshCalls, 0);

      rejectA(new Error('network error on A last'));
      assert.equal(await pA, 'error');
      assert.equal(h.snapshot().refreshCalls, 1);
      await h.waitForRefresh();
      assert.match(h.snapshot().actionError ?? '', /他の操作によりコメントが更新/);
      assert.match(h.snapshot().actionError ?? '', /network error on A last/);
    } finally {
      h.dispose();
    }
  }

  // R6-04: Active edit draft is preserved on sibling B=200 and when editing starts before coalesced refresh
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-B', version: 1, text: 'B v1' },
    ]);
    try {
      h.setEditingEntryId('c-A');
      const pB = h.startDelete('c-B', 1, async () => {
        h.setServerState({
          accessVersion: 'av-2',
          entries: [{ id: 'c-A', version: 1, text: 'A v1' }],
        });
        return { ok: true, id: 'c-B' } as unknown as Awaited<ReturnType<typeof deleteComment>>;
      });

      assert.equal(await pB, 'deleted');
      assert.equal(h.snapshot().refreshCalls, 0);
      assert.equal(h.snapshot().editingEntryId, 'c-A');
      assert.equal(h.snapshot().deferredRefreshAfterEdit, true);

      h.closeEditBox();
      assert.equal(h.snapshot().refreshCalls, 1);
      await h.waitForRefresh();
      assert.deepEqual(h.snapshot().entryIds, ['c-A']);
    } finally {
      h.dispose();
    }
  }
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-B', version: 1, text: 'B v1' },
      { id: 'c-C', version: 1, text: 'C v1' },
    ]);
    try {
      let resolveA!: () => void;
      const pA = h.startDelete('c-A', 1, () =>
        new Promise<void>((res) => {
          resolveA = res;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pB = h.startDelete('c-B', 1, async () => {
        h.setServerState({
          accessVersion: 'av-2',
          entries: [
            { id: 'c-A', version: 1, text: 'A v1' },
            { id: 'c-B', version: 2, text: 'B v2' },
            { id: 'c-C', version: 1, text: 'C v1' },
          ],
        });
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      });

      assert.equal(await pB, 'conflict_refresh_queued');
      // User starts editing c-C while A is still in-flight
      h.setEditingEntryId('c-C');

      h.setServerState({
        accessVersion: 'av-3',
        entries: [
          { id: 'c-B', version: 2, text: 'B v2' },
          { id: 'c-C', version: 1, text: 'C v1' },
        ],
      });
      resolveA();
      assert.equal(await pA, 'deleted');
      assert.equal(h.snapshot().refreshCalls, 0);
      assert.equal(h.snapshot().editingEntryId, 'c-C');
      assert.equal(h.snapshot().deferredRefreshAfterEdit, true);
      assert.equal(h.snapshot().actionError, formatCommentDeleteConflictMessage());

      h.closeEditBox();
      assert.equal(h.snapshot().refreshCalls, 1);
      await h.waitForRefresh();
      assert.deepEqual(h.snapshot().entryIds, ['c-B', 'c-C']);
    } finally {
      h.dispose();
    }
  }

  // R6-05: Duplicate delete on same entryId while in-flight is ignored (0 extra DELETE calls)
  {
    const h = await createWiredHarness([{ id: 'c-A', version: 1, text: 'A v1' }]);
    try {
      let resolveA!: () => void;
      let deleteCalls = 0;
      const pA1 = h.startDelete('c-A', 1, () => {
        deleteCalls += 1;
        return new Promise<void>((res) => {
          resolveA = res;
        }) as unknown as ReturnType<typeof deleteComment>;
      });
      const pA2 = h.startDelete('c-A', 1, async () => {
        deleteCalls += 1;
        throw new Error('duplicate delete should never run');
      });

      assert.equal(await pA2, 'in_flight_ignored');
      assert.equal(deleteCalls, 1);

      h.setServerState({ accessVersion: 'av-2', entries: [] });
      resolveA();
      assert.equal(await pA1, 'deleted');
      assert.equal(h.snapshot().refreshCalls, 1);
      await h.waitForRefresh();
      assert.deepEqual(h.snapshot().entryIds, []);
    } finally {
      h.dispose();
    }
  }

  // R6-06: Manual refresh during coalesced delete wait does NOT abort in-flight delete A
  {
    const h = await createWiredHarness([
      { id: 'c-A', version: 1, text: 'A v1' },
      { id: 'c-B', version: 1, text: 'B v1' },
    ]);
    try {
      let resolveA!: () => void;
      const pA = h.startDelete('c-A', 1, () =>
        new Promise<void>((res) => {
          resolveA = res;
        }) as unknown as ReturnType<typeof deleteComment>
      );
      const pB = h.startDelete('c-B', 1, async () => {
        h.setServerState({
          accessVersion: 'av-2',
          entries: [
            { id: 'c-A', version: 1, text: 'A v1' },
            { id: 'c-B', version: 2, text: 'B v2' },
          ],
        });
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      });

      assert.equal(await pB, 'conflict_refresh_queued');
      assert.equal(h.snapshot().refreshCalls, 0);

      // Manual refresh runs while A is in-flight (accessVersion bumps av-1 -> av-2)
      await h.triggerManualRefresh();

      // Now A completes 200 -> MUST NOT be stale; coalesced follow-up refresh removes A and shows B's conflict notice
      h.setServerState({
        accessVersion: 'av-3',
        entries: [{ id: 'c-B', version: 2, text: 'B v2' }],
      });
      resolveA();
      assert.equal(await pA, 'deleted');
      assert.equal(h.snapshot().refreshCalls, 1);
      await h.waitForRefresh();
      assert.deepEqual(h.snapshot().entryIds, ['c-B']);
      assert.equal(h.snapshot().actionError, formatCommentDeleteConflictMessage());
    } finally {
      h.dispose();
    }
  }
});

test('R7-01/04/05/06/10: parent 404 revocation, deferred refresh/notice retention, submission detach, and 400 recovery', async () => {
  // R7-10: 400 EXPECTED_VERSION_REQUIRED is classified as version conflict
  assert.equal(
    isCommentVersionConflictError(
      new ApiClientError(400, 'expectedVersion required', 'EXPECTED_VERSION_REQUIRED')
    ),
    true
  );

  // R7-01: 404 ITEM_NOT_FOUND revokes immediately; 404 COMMENT_NOT_FOUND enters onNotFound
  let revokedCount = 0;
  let notFoundCount = 0;
  const itemNotFoundOutcome = await runTimelineCommentDeleteWithConflict({
    entryId: 'c-A',
    projectionVersion: 1,
    deleteCommentFn: async () => {
      throw new ApiClientError(404, 'item missing', 'ITEM_NOT_FOUND');
    },
    inspectLatestFn: async () => ({ kind: 'found_deleted' }),
    isStillCurrent: () => true,
    getActiveEditingEntryId: () => 'c-B',
    onDeleted: () => {},
    onLoadingNotice: () => {},
    onQueueRefreshWithNotice: () => {},
    onNoticeWithoutRefresh: () => {},
    onAuthOrViewRevoked: () => {
      revokedCount += 1;
    },
    onNotFound: () => {
      notFoundCount += 1;
    },
    onAuthOrNotFound: () => {
      notFoundCount += 1;
    },
    onError: () => {},
  });
  assert.equal(itemNotFoundOutcome, 'auth_cleared');
  assert.equal(revokedCount, 1);
  assert.equal(notFoundCount, 0);

  const commentNotFoundOutcome = await runTimelineCommentDeleteWithConflict({
    entryId: 'c-A',
    projectionVersion: 1,
    deleteCommentFn: async () => {
      throw new ApiClientError(404, 'comment missing', 'COMMENT_NOT_FOUND');
    },
    inspectLatestFn: async () => ({ kind: 'found_deleted' }),
    isStillCurrent: () => true,
    getActiveEditingEntryId: () => 'c-B',
    onDeleted: () => {},
    onLoadingNotice: () => {},
    onQueueRefreshWithNotice: () => {},
    onNoticeWithoutRefresh: () => {},
    onAuthOrViewRevoked: () => {
      revokedCount += 1;
    },
    onNotFound: () => {
      notFoundCount += 1;
    },
    onAuthOrNotFound: () => {
      notFoundCount += 1;
    },
    onError: () => {},
  });
  assert.equal(commentNotFoundOutcome, 'not_found');
  assert.equal(revokedCount, 1);
  assert.equal(notFoundCount, 1);

  // R7-01: TimelineKitPanel wires revokeTimelineSession to destroy element & render revoked banner
  const panelSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/TimelineKitPanel.tsx'),
    'utf8'
  );
  assert.match(panelSrc, /revokeTimelineSession/);
  assert.match(panelSrc, /data-testid="timeline-access-revoked"/);
  assert.match(panelSrc, /handleTimelineSubmissionDetached/);

  // R7-04 & R7-05: requeueRefresh transfers deferred refresh & notice into active batch
  const tracker = createPerEntryAsyncTracker();
  const cOp = tracker.tryStart('c-C');
  assert.ok(cOp !== null);
  tracker.requeueRefresh('deferred failure notice');
  const mid = tracker.finishBatchEntry('c-C', cOp.seq, {
    requestRefresh: false,
    notice: 'C 500 error',
  });
  assert.equal(mid.completed, true);
  assert.equal(mid.shouldRefresh, true);
  assert.match(mid.combinedNotice ?? '', /deferred failure notice/);
  assert.match(mid.combinedNotice ?? '', /C 500 error/);

  // R7-06: onSubmissionDetached preserves active deletes on reason='access', full invalidate otherwise
  const calls: Array<{ preserveActiveDeletes?: boolean; preserveDeleteNotice?: boolean }> = [];
  handleTimelineSubmissionDetached(
    { reason: 'access' },
    {
      hasActiveDeletes: () => true,
      invalidateHostMutations: (opts) => calls.push(opts ?? {}),
    }
  );
  handleTimelineSubmissionDetached(
    { reason: 'context-change' },
    {
      hasActiveDeletes: () => true,
      invalidateHostMutations: (opts) => calls.push(opts ?? {}),
    }
  );
  handleTimelineSubmissionDetached(
    { reason: 'destroy' },
    {
      hasActiveDeletes: () => true,
      invalidateHostMutations: (opts) => calls.push(opts ?? {}),
    }
  );
  assert.deepEqual(calls, [
    { preserveActiveDeletes: true, preserveDeleteNotice: true },
    {},
    {},
  ]);
});

test('R8-01/02/05/06/10: single-edit disappearance preserves deletes, edit-switch revocation fires, pending notice survives detach, and 400 allows same version', async () => {
  // R8-01: applyTimelineControllerStateChange preserves active deletes when editing target disappears
  const invCalls: Array<{ preserveActiveDeletes?: boolean; preserveDeleteNotice?: boolean }> = [];
  applyTimelineControllerStateChange({
    state: {
      phase: 'ready',
      generations: { access: 1, session: 1 },
      entries: [{ id: 'c-B', contentState: 'visible' }],
    },
    lastAccessGen: 1,
    lastSessionGen: 1,
    hasActiveDeletes: () => true,
    hasPendingDeleteNotice: () => false,
    hasEditConflict: () => false,
    getEditingEntryId: () => 'c-A',
    invalidateHostMutations: (opts) => invCalls.push(opts ?? {}),
    consumePendingDeleteNotice: () => null,
    onSetActionError: () => {},
  });
  assert.deepEqual(invCalls, [
    { preserveActiveDeletes: true, preserveDeleteNotice: true },
  ]);

  // R8-01: TimelineKitPanel uses clearEditStateOnly (not invalidateHostMutations) on resolved.kind==='deleted'
  const panelSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/TimelineKitPanel.tsx'),
    'utf8'
  );
  assert.match(
    panelSrc,
    /if \(resolved\.kind === 'deleted'(?: \|\| resolved\.kind === 'audience_revoked')?\) \{[\s\S]{0,140}?clearEditStateOnly\(\);/
  );
  assert.match(panelSrc, /isHostStillCurrent:/);
  assert.match(panelSrc, /onRecordNoticeWhileEditing:/);

  // R8-02: Switching edit A -> B while A PATCH is in-flight still triggers revocation on 403 / 404 ITEM_NOT_FOUND
  for (const err of [
    new ApiClientError(403, 'forbidden'),
    new ApiClientError(404, 'parent gone', 'ITEM_NOT_FOUND'),
  ]) {
    let revoked = 0;
    const outcome = await runTimelineCommentEditSave({
      editingEntry: { id: 'c-A', body: 'updated', projectionVersion: 1 },
      editConflict: null,
      updateCommentFn: async () => {
        throw err;
      },
      inspectConflictFn: () => {},
      isStillCurrent: () => false,
      isHostStillCurrent: () => true,
      onSuccess: () => {},
      onAuthOrViewRevoked: () => {
        revoked += 1;
      },
      onAuthOrNotFound: () => {},
      onError: () => {},
      onRefresh: () => {},
    });
    assert.equal(outcome, 'auth_cleared');
    assert.equal(revoked, 1);
  }

  // R8-05: Non-refreshing delete failure while editing calls onRecordNoticeWhileEditing
  const recordedNotices: string[] = [];
  const tracker = createPerEntryAsyncTracker();
  const resErr = await runTrackedTimelineCommentDelete({
    tracker,
    entryId: 'c-D',
    projectionVersion: 1,
    getHostGen: () => 0,
    deleteCommentFn: async () => {
      throw new Error('D 500 error');
    },
    inspectLatestFn: async () => ({ kind: 'found_deleted' }),
    getActiveEditingEntryId: () => 'c-A',
    onClearEditingIfMatch: () => {},
    onSetActionError: () => {},
    onSetPendingDeleteNotice: () => {},
    onDeferRefreshUntilEditEnds: () => {},
    onRecordNoticeWhileEditing: (msg) => recordedNotices.push(msg),
    onAuthOrViewRevoked: () => {},
    onCoalescedRefresh: () => {},
  });
  assert.equal(resErr, 'error');
  assert.deepEqual(recordedNotices, ['D 500 error']);

  // R8-06: access detach preserves pending delete notice even when activeCount===0
  const detachCalls: Array<{ preserveActiveDeletes?: boolean; preserveDeleteNotice?: boolean }> = [];
  handleTimelineSubmissionDetached(
    { reason: 'access' },
    {
      hasActiveDeletes: () => false,
      hasPendingDeleteNotice: () => true,
      invalidateHostMutations: (opts) => detachCalls.push(opts ?? {}),
    }
  );
  assert.deepEqual(detachCalls, [
    { preserveActiveDeletes: false, preserveDeleteNotice: true },
  ]);

  // R8-10: 400 EXPECTED_VERSION_REQUIRED allows same version v1; 409 VERSION_CONFLICT rejects v1 <= v1
  const resolved400 = resolveCommentEditConflictInspection({
    conflict: {
      entryId: 'c-1',
      reloading: true,
      attemptedVersion: 1,
      latestVersion: null,
      latestBody: null,
      serverReportedVersion: null,
      loadError: null,
      conflictReason: 'version_required',
    },
    inspection: { kind: 'found_visible', version: 1, body: 'v1 body' },
  });
  assert.equal(resolved400.kind, 'resolved');
  if (resolved400.kind === 'resolved') {
    assert.equal(resolved400.conflict.latestVersion, 1);
    assert.equal(resolved400.conflict.latestBody, 'v1 body');
  }

  const retry409 = resolveCommentEditConflictInspection({
    conflict: {
      entryId: 'c-1',
      reloading: true,
      attemptedVersion: 1,
      latestVersion: null,
      latestBody: null,
      serverReportedVersion: null,
      loadError: null,
      conflictReason: 'version_conflict',
    },
    inspection: { kind: 'found_visible', version: 1, body: 'v1 body' },
  });
  assert.equal(retry409.kind, 'retry_needed');
});

test('R9-01/03/04: same-session access refresh preserves hostSessionGen, non-refresh error keeps pending notice, and self-delete 409->deleted closes edit', async () => {
  // R9-01: onSessionInvalidated fires only on session change or destroy, NOT on same-session access refresh
  let sessionInvalidated = 0;
  applyTimelineControllerStateChange({
    state: {
      phase: 'ready',
      generations: { access: 2, session: 1 },
      entries: [],
    },
    lastAccessGen: 1,
    lastSessionGen: 1,
    hasActiveDeletes: () => false,
    hasPendingDeleteNotice: () => false,
    hasEditConflict: () => false,
    getEditingEntryId: () => null,
    invalidateHostMutations: () => {},
    onSessionInvalidated: () => {
      sessionInvalidated += 1;
    },
    consumePendingDeleteNotice: () => null,
    onSetActionError: () => {},
  });
  assert.equal(sessionInvalidated, 0);

  applyTimelineControllerStateChange({
    state: {
      phase: 'ready',
      generations: { access: 2, session: 2 },
      entries: [],
    },
    lastAccessGen: 2,
    lastSessionGen: 1,
    hasActiveDeletes: () => false,
    hasPendingDeleteNotice: () => false,
    hasEditConflict: () => false,
    getEditingEntryId: () => null,
    invalidateHostMutations: () => {},
    onSessionInvalidated: () => {
      sessionInvalidated += 1;
    },
    consumePendingDeleteNotice: () => null,
    onSetActionError: () => {},
  });
  assert.equal(sessionInvalidated, 1);

  applyTimelineControllerStateChange({
    state: {
      phase: 'destroyed',
      generations: { access: 2, session: 2 },
      entries: [],
    },
    lastAccessGen: 2,
    lastSessionGen: 2,
    hasActiveDeletes: () => false,
    hasPendingDeleteNotice: () => false,
    hasEditConflict: () => false,
    getEditingEntryId: () => null,
    invalidateHostMutations: () => {},
    onSessionInvalidated: () => {
      sessionInvalidated += 1;
    },
    consumePendingDeleteNotice: () => null,
    onSetActionError: () => {},
  });
  assert.equal(sessionInvalidated, 2);

  // Confirm TimelineKitPanel.invalidateHostMutations does NOT increment hostSessionGenRef
  const panelSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/TimelineKitPanel.tsx'),
    'utf8'
  );
  const invBlock = panelSrc.slice(
    panelSrc.indexOf('const invalidateHostMutations = useCallback('),
    panelSrc.indexOf('const clearEditStateOnly = useCallback(')
  );
  assert.doesNotMatch(invBlock, /hostSessionGenRef\.current\s*\+=\s*1/);

  // R9-03: non-refreshing delete failure does NOT overwrite existing pendingDeleteNotice
  let pendingNotice: string | null = 'saved edit pending notice';
  const tracker = createPerEntryAsyncTracker();
  const failRes = await runTrackedTimelineCommentDelete({
    tracker,
    entryId: 'c-C',
    projectionVersion: 1,
    getHostGen: () => 0,
    deleteCommentFn: async () => {
      throw new Error('C 500 fail');
    },
    inspectLatestFn: async () => ({ kind: 'found_deleted' }),
    getActiveEditingEntryId: () => null,
    onClearEditingIfMatch: () => {},
    onSetActionError: () => {},
    onSetPendingDeleteNotice: (msg) => {
      pendingNotice = msg;
    },
    onDeferRefreshUntilEditEnds: () => {},
    onAuthOrViewRevoked: () => {},
    onCoalescedRefresh: () => {},
  });
  assert.equal(failRes, 'error');
  assert.equal(pendingNotice, 'saved edit pending notice');

  // R9-04: deleting the currently edited comment hits 409 -> re-fetch sees deleted -> calls onNotFound
  let notFoundMsg = '';
  const selfDelOutcome = await runTimelineCommentDeleteWithConflict({
    entryId: 'c-A',
    projectionVersion: 1,
    deleteCommentFn: async () => {
      throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
    },
    inspectLatestFn: async () => ({ kind: 'found_deleted' }),
    isStillCurrent: () => true,
    getActiveEditingEntryId: () => 'c-A',
    onDeleted: () => {},
    onLoadingNotice: () => {},
    onQueueRefreshWithNotice: () => {},
    onNoticeWithoutRefresh: () => {},
    onAuthOrViewRevoked: () => {},
    onNotFound: (msg) => {
      notFoundMsg = msg;
    },
    onAuthOrNotFound: (msg) => {
      notFoundMsg = msg;
    },
    onError: () => {},
  });
  assert.equal(selfDelOutcome, 'not_found');
  assert.match(notFoundMsg, /すでに削除/);

  // R10-04: Edit conflict inspection schedules refresh on discard so reopening shows latest version
  const inspectStart = panelSrc.indexOf('const inspectCommentEditConflict = useCallback(');
  const inspectBlock = panelSrc.slice(inspectStart, panelSrc.indexOf('const handleSaveEdit ='));
  assert.match(inspectBlock, /deferredRefreshAfterEditRef\.current = true;/);

  // R11-01 & R11-02: Block discard while PATCH is in-flight, and block re-entrant/overwriting edit selection
  assert.match(panelSrc, /const savingEditRef = useRef\(false\);/);
  assert.match(panelSrc, /const closeEditBox = useCallback\(\(\) => \{\s*if \(savingEditRef\.current\) return;/);
  assert.match(panelSrc, /disabled=\{savingEdit\}\s*onClick=\{closeEditBox\}/);
  assert.match(
    panelSrc,
    /editingEntryIdRef\.current !== null \|\|\s*savingEditRef\.current \|\|\s*editConflictRef\.current !== null/
  );
});

test('R12-01 & R12-04: conflict GET releases save lock early and continuationCursor resolves comment #1001', async () => {
  const panelSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/TimelineKitPanel.tsx'),
    'utf8'
  );
  // R12-01: inspectCommentEditConflict clears savingEditRef & savingEdit BEFORE fetching latest comment
  const inspectStart = panelSrc.indexOf('const inspectCommentEditConflict = useCallback(');
  const inspectEnd = panelSrc.indexOf('const handleSaveEdit =');
  const inspectBlock = panelSrc.slice(inspectStart, inspectEnd);
  const unlockIdx = inspectBlock.indexOf('savingEditRef.current = false;');
  const setUnlockIdx = inspectBlock.indexOf('setSavingEdit(false);');
  const fetchIdx = inspectBlock.indexOf('await fetchLatestTimelineCommentForConflict(');
  assert.ok(unlockIdx > -1 && unlockIdx < fetchIdx);
  assert.ok(setUnlockIdx > -1 && setUnlockIdx < fetchIdx);
  assert.match(inspectBlock, /startCursor\?: string/);
  assert.match(panelSrc, /editConflict\.continuationCursor \?\? undefined/);
  assert.match(panelSrc, /editConflict\.continuationCursor \? 'さらに探索' : '再読込'/);

  // R12-04: 1,001 synthetic comments (21 pages x 50, maxPages: 20)
  const scope = {
    tenantId: 't-1',
    subject: { type: 'file' as const, id: 'f-1' },
  };
  const pageSize = 50;
  const totalComments = 1001;
  const makeEntry = (idx: number, version: number, text: string) => ({
    schemaVersion: 1 as const,
    id: `c-${idx}`,
    scope,
    projectionVersion: version,
    family: 'comment' as const,
    eventType: 'comment.created' as const,
    recordedAt: '2026-12-28T07:00:00.000Z',
    audience: 'internal' as const,
    actor: { kind: 'user' as const, id: 'u1', label: 'Alice' },
    summary: 'Comment',
    source: { name: 'files' },
    contentState: 'visible' as const,
    content: {
      kind: 'comment' as const,
      body: { format: 'plain' as const, text },
    },
  });

  const requestedCursors: Array<string | undefined> = [];
  const paginatedProvider = {
    list: async (req: { cursor?: string; limit: number }) => {
      requestedCursors.push(req.cursor);
      const pageNum = req.cursor ? Number(req.cursor.replace('cursor-', '')) : 1;
      const start = (pageNum - 1) * pageSize + 1;
      const end = Math.min(totalComments, start + pageSize - 1);
      const entries = [];
      for (let i = start; i <= end; i += 1) {
        entries.push(
          makeEntry(i, i === 1001 ? 2 : 1, i === 1001 ? 'comment 1001 v2' : `comment ${i}`)
        );
      }
      const nextCursor = end < totalComments ? `cursor-${pageNum + 1}` : null;
      return {
        viewId: `v-${pageNum}`,
        accessVersion: 'av-1',
        scope,
        entries,
        nextCursor,
        capabilities: {
          commentAudiences: ['internal' as const],
          maxCommentBytes: 8192,
        },
      };
    },
  };

  const firstInspection = await fetchLatestTimelineCommentForConflict({
    provider: paginatedProvider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
    scope,
    entryId: 'c-1001',
    maxPages: 20,
    pageLimit: 50,
  });
  assert.deepEqual(firstInspection, {
    kind: 'not_found_truncated',
    nextCursor: 'cursor-21',
  });
  assert.equal(requestedCursors.length, 20);

  const firstResolved = resolveCommentEditConflictInspection({
    conflict: {
      entryId: 'c-1001',
      reloading: true,
      attemptedVersion: 1,
      latestVersion: null,
      latestBody: null,
      serverReportedVersion: 2,
      loadError: null,
      conflictReason: 'version_conflict',
      continuationCursor: null,
    },
    inspection: firstInspection,
  });
  assert.equal(firstResolved.kind, 'retry_needed');
  assert.equal(firstResolved.conflict.continuationCursor, 'cursor-21');
  assert.match(firstResolved.conflict.loadError ?? '', /さらに探索/);

  const secondInspection = await fetchLatestTimelineCommentForConflict({
    provider: paginatedProvider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
    scope,
    entryId: 'c-1001',
    maxPages: 20,
    pageLimit: 50,
    startCursor: firstResolved.conflict.continuationCursor ?? undefined,
  });
  assert.deepEqual(secondInspection, {
    kind: 'found_visible',
    version: 2,
    body: 'comment 1001 v2',
  });

  const secondResolved = resolveCommentEditConflictInspection({
    conflict: firstResolved.conflict,
    inspection: secondInspection,
  });
  assert.equal(secondResolved.kind, 'resolved');
  assert.equal(secondResolved.conflict.latestVersion, 2);
  assert.equal(secondResolved.conflict.latestBody, 'comment 1001 v2');
  assert.equal(secondResolved.conflict.continuationCursor, null);

  // Repeated VIEW_CHANGED resets continuationCursor to null
  let viewChangedCalls = 0;
  const viewChangedProvider = {
    list: async (req: { cursor?: string }) => {
      viewChangedCalls += 1;
      if (req.cursor === 'cursor-21') {
        throw Object.assign(new Error('view changed 1'), { code: 'VIEW_CHANGED' });
      }
      if (req.cursor === 'cursor-2') {
        throw Object.assign(new Error('view changed 2'), { code: 'VIEW_CHANGED' });
      }
      return {
        viewId: 'v-reset',
        accessVersion: 'av-2',
        scope,
        entries: [makeEntry(1, 1, 'comment 1')],
        nextCursor: 'cursor-2',
        capabilities: {
          commentAudiences: ['internal' as const],
          maxCommentBytes: 8192,
        },
      };
    },
  };
  const vcInspection = await fetchLatestTimelineCommentForConflict({
    provider: viewChangedProvider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
    scope,
    entryId: 'c-1001',
    maxPages: 20,
    pageLimit: 50,
    startCursor: 'cursor-21',
  });
  assert.deepEqual(vcInspection, { kind: 'view_changed_retry_needed' });
  assert.equal(viewChangedCalls, 3);
  const vcResolved = resolveCommentEditConflictInspection({
    conflict: firstResolved.conflict,
    inspection: vcInspection,
  });
  assert.equal(vcResolved.kind, 'retry_needed');
  assert.equal(vcResolved.conflict.continuationCursor, null);
});

test('R13-02, R13-03 & R13-06: CURSOR_EXPIRED resets to head, audience revocation aborts draft, and handleSaveEdit blocks sync re-entry', async () => {
  const scope = {
    tenantId: 't-1',
    subject: { type: 'file' as const, id: 'f-1' },
  };
  const makeEntry = (
    idx: number,
    version: number,
    text: string,
    audience: 'internal' | 'participants' = 'internal'
  ) => ({
    schemaVersion: 1 as const,
    id: `c-${idx}`,
    scope,
    projectionVersion: version,
    family: 'comment' as const,
    eventType: 'comment.created' as const,
    recordedAt: '2026-12-28T07:00:00.000Z',
    audience,
    actor: { kind: 'user' as const, id: 'u1', label: 'Alice' },
    summary: 'Comment',
    source: { name: 'files' },
    contentState: 'visible' as const,
    content: {
      kind: 'comment' as const,
      body: { format: 'plain' as const, text },
    },
  });

  // R13-02 Case A: single CURSOR_EXPIRED resets cursor to head and yields a fresh nextCursor (never re-sends expired cursor)
  {
    const cursors: Array<string | undefined> = [];
    const provider = {
      list: async (req: { cursor?: string }) => {
        cursors.push(req.cursor);
        if (req.cursor === 'cursor-21') {
          throw Object.assign(new Error('expired'), { code: 'CURSOR_EXPIRED' });
        }
        return {
          viewId: 'v-fresh-1',
          accessVersion: 'av-2',
          scope,
          entries: [makeEntry(1, 1, 'comment 1')],
          nextCursor: 'fresh-cursor-2',
          capabilities: {
            commentAudiences: ['internal' as const],
            maxCommentBytes: 8192,
          },
        };
      },
    };
    const inspection = await fetchLatestTimelineCommentForConflict({
      provider: provider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
      scope,
      entryId: 'c-1001',
      maxPages: 1,
      pageLimit: 50,
      startCursor: 'cursor-21',
    });
    assert.deepEqual(cursors, ['cursor-21', undefined]);
    assert.deepEqual(inspection, {
      kind: 'not_found_truncated',
      nextCursor: 'fresh-cursor-2',
    });
  }

  // R13-02 Case B: repeated CURSOR_EXPIRED stops after 1 reset and clears continuationCursor
  {
    const cursors: Array<string | undefined> = [];
    const provider = {
      list: async (req: { cursor?: string }) => {
        cursors.push(req.cursor);
        if (req.cursor === 'cursor-21') {
          throw Object.assign(new Error('expired 1'), { code: 'CURSOR_EXPIRED' });
        }
        if (req.cursor === 'fresh-cursor-2') {
          throw Object.assign(new Error('expired 2'), { code: 'CURSOR_EXPIRED' });
        }
        return {
          viewId: 'v-fresh-head',
          accessVersion: 'av-2',
          scope,
          entries: [makeEntry(1, 1, 'comment 1')],
          nextCursor: 'fresh-cursor-2',
          capabilities: {
            commentAudiences: ['internal' as const],
            maxCommentBytes: 8192,
          },
        };
      },
    };
    const inspection = await fetchLatestTimelineCommentForConflict({
      provider: provider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
      scope,
      entryId: 'c-1001',
      maxPages: 20,
      pageLimit: 50,
      startCursor: 'cursor-21',
    });
    assert.deepEqual(cursors, ['cursor-21', undefined, 'fresh-cursor-2']);
    assert.deepEqual(inspection, { kind: 'cursor_expired_retry_needed' });
    const resolved = resolveCommentEditConflictInspection({
      conflict: {
        entryId: 'c-1001',
        reloading: true,
        attemptedVersion: 1,
        latestVersion: null,
        latestBody: null,
        serverReportedVersion: 2,
        loadError: null,
        conflictReason: 'version_conflict',
        continuationCursor: 'cursor-21',
      },
      inspection,
    });
    assert.equal(resolved.kind, 'retry_needed');
    if (resolved.kind === 'retry_needed') {
      assert.equal(resolved.conflict.continuationCursor, null);
      assert.match(resolved.conflict.loadError ?? '', /有効期限/);
    }
  }

  // R13-03: VIEW_CHANGED -> head page returns only ['participants'] -> stops after 2 GETs with audience_revoked
  {
    let getCount = 0;
    const provider = {
      list: async (req: { cursor?: string }) => {
        getCount += 1;
        if (req.cursor === 'cursor-21') {
          throw Object.assign(new Error('view changed'), { code: 'VIEW_CHANGED' });
        }
        return {
          viewId: 'v-downgraded',
          accessVersion: 'av-downgraded',
          scope,
          entries: [makeEntry(1, 1, 'public comment', 'participants')],
          nextCursor: 'cursor-2',
          capabilities: {
            commentAudiences: ['participants' as const],
            maxCommentBytes: 8192,
          },
        };
      },
    };
    const inspection = await fetchLatestTimelineCommentForConflict({
      provider: provider as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
      scope,
      entryId: 'c-internal',
      maxPages: 20,
      pageLimit: 50,
      startCursor: 'cursor-21',
      expectedAudience: 'internal',
    });
    assert.equal(getCount, 2);
    assert.deepEqual(inspection, { kind: 'audience_revoked' });

    const resolved = resolveCommentEditConflictInspection({
      conflict: {
        entryId: 'c-internal',
        reloading: true,
        attemptedVersion: 1,
        latestVersion: null,
        latestBody: null,
        serverReportedVersion: 2,
        loadError: null,
        conflictReason: 'version_conflict',
        continuationCursor: 'cursor-21',
      },
      inspection,
    });
    assert.equal(resolved.kind, 'audience_revoked');

    // Delete conflict flow also treats audience_revoked as terminating & refreshing
    let notFoundCalled = 0;
    const delRes = await runTimelineCommentDeleteWithConflict({
      entryId: 'c-internal',
      projectionVersion: 1,
      deleteCommentFn: async () => {
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
      inspectLatestFn: async () => ({ kind: 'audience_revoked' }),
      isStillCurrent: () => true,
      getActiveEditingEntryId: () => 'c-internal',
      onDeleted: () => {},
      onLoadingNotice: () => {},
      onQueueRefreshWithNotice: () => {},
      onNoticeWithoutRefresh: () => {},
      onAuthOrViewRevoked: () => {},
      onNotFound: () => {
        notFoundCalled += 1;
      },
      onAuthOrNotFound: () => {
        notFoundCalled += 1;
      },
      onError: () => {},
    });
    assert.equal(delRes, 'not_found');
    assert.equal(notFoundCalled, 1);
  }

  // R13-03 & R13-06: Verify TimelineKitPanel wires expectedAudience, audience_revoked teardown, and sync saveAttemptIdRef guard
  const panelSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/TimelineKitPanel.tsx'),
    'utf8'
  );
  assert.match(panelSrc, /audience:\s*entry\.audience/);
  assert.match(panelSrc, /expectedAudience:\s*effectiveAudience/);
  assert.match(
    panelSrc,
    /if \(resolved\.kind === 'deleted' \|\| resolved\.kind === 'audience_revoked'\)/
  );
  assert.match(panelSrc, /isCursorExpiredError\(err\)/);
  assert.match(panelSrc, /const saveAttemptIdRef = useRef\(0\);/);
  assert.match(panelSrc, /if \(!editingEntry \|\| savingEditRef\.current\) return;/);
  assert.match(
    panelSrc,
    /if \(saveAttemptIdRef\.current === attemptId && isEditStillCurrent\(\)\)/
  );
});

interface MockTimelineVNode {
  type: unknown;
  props?: Record<string, unknown>;
}

function findTimelineVNodes(
  node: unknown,
  predicate: (vnode: MockTimelineVNode) => boolean,
  acc: MockTimelineVNode[] = []
): MockTimelineVNode[] {
  if (!node || typeof node !== 'object') return acc;
  if (Array.isArray(node)) {
    for (const item of node) findTimelineVNodes(item, predicate, acc);
    return acc;
  }
  const vnode = node as MockTimelineVNode;
  if (predicate(vnode)) acc.push(vnode);
  const children = vnode.props?.children;
  if (children !== undefined) findTimelineVNodes(children, predicate, acc);
  return acc;
}

function extractTimelineText(node: unknown): string {
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (!node || typeof node !== 'object') return '';
  if (Array.isArray(node)) return node.map(extractTimelineText).join('');
  return extractTimelineText((node as MockTimelineVNode).props?.children);
}

function loadTimelineTsxWithMocks<T>(
  sourceFilePath: string,
  mocks: Record<string, unknown>
): T {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const ts = require('typescript') as typeof import('typescript');
  const sourceText = fs.readFileSync(sourceFilePath, 'utf8');
  const result = ts.transpileModule(sourceText, {
    fileName: sourceFilePath,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      moduleResolution: ts.ModuleResolutionKind.Node10,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
      allowSyntheticDefaultImports: true,
      strict: true,
      skipLibCheck: true,
    },
  });
  const mod = { exports: {} as T };
  const mockRequire = (id: string): unknown => {
    if (Object.prototype.hasOwnProperty.call(mocks, id)) {
      return mocks[id];
    }
    throw new Error(`Unexpected require in Timeline TSX test harness: ${id}`);
  };
  const fn = new Function('require', 'module', 'exports', result.outputText);
  fn(mockRequire, mod, mod.exports);
  return mod.exports;
}

test('R14-01 & R14-03: real TimelineKitPanel detects audience loss on delete conflict and never restores expired cursor after reset+UNAVAILABLE', async () => {
  const { createMockReact, mountHook } = await import(
    './helpers/react-hook-harness'
  );
  const conflictMod = await import('../src/lib/timeline-comment-conflict');
  const commentsApiMod = await import('../src/lib/files-api/comments-activity');
  const panelPath = path.join(process.cwd(), 'src/components/TimelineKitPanel.tsx');
  const noopIcon = () => null;
  const jsxFactory = (type: unknown, props: Record<string, unknown> | null) => ({
    type,
    props: props ?? {},
  });
  const scope = {
    tenantId: 't-1',
    subject: { type: 'file' as const, id: 'f-1' },
  };
  const makeEntry = (
    id: string,
    version: number,
    text: string,
    audience: 'internal' | 'participants'
  ) => ({
    schemaVersion: 1 as const,
    id,
    scope,
    projectionVersion: version,
    family: 'comment' as const,
    eventType: 'comment.created' as const,
    recordedAt: '2026-12-28T07:00:00.000Z',
    audience,
    actor: { kind: 'user' as const, id: 'u1', label: 'Alice' },
    summary: 'Comment',
    source: { name: 'files' },
    contentState: 'visible' as const,
    content: {
      kind: 'comment' as const,
      body: { format: 'plain' as const, text },
    },
  });

  // R14-03 helper test: onCursorReset fires when CURSOR_EXPIRED resets before UNAVAILABLE
  {
    let resetCalls = 0;
    let thrown: unknown = null;
    try {
      await fetchLatestTimelineCommentForConflict({
        provider: {
          list: async (req: { cursor?: string }) => {
            if (req.cursor === 'C20') {
              throw Object.assign(new Error('expired'), { code: 'CURSOR_EXPIRED' });
            }
            throw Object.assign(new Error('unavailable'), { code: 'UNAVAILABLE' });
          },
        } as unknown as Parameters<typeof fetchLatestTimelineCommentForConflict>[0]['provider'],
        scope,
        entryId: 'c-1001',
        startCursor: 'C20',
        onCursorReset: () => {
          resetCalls += 1;
        },
      });
    } catch (err) {
      thrown = err;
    }
    assert.equal(resetCalls, 1);
    assert.equal((thrown as { code?: string })?.code, 'UNAVAILABLE');
  }

  const mountRealPanel = async (opts: {
    listFn: (req: { cursor?: string; limit: number }) => Promise<unknown>;
    updateCommentFn: (id: string, body: string, version: number) => Promise<unknown>;
    deleteCommentFn: (id: string, version: number) => Promise<unknown>;
  }) => {
    const reactRuntime = createMockReact();
    let refCallCount = 0;
    let mountedEl: {
      configure: () => void;
      setContext: () => void;
      setAttribute: () => void;
      addEventListener: () => void;
      removeEventListener: () => void;
      refresh: () => void;
      destroy: () => void;
      remove: () => void;
      entryActions?: (entry: unknown) => Array<{
        id: string;
        label: string;
        onSelect: (arg: { entryId: string }) => unknown;
      }> | null;
      submissionController: null;
      className: string;
    } | null = null;
    let refreshCount = 0;
    const prevDocDesc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      writable: true,
      value: {
        createElement: () => {
          mountedEl = {
            className: '',
            submissionController: null,
            configure: () => undefined,
            setContext: () => undefined,
            setAttribute: () => undefined,
            addEventListener: () => undefined,
            removeEventListener: () => undefined,
            refresh: () => {
              refreshCount += 1;
            },
            destroy: () => undefined,
            remove: () => undefined,
          };
          return mountedEl;
        },
      },
    });
    const restoreDoc = () => {
      if (prevDocDesc) {
        Object.defineProperty(globalThis, 'document', prevDocDesc);
      } else {
        delete (globalThis as { document?: unknown }).document;
      }
    };

    const customReact = {
      ...reactRuntime.react,
      useRef: <T,>(initial: T) => {
        const idx = refCallCount;
        refCallCount += 1;
        // First useRef in TimelineKitPanel is hostRef
        return reactRuntime.react.useRef(
          idx === 0 ? ({ replaceChildren: () => undefined } as unknown as T) : initial
        );
      },
    };
    const mod = loadTimelineTsxWithMocks<
      typeof import('../src/components/TimelineKitPanel')
    >(panelPath, {
      react: customReact,
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@timelinekit/element/define': {},
      '@timelinekit/element/locales/ja': { ja: {} },
      '@/lib/files-api/core': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
      },
      '@/lib/files-api/comments-activity': {
        ...commentsApiMod,
        updateComment: opts.updateCommentFn,
        deleteComment: opts.deleteCommentFn,
      },
      '@/lib/files-api/timeline-provider': {
        createFilesTimelineProvider: () => ({
          list: opts.listFn,
        }),
      },
      '@/lib/timeline-comment-conflict': conflictMod,
    });
    const harness = mountHook(
      () =>
        mod.TimelineKitPanel({
          mode: 'comments',
          itemType: 'file',
          itemId: 'f-1',
          tenantId: 't-1',
          currentUserId: 'u1',
          effectiveRole: 'owner',
        }),
      undefined,
      reactRuntime
    );
    await harness.flush();
    assert.ok(mountedEl);
    return {
      harness,
      getElement: () => mountedEl!,
      getRefreshCount: () => refreshCount,
      cleanup: () => {
        harness.unmount();
        restoreDoc();
      },
    };
  };

  // R14-01 Case 1: editing & deleting the same internal comment -> page 2 VIEW_CHANGED -> head retry downgraded to participants only -> draft cleared + refresh
  {
    let listCalls = 0;
    const internalEntry = makeEntry('c-int', 1, 'secret internal', 'internal');
    const panel = await mountRealPanel({
      listFn: async (req) => {
        listCalls += 1;
        if (listCalls === 1 && !req.cursor) {
          return {
            viewId: 'v-1',
            accessVersion: 'av-1',
            scope,
            entries: [makeEntry('c-pub-1', 1, 'public', 'participants')],
            nextCursor: 'c-2',
            capabilities: {
              commentAudiences: ['internal', 'participants'],
              maxCommentBytes: 8192,
            },
          };
        }
        if (listCalls === 2 && req.cursor === 'c-2') {
          throw Object.assign(new Error('vc'), { code: 'VIEW_CHANGED' });
        }
        return {
          viewId: 'v-downgraded',
          accessVersion: 'av-2',
          scope,
          entries: [makeEntry('c-pub-1', 1, 'public', 'participants')],
          nextCursor: 'c-2',
          capabilities: {
            commentAudiences: ['participants'],
            maxCommentBytes: 8192,
          },
        };
      },
      updateCommentFn: async () => ({}),
      deleteCommentFn: async () => {
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      const actions = panel.getElement().entryActions?.(internalEntry) ?? [];
      actions.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int' });
      await panel.harness.flush();
      assert.ok(
        findTimelineVNodes(
          panel.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        )[0]
      );

      await actions.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-int' });
      await panel.harness.flush();
      assert.equal(listCalls, 3);
      assert.equal(
        findTimelineVNodes(
          panel.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );
      assert.equal(panel.getRefreshCount(), 1);
    } finally {
      panel.cleanup();
    }
  }

  // R14-01 Case 2: editing internal comment c-int while deleting participants comment c-pub -> audience narrowed -> c-int draft cleared + refresh
  {
    const internalEntry = makeEntry('c-int', 1, 'secret internal', 'internal');
    const pubEntry = makeEntry('c-pub', 1, 'public', 'participants');
    const panel = await mountRealPanel({
      listFn: async () => ({
        viewId: 'v-downgraded',
        accessVersion: 'av-2',
        scope,
        entries: [makeEntry('c-pub', 2, 'public v2', 'participants')],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['participants'],
          maxCommentBytes: 8192,
        },
      }),
      updateCommentFn: async () => ({}),
      deleteCommentFn: async () => {
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      const intActions = panel.getElement().entryActions?.(internalEntry) ?? [];
      intActions.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int' });
      await panel.harness.flush();
      const pubActions = panel.getElement().entryActions?.(pubEntry) ?? [];
      await pubActions.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub' });
      await panel.harness.flush();
      assert.equal(
        findTimelineVNodes(
          panel.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );
      assert.equal(panel.getRefreshCount(), 1);
    } finally {
      panel.cleanup();
    }
  }

  // R14-03 real TSX: truncate -> C20 -> CURSOR_EXPIRED -> UNAVAILABLE -> label returns to 再読込 & next click sends cursor=undefined
  {
    const requestedCursors: Array<string | undefined> = [];
    let phase: 'truncate' | 'expire_then_unavailable' | 'recovered' = 'truncate';
    const targetEntry = makeEntry('c-1001', 1, 'draft body', 'participants');
    const panel = await mountRealPanel({
      listFn: async (req) => {
        requestedCursors.push(req.cursor);
        if (phase === 'truncate') {
          const pageNum = req.cursor ? Number(req.cursor.replace('C', '')) : 1;
          return {
            viewId: `v-${pageNum}`,
            accessVersion: 'av-1',
            scope,
            entries: [makeEntry(`p-${pageNum}`, 1, 'other', 'participants')],
            nextCursor: `C${pageNum + 1}`,
            capabilities: {
              commentAudiences: ['participants'],
              maxCommentBytes: 8192,
            },
          };
        }
        if (phase === 'expire_then_unavailable') {
          if (req.cursor === 'C21') {
            throw Object.assign(new Error('expired'), { code: 'CURSOR_EXPIRED' });
          }
          throw Object.assign(new Error('unavailable'), { code: 'UNAVAILABLE' });
        }
        return {
          viewId: 'v-recovered',
          accessVersion: 'av-2',
          scope,
          entries: [makeEntry('c-1001', 2, 'v2 body', 'participants')],
          nextCursor: null,
          capabilities: {
            commentAudiences: ['participants'],
            maxCommentBytes: 8192,
          },
        };
      },
      updateCommentFn: async () => {
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
      deleteCommentFn: async () => ({}),
    });
    try {
      const actions = panel.getElement().entryActions?.(targetEntry) ?? [];
      actions.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-1001' });
      await panel.harness.flush();

      const saveBtn = findTimelineVNodes(
        panel.harness.current,
        (n) => n.props?.['data-testid'] === 'timeline-comment-edit-save'
      )[0];
      assert.ok(saveBtn);
      (saveBtn.props!.onClick as () => void)();
      await panel.harness.flush();

      let reloadBtn = findTimelineVNodes(
        panel.harness.current,
        (n) => n.props?.['data-testid'] === 'timeline-comment-conflict-reload'
      )[0];
      assert.ok(reloadBtn);
      assert.match(extractTimelineText(reloadBtn), /さらに探索/);

      // Step 2: C21 expires -> reset hits UNAVAILABLE
      phase = 'expire_then_unavailable';
      requestedCursors.length = 0;
      (reloadBtn.props!.onClick as () => void)();
      await panel.harness.flush();
      assert.deepEqual(requestedCursors, ['C21', undefined]);

      // Button must revert to 再読込 (never keep expired C21)
      reloadBtn = findTimelineVNodes(
        panel.harness.current,
        (n) => n.props?.['data-testid'] === 'timeline-comment-conflict-reload'
      )[0];
      assert.ok(reloadBtn);
      assert.match(extractTimelineText(reloadBtn), /再読込/);

      // Step 3: Next reload starts from head (cursor: undefined) and resolves v2
      phase = 'recovered';
      requestedCursors.length = 0;
      (reloadBtn.props!.onClick as () => void)();
      await panel.harness.flush();
      assert.deepEqual(requestedCursors, [undefined]);
      const latestNode = findTimelineVNodes(
        panel.harness.current,
        (n) => n.props?.['data-testid'] === 'timeline-comment-conflict-latest'
      )[0];
      assert.ok(latestNode);
      assert.match(extractTimelineText(latestNode), /v2 body/);
    } finally {
      panel.cleanup();
    }
  }

  // R15-01 real TSX: concurrent delete B pending + delete C narrows audience -> A's edit cleared,
  // re-selecting stale row A is blocked, and completing B forces immediate refresh!
  {
    let resolveDeleteB!: () => void;
    const entryA = makeEntry('c-int-A', 1, 'secret internal', 'internal');
    const entryB = makeEntry('c-pub-B', 1, 'pub B', 'participants');
    const entryC = makeEntry('c-pub-C', 1, 'pub C', 'participants');
    const panel = await mountRealPanel({
      listFn: async () => ({
        viewId: 'v-narrowed',
        accessVersion: 'av-narrowed',
        scope,
        entries: [makeEntry('c-pub-C', 2, 'pub C v2', 'participants')],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['participants'],
          maxCommentBytes: 8192,
        },
      }),
      updateCommentFn: async () => ({}),
      deleteCommentFn: (id) => {
        if (id === 'c-pub-B') {
          return new Promise((resolve) => {
            resolveDeleteB = () => resolve({});
          });
        }
        return Promise.reject(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
      },
    });
    try {
      const actionsA = panel.getElement().entryActions?.(entryA) ?? [];
      const actionsB = panel.getElement().entryActions?.(entryB) ?? [];
      const actionsC = panel.getElement().entryActions?.(entryC) ?? [];

      // 1. Edit internal comment A
      actionsA.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int-A' });
      await panel.harness.flush();
      assert.ok(
        findTimelineVNodes(
          panel.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        )[0]
      );

      // 2. Start deleting participants comment B (response pending)
      const deleteBPromise = actionsB.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-B' });
      await panel.harness.flush();

      // 3. Delete participants comment C -> 409 -> narrows audience to ['participants']
      await actionsC.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-C' });
      await panel.harness.flush();

      // 4. Edit box A is cleared
      assert.equal(
        findTimelineVNodes(
          panel.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );

      // 5. While B is still pending, stale row A MUST NOT reopen internal edit draft
      actionsA.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int-A' });
      await panel.harness.flush();
      assert.equal(
        findTimelineVNodes(
          panel.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );

      // 6. Finish B -> refresh MUST fire immediately and edit box remains closed
      resolveDeleteB();
      await deleteBPromise;
      await panel.harness.flush();
      assert.equal(panel.getRefreshCount(), 1);
      assert.equal(
        findTimelineVNodes(
          panel.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );
    } finally {
      panel.cleanup();
    }
  }
});

test('R16-01 & R16-02: real TimelineKitPanel + TimelineController blocks stale wider probe until ready and restores internal edit after re-grant', async () => {
  const { createMockReact, mountHook } = await import(
    './helpers/react-hook-harness'
  );
  const conflictMod = await import('../src/lib/timeline-comment-conflict');
  const commentsApiMod = await import('../src/lib/files-api/comments-activity');
  const panelPath = path.join(process.cwd(), 'src/components/TimelineKitPanel.tsx');
  const noopIcon = () => null;
  const jsxFactory = (type: unknown, props: Record<string, unknown> | null) => ({
    type,
    props: props ?? {},
  });
  const controllerEntryUrl = pathToFileURL(
    path.join(process.cwd(), 'node_modules/@timelinekit/core/dist/controller/index.js')
  ).href;
  const loadEsm = new Function('u', 'return import(u)') as (
    u: string
  ) => Promise<typeof TimelineControllerMod>;
  const { createTimelineController } = await loadEsm(controllerEntryUrl);

  const scope = {
    tenantId: 't-1',
    subject: { type: 'file' as const, id: 'f-1' },
  };
  const makeEntry = (
    id: string,
    version: number,
    text: string,
    audience: 'internal' | 'participants'
  ) => ({
    schemaVersion: 1 as const,
    id,
    scope,
    projectionVersion: version,
    family: 'comment' as const,
    eventType: 'comment.created' as const,
    recordedAt: '2026-12-28T07:00:00.000Z',
    audience,
    actor: { kind: 'user' as const, id: 'u1', label: 'Alice' },
    summary: 'Comment',
    source: { name: 'files' },
    contentState: 'visible' as const,
    content: {
      kind: 'comment' as const,
      body: { format: 'plain' as const, text },
    },
  });

  const mountWithRealController = async (opts: {
    providerList: (req: { cursor?: string; limit: number }) => Promise<unknown>;
    deleteCommentFn: (id: string, version: number) => Promise<unknown>;
  }) => {
    const reactRuntime = createMockReact();
    let refCallCount = 0;
    const listeners = new Map<string, Array<() => void>>();
    let refreshCount = 0;
    const controller = createTimelineController({
      provider: {
        list: opts.providerList,
      } as unknown as Parameters<typeof TimelineControllerMod.createTimelineController>[0]['provider'],
      context: { scope, viewerKey: 'u1:owner:member' },
      createSubmissionId: () => 'sub-1',
      pageSize: 20,
    });
    let mountedEl: {
      className: string;
      submissionController: typeof controller | null;
      configure: () => void;
      setContext: () => void;
      setAttribute: () => void;
      addEventListener: (event: string, cb: () => void) => void;
      removeEventListener: (event: string, cb: () => void) => void;
      refresh: () => void;
      destroy: () => void;
      remove: () => void;
      entryActions?: (entry: unknown) => Array<{
        id: string;
        label: string;
        onSelect: (arg: { entryId: string }) => unknown;
      }> | null;
    } | null = null;
    const prevDocDesc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      writable: true,
      value: {
        createElement: () => {
          mountedEl = {
            className: '',
            submissionController: controller,
            configure: () => undefined,
            setContext: () => undefined,
            setAttribute: () => undefined,
            addEventListener: (event, cb) => {
              const arr = listeners.get(event) ?? [];
              arr.push(cb);
              listeners.set(event, arr);
            },
            removeEventListener: () => undefined,
            refresh: () => {
              refreshCount += 1;
              void controller.refresh();
            },
            destroy: () => {
              controller.destroy();
            },
            remove: () => undefined,
          };
          return mountedEl;
        },
      },
    });
    const restoreDoc = () => {
      if (prevDocDesc) {
        Object.defineProperty(globalThis, 'document', prevDocDesc);
      } else {
        delete (globalThis as { document?: unknown }).document;
      }
    };
    const customReact = {
      ...reactRuntime.react,
      useRef: <T,>(initial: T) => {
        const idx = refCallCount;
        refCallCount += 1;
        return reactRuntime.react.useRef(
          idx === 0 ? ({ replaceChildren: () => undefined } as unknown as T) : initial
        );
      },
    };
    const mod = loadTimelineTsxWithMocks<
      typeof import('../src/components/TimelineKitPanel')
    >(panelPath, {
      react: customReact,
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@timelinekit/element/define': {},
      '@timelinekit/element/locales/ja': { ja: {} },
      '@/lib/files-api/core': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
      },
      '@/lib/files-api/comments-activity': {
        ...commentsApiMod,
        updateComment: async () => ({}),
        deleteComment: opts.deleteCommentFn,
      },
      '@/lib/files-api/timeline-provider': {
        createFilesTimelineProvider: () => ({
          list: opts.providerList,
        }),
      },
      '@/lib/timeline-comment-conflict': conflictMod,
    });
    const harness = mountHook(
      () =>
        mod.TimelineKitPanel({
          mode: 'comments',
          itemType: 'file',
          itemId: 'f-1',
          tenantId: 't-1',
          currentUserId: 'u1',
          effectiveRole: 'owner',
        }),
      undefined,
      reactRuntime
    );
    await harness.flush();
    return {
      controller,
      harness,
      getElement: () => mountedEl!,
      getRefreshCount: () => refreshCount,
      cleanup: () => {
        harness.unmount();
        controller.destroy();
        restoreDoc();
      },
    };
  };

  // R16-01: B's older wider probe (participants+internal) arriving after C's narrowed probe (participants)
  // MUST NOT allow reopening stale internal row A while controller refresh is still loading.
  {
    const entryA = makeEntry('c-int-A', 1, 'secret internal', 'internal');
    const entryB = makeEntry('c-pub-B', 1, 'pub B', 'participants');
    const entryC = makeEntry('c-pub-C', 1, 'pub C', 'participants');
    let listCallCount = 0;
    let resolveProbeB!: (page: unknown) => void;
    let resolveProbeC!: (page: unknown) => void;
    let resolveControllerRefresh!: (page: unknown) => void;
    let deleteCalls = 0;

    const p = await mountWithRealController({
      providerList: () => {
        listCallCount += 1;
        if (listCallCount === 1) {
          return Promise.resolve({
            viewId: 'v-1',
            accessVersion: 'av-1',
            scope,
            entries: [entryA, entryB, entryC],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants', 'internal'],
              maxCommentBytes: 8192,
            },
          });
        }
        if (listCallCount === 2) {
          return new Promise((res) => {
            resolveProbeB = res;
          });
        }
        if (listCallCount === 3) {
          return new Promise((res) => {
            resolveProbeC = res;
          });
        }
        if (listCallCount === 4) {
          return new Promise((res) => {
            resolveControllerRefresh = res;
          });
        }
        return Promise.resolve({
          viewId: `v-final-${listCallCount}`,
          accessVersion: 'av-2',
          scope,
          entries: [makeEntry('c-pub-B', 2, 'pub B v2', 'participants')],
          nextCursor: null,
          capabilities: {
            commentAudiences: ['participants'],
            maxCommentBytes: 8192,
          },
        });
      },
      deleteCommentFn: async () => {
        deleteCalls += 1;
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();

      const actionsA = p.getElement().entryActions?.(entryA) ?? [];
      const actionsB = p.getElement().entryActions?.(entryB) ?? [];
      const actionsC = p.getElement().entryActions?.(entryC) ?? [];

      actionsA.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int-A' });
      await p.harness.flush();

      const delB = actionsB.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-B' });
      const delC = actionsC.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();

      // C returns FIRST narrowed to ['participants']
      resolveProbeC({
        viewId: 'v-narrow',
        accessVersion: 'av-2',
        scope,
        entries: [makeEntry('c-pub-C', 2, 'pub C v2', 'participants')],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['participants'],
          maxCommentBytes: 8192,
        },
      });
      await delC;
      await p.harness.flush();
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );

      // B returns SECOND with STALE wider ['participants', 'internal'] -> triggers controller.refresh() (loading)
      resolveProbeB({
        viewId: 'v-stale',
        accessVersion: 'av-1',
        scope,
        entries: [entryA, makeEntry('c-pub-B', 2, 'pub B v2', 'participants')],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['participants', 'internal'],
          maxCommentBytes: 8192,
        },
      });
      await delB;
      await p.harness.flush();
      assert.equal(p.getRefreshCount(), 1);
      assert.equal(p.controller.getState().phase, 'loading');

      // While controller is still loading with stale c-int-A, BOTH edit and delete on A MUST be rejected!
      actionsA.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int-A' });
      const deletesBeforeAttempt = deleteCalls;
      await actionsA.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-int-A' });
      await p.harness.flush();
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );
      assert.equal(deleteCalls, deletesBeforeAttempt);

      resolveControllerRefresh({
        viewId: 'v-final',
        accessVersion: 'av-2',
        scope,
        entries: [makeEntry('c-pub-B', 2, 'pub B v2', 'participants')],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['participants'],
          maxCommentBytes: 8192,
        },
      });
      await p.harness.flush();
      assert.equal(p.controller.getState().phase, 'ready');
    } finally {
      p.cleanup();
    }
  }

  // R16-02: Same viewer & scope downgraded -> re-granted on refresh => internal comment becomes editable again
  {
    let serverState = {
      viewId: 'v-down',
      accessVersion: 'av-1',
      audiences: ['participants'] as Array<'participants' | 'internal'>,
      entries: [makeEntry('c-pub-1', 1, 'pub', 'participants')],
    };
    const internalNew = makeEntry('c-int-new', 1, 'restored internal', 'internal');
    const p = await mountWithRealController({
      providerList: async () => ({
        viewId: serverState.viewId,
        accessVersion: serverState.accessVersion,
        scope,
        entries: serverState.entries,
        nextCursor: null,
        capabilities: {
          commentAudiences: serverState.audiences,
          maxCommentBytes: 8192,
        },
      }),
      deleteCommentFn: async () => ({}),
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();
      assert.equal(p.controller.getState().phase, 'ready');

      // Re-grant internal access and refresh controller
      serverState = {
        viewId: 'v-up',
        accessVersion: 'av-2',
        audiences: ['participants', 'internal'],
        entries: [internalNew, makeEntry('c-pub-1', 1, 'pub', 'participants')],
      };
      await p.controller.refresh();
      await p.harness.flush();
      assert.equal(p.controller.getState().phase, 'ready');

      const actions = p.getElement().entryActions?.(internalNew) ?? [];
      actions.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int-new' });
      await p.harness.flush();
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        1
      );
    } finally {
      p.cleanup();
    }
  }

  // R17-01: Earlier controller.refresh() finishing with stale ['participants','internal'] while B is pending
  // MUST NOT clear pending audience narrowing or re-enable edit/delete on internal comment A.
  {
    const entryA = makeEntry('c-int-A', 1, 'secret internal', 'internal');
    const entryB = makeEntry('c-pub-B', 1, 'pub B', 'participants');
    const entryC = makeEntry('c-pub-C', 1, 'pub C', 'participants');
    let listCallCount = 0;
    let resolveEarlierRefresh!: (page: unknown) => void;
    let resolveProbeB!: (page: unknown) => void;
    let resolveProbeC!: (page: unknown) => void;
    let deleteCalls = 0;

    const p = await mountWithRealController({
      providerList: () => {
        listCallCount += 1;
        if (listCallCount === 1) {
          return Promise.resolve({
            viewId: 'v-1',
            accessVersion: 'av-1',
            scope,
            entries: [entryA, entryB, entryC],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants', 'internal'],
              maxCommentBytes: 8192,
            },
          });
        }
        if (listCallCount === 2) {
          return new Promise((res) => {
            resolveProbeB = res;
          });
        }
        if (listCallCount === 3) {
          return new Promise((res) => {
            resolveProbeC = res;
          });
        }
        if (listCallCount === 4) {
          return new Promise((res) => {
            resolveEarlierRefresh = res;
          });
        }
        return Promise.resolve({
          viewId: `v-final-${listCallCount}`,
          accessVersion: 'av-2',
          scope,
          entries: [makeEntry('c-pub-B', 2, 'pub B v2', 'participants')],
          nextCursor: null,
          capabilities: {
            commentAudiences: ['participants'],
            maxCommentBytes: 8192,
          },
        });
      },
      deleteCommentFn: async () => {
        deleteCalls += 1;
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();

      const actionsA = p.getElement().entryActions?.(entryA) ?? [];
      const actionsB = p.getElement().entryActions?.(entryB) ?? [];
      const actionsC = p.getElement().entryActions?.(entryC) ?? [];

      actionsA.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int-A' });
      await p.harness.flush();
      const delB = actionsB.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-B' });
      const delC = actionsC.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();

      // Start an earlier controller.refresh() BEFORE narrowing is observed
      const earlierRefresh = p.controller.refresh();
      await p.harness.flush();

      // C returns narrowed ['participants'] -> closes edit A & records required listGen > earlierRefresh
      resolveProbeC({
        viewId: 'v-narrow',
        accessVersion: 'av-2',
        scope,
        entries: [makeEntry('c-pub-C', 2, 'pub C v2', 'participants')],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['participants'],
          maxCommentBytes: 8192,
        },
      });
      await delC;
      await p.harness.flush();
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );

      // Earlier refresh finishes with STALE ['participants', 'internal'] while B is still pending
      resolveEarlierRefresh({
        viewId: 'v-stale-refresh',
        accessVersion: 'av-1',
        scope,
        entries: [entryA, entryB, entryC],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['participants', 'internal'],
          maxCommentBytes: 8192,
        },
      });
      await earlierRefresh;
      await p.harness.flush();

      // Fresh actions on A MUST STILL block edit and delete!
      const freshActionsA = p.getElement().entryActions?.(entryA) ?? [];
      freshActionsA.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int-A' });
      const deletesBefore = deleteCalls;
      await freshActionsA.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-int-A' });
      await p.harness.flush();
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );
      assert.equal(deleteCalls, deletesBefore);

      // Finish B -> forced security refresh runs and purges internal A
      resolveProbeB({
        viewId: 'v-final-probe',
        accessVersion: 'av-2',
        scope,
        entries: [makeEntry('c-pub-B', 2, 'pub B v2', 'participants')],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['participants'],
          maxCommentBytes: 8192,
        },
      });
      await delB;
      await p.harness.flush();
      assert.equal(p.getRefreshCount(), 1);
      assert.equal(
        p.controller.getState().entries.some((e) => e.id === 'c-int-A'),
        false
      );
    } finally {
      p.cleanup();
    }
  }

  // R17-02: Editing participants B while deleting participants C observes narrowing -> MUST still refresh and purge internal A!
  {
    const entryA = makeEntry('c-int-A', 1, 'secret internal', 'internal');
    const entryB = makeEntry('c-pub-B', 1, 'pub B', 'participants');
    const entryC = makeEntry('c-pub-C', 1, 'pub C', 'participants');
    let listCallCount = 0;

    const p = await mountWithRealController({
      providerList: async () => {
        listCallCount += 1;
        if (listCallCount === 1) {
          return {
            viewId: 'v-1',
            accessVersion: 'av-1',
            scope,
            entries: [entryA, entryB, entryC],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants', 'internal'],
              maxCommentBytes: 8192,
            },
          };
        }
        return {
          viewId: `v-narrow-${listCallCount}`,
          accessVersion: 'av-2',
          scope,
          entries: [entryB, makeEntry('c-pub-C', 2, 'pub C v2', 'participants')],
          nextCursor: null,
          capabilities: {
            commentAudiences: ['participants'],
            maxCommentBytes: 8192,
          },
        };
      },
      deleteCommentFn: async () => {
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();
      assert.equal(
        p.controller.getState().entries.some((e) => e.id === 'c-int-A'),
        true
      );

      // Edit participants comment B (still permitted), then delete participants comment C -> 409 narrowed
      const actionsB = p.getElement().entryActions?.(entryB) ?? [];
      const actionsC = p.getElement().entryActions?.(entryC) ?? [];
      actionsB.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-pub-B' });
      await p.harness.flush();
      await actionsC.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();

      assert.equal(p.getRefreshCount(), 1);
      assert.equal(p.controller.getState().accessVersion, 'av-2');
      assert.equal(
        p.controller.getState().entries.some((e) => e.id === 'c-int-A'),
        false
      );
    } finally {
      p.cleanup();
    }
  }

  // R18-01: Audience narrowing masks stale rows while refreshing and revokes session on UNAVAILABLE / RATE_LIMITED
  for (const failureCode of ['UNAVAILABLE', 'RATE_LIMITED'] as const) {
    const entryA = makeEntry('c-int-A', 1, 'secret internal', 'internal');
    const entryB = makeEntry('c-pub-B', 1, 'pub B', 'participants');
    const entryC = makeEntry('c-pub-C', 1, 'pub C', 'participants');
    let listCallCount = 0;
    let rejectForcedRefresh!: (err: unknown) => void;

    const p = await mountWithRealController({
      providerList: () => {
        listCallCount += 1;
        if (listCallCount === 1) {
          return Promise.resolve({
            viewId: 'v-1',
            accessVersion: 'av-1',
            scope,
            entries: [entryA, entryB, entryC],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants', 'internal'],
              maxCommentBytes: 8192,
            },
          });
        }
        if (listCallCount === 2) {
          return Promise.resolve({
            viewId: 'v-narrow-2',
            accessVersion: 'av-2',
            scope,
            entries: [entryB, makeEntry('c-pub-C', 2, 'pub C v2', 'participants')],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants'],
              maxCommentBytes: 8192,
            },
          });
        }
        return new Promise((_res, rej) => {
          rejectForcedRefresh = rej;
        });
      },
      deleteCommentFn: async () => {
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();

      const actionsB = p.getElement().entryActions?.(entryB) ?? [];
      const actionsC = p.getElement().entryActions?.(entryC) ?? [];
      actionsB.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-pub-B' });
      await p.harness.flush();

      await actionsC.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();

      // While forced refresh is pending: refreshing banner visible and host div hidden
      assert.equal(p.getRefreshCount(), 1);
      assert.equal(p.controller.getState().phase, 'loading');
      assert.ok(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-audience-refreshing'
        )[0]
      );
      const maskedHost = findTimelineVNodes(
        p.harness.current,
        (n) => n.type === 'div' && n.props?.hidden === true
      )[0];
      assert.ok(maskedHost);

      // Forced refresh fails with UNAVAILABLE / RATE_LIMITED -> session revoked & stale entries wiped
      rejectForcedRefresh(
        Object.assign(new Error(`failed ${failureCode}`), { code: failureCode })
      );
      await p.harness.flush();

      assert.equal(p.controller.getState().phase, 'destroyed');
      assert.equal(p.controller.getState().entries.length, 0);
      assert.ok(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-access-revoked'
        )[0]
      );
      assert.ok(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-access-revoked-reload'
        )[0]
      );
    } finally {
      p.cleanup();
    }
  }

  // R19-02: Deleting comment C (409 -> found_deleted) while editing comment B
  // preserves B's draft, blocks re-editing/re-deleting C immediately, and refreshes once when B's edit ends.
  {
    const entryB = makeEntry('c-pub-B', 1, 'pub B', 'participants');
    const entryC = makeEntry('c-pub-C', 1, 'pub C', 'participants');
    const deletedC = {
      schemaVersion: 1 as const,
      id: 'c-pub-C',
      scope,
      projectionVersion: 2,
      family: 'comment' as const,
      eventType: 'comment.created' as const,
      recordedAt: '2026-12-28T07:00:00.000Z',
      audience: 'participants' as const,
      actor: { kind: 'user' as const, id: 'u1', label: 'Alice' },
      summary: 'Comment deleted',
      source: { name: 'files' },
      contentState: 'deleted' as const,
    };

    // Validate the deleted DTO against TimelineKit's real page validator
    const validateEntryUrl = pathToFileURL(
      path.join(process.cwd(), 'node_modules/@timelinekit/core/dist/validate.js')
    ).href;
    const validateMod = (await loadEsm(validateEntryUrl)) as unknown as {
      validateTimelinePage: (
        page: unknown
      ) => { ok: boolean; error?: unknown };
    };
    const deletedPage = {
      viewId: 'v-del-probe',
      accessVersion: 'av-2',
      scope,
      entries: [entryB, deletedC],
      nextCursor: null,
      capabilities: {
        commentAudiences: ['participants'],
        maxCommentBytes: 8192,
      },
    };
    const validation = validateMod.validateTimelinePage(deletedPage);
    assert.equal(
      validation.ok,
      true,
      `deletedPage must pass validateTimelinePage: ${JSON.stringify(validation)}`
    );

    let listCallCount = 0;
    let deleteCallCount = 0;
    const p = await mountWithRealController({
      providerList: async () => {
        listCallCount += 1;
        if (listCallCount === 1) {
          return {
            viewId: 'v-1',
            accessVersion: 'av-1',
            scope,
            entries: [entryB, entryC],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants'],
              maxCommentBytes: 8192,
            },
          };
        }
        return deletedPage;
      },
      deleteCommentFn: async () => {
        deleteCallCount += 1;
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();

      const actionsB = p.getElement().entryActions?.(entryB) ?? [];
      const actionsC = p.getElement().entryActions?.(entryC) ?? [];
      actionsB.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-pub-B' });
      await p.harness.flush();

      await actionsC.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();

      // 1. B's edit draft stays open and refresh has NOT run yet
      assert.equal(p.getRefreshCount(), 0);
      const editInputWhileEditingB = findTimelineVNodes(
        p.harness.current,
        (n) => n.props?.['data-testid'] === 'timeline-comment-edit-input'
      )[0];
      assert.ok(editInputWhileEditingB);
      assert.equal(editInputWhileEditingB.props?.value, 'pub B');

      // 2. C is immediately blocked from edit & delete (both resolver and stale callbacks)
      assert.equal(p.getElement().entryActions?.(entryC), null);
      const prevDeleteCount = deleteCallCount;
      await actionsC.find((a) => a.id === 'delete')!.onSelect({ entryId: 'c-pub-C' });
      actionsC.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();
      assert.equal(deleteCallCount, prevDeleteCount);
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-input'
        )[0]?.props?.value,
        'pub B'
      );

      // 3. Cancel B's edit -> triggers exactly 1 refresh, removing C from visible entries
      const cancelBtn = findTimelineVNodes(
        p.harness.current,
        (n) => n.type === 'button' && typeof n.props?.onClick === 'function' && n.props?.['data-testid'] !== 'timeline-comment-edit-save'
      ).find((btn) => {
        const kids = btn.props?.children;
        return JSON.stringify(kids ?? '').includes('キャンセル');
      });
      assert.ok(cancelBtn, 'cancel button for edit box should exist');
      (cancelBtn.props!.onClick as () => void)();
      await p.harness.flush();

      assert.equal(p.getRefreshCount(), 1);
      const refreshedC = p.controller.getState().entries.find((e) => e.id === 'c-pub-C');
      assert.equal(refreshedC?.contentState, 'deleted');
      assert.equal(p.getElement().entryActions?.(entryC), null);
      actionsC.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );
    } finally {
      p.cleanup();
    }
  }

  // R20-03: Delete 409 -> audience_revoked -> forced refresh -> re-grant same comment ID A
  // => A MUST NOT be stuck in confirmedDeletedIdsRef and MUST remain editable & deletable!
  {
    const entryA = makeEntry('c-int-A', 1, 'secret internal', 'internal');
    const entryB = makeEntry('c-pub-B', 1, 'pub B', 'participants');
    let serverMode: 'initial' | 'narrowed' | 'restored' = 'initial';
    let listCallCount = 0;
    let deleteCallCount = 0;

    const p = await mountWithRealController({
      providerList: async () => {
        listCallCount += 1;
        if (serverMode === 'initial') {
          return {
            viewId: `v-init-${listCallCount}`,
            accessVersion: 'av-1',
            scope,
            entries: [entryA, entryB],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants', 'internal'],
              maxCommentBytes: 8192,
            },
          };
        }
        if (serverMode === 'narrowed') {
          return {
            viewId: `v-narrow-${listCallCount}`,
            accessVersion: 'av-2',
            scope,
            entries: [entryB],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants'],
              maxCommentBytes: 8192,
            },
          };
        }
        return {
          viewId: `v-restored-${listCallCount}`,
          accessVersion: 'av-3',
          scope,
          entries: [entryA, entryB],
          nextCursor: null,
          capabilities: {
            commentAudiences: ['participants', 'internal'],
            maxCommentBytes: 8192,
          },
        };
      },
      deleteCommentFn: async () => {
        deleteCallCount += 1;
        if (deleteCallCount === 1) {
          serverMode = 'narrowed';
          throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
        }
        return {};
      },
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();

      // 1. Delete internal comment A -> 409 -> probe returns narrowed participants-only -> forced refresh removes A
      const initialActionsA = p.getElement().entryActions?.(entryA) ?? [];
      await initialActionsA
        .find((a) => a.id === 'delete')!
        .onSelect({ entryId: 'c-int-A' });
      await p.harness.flush();
      assert.equal(p.getRefreshCount(), 1);
      assert.equal(
        p.controller.getState().entries.some((e) => e.id === 'c-int-A'),
        false
      );

      // 2. Same viewer & scope: re-grant internal access returning the SAME comment ID c-int-A
      serverMode = 'restored';
      await p.controller.refresh();
      await p.harness.flush();

      const restoredActionsA = p.getElement().entryActions?.(entryA);
      assert.ok(restoredActionsA, 'restored comment A must expose actions');
      assert.equal(restoredActionsA.length, 2);

      // Edit works
      restoredActionsA.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-int-A' });
      await p.harness.flush();
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        1
      );

      // Close edit, then delete works again
      const cancelBtn = findTimelineVNodes(
        p.harness.current,
        (n) =>
          n.type === 'button' &&
          typeof n.props?.onClick === 'function' &&
          n.props?.['data-testid'] !== 'timeline-comment-edit-save'
      ).find((btn) => JSON.stringify(btn.props?.children ?? '').includes('キャンセル'));
      assert.ok(cancelBtn);
      (cancelBtn.props!.onClick as () => void)();
      await p.harness.flush();

      await restoredActionsA
        .find((a) => a.id === 'delete')!
        .onSelect({ entryId: 'c-int-A' });
      await p.harness.flush();
      assert.equal(deleteCallCount, 2);
    } finally {
      p.cleanup();
    }
  }

  // R21-03: After delete 409 -> probe sees v2 (same audience) -> controller refresh fails
  // (UNAVAILABLE / RATE_LIMITED), stale v1 MUST remain blocked until a ready && !stale refresh succeeds.
  for (const failureCode of ['UNAVAILABLE', 'RATE_LIMITED'] as const) {
    const entryCv1 = makeEntry('c-pub-C', 1, 'pub C v1', 'participants');
    const entryCv2 = makeEntry('c-pub-C', 2, 'pub C v2', 'participants');
    let listCallCount = 0;
    let deleteCallCount = 0;
    let recoverRefresh = false;

    const p = await mountWithRealController({
      providerList: async () => {
        listCallCount += 1;
        if (listCallCount === 1) {
          return {
            viewId: 'v-1',
            accessVersion: 'av-1',
            scope,
            entries: [entryCv1],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants'],
              maxCommentBytes: 8192,
            },
          };
        }
        if (listCallCount === 2) {
          return {
            viewId: 'v-probe-2',
            accessVersion: 'av-2',
            scope,
            entries: [entryCv2],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants'],
              maxCommentBytes: 8192,
            },
          };
        }
        if (!recoverRefresh) {
          throw Object.assign(new Error(`refresh failed ${failureCode}`), {
            code: failureCode,
          });
        }
        return {
          viewId: 'v-recovered-3',
          accessVersion: 'av-3',
          scope,
          entries: [entryCv2],
          nextCursor: null,
          capabilities: {
            commentAudiences: ['participants'],
            maxCommentBytes: 8192,
          },
        };
      },
      deleteCommentFn: async () => {
        deleteCallCount += 1;
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();

      const actionsCv1 = p.getElement().entryActions?.(entryCv1) ?? [];
      await actionsCv1
        .find((a) => a.id === 'delete')!
        .onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();

      assert.equal(p.controller.getState().phase, 'error');
      assert.equal(p.controller.getState().stale, true);

      // While stale after failed refresh: BOTH entryActions and stale callbacks are blocked!
      assert.equal(p.getElement().entryActions?.(entryCv1), null);
      actionsCv1.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-pub-C' });
      await actionsCv1
        .find((a) => a.id === 'delete')!
        .onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();
      assert.equal(deleteCallCount, 1);
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
        ).length,
        0
      );

      // Once a fresh ready && !stale refresh completes with v2, actions are restored!
      recoverRefresh = true;
      await p.controller.refresh();
      await p.harness.flush();
      assert.equal(p.controller.getState().phase, 'ready');
      assert.equal(p.controller.getState().stale, false);
      const restoredActions = p.getElement().entryActions?.(entryCv2);
      assert.ok(restoredActions);
      assert.equal(restoredActions.length, 2);
    } finally {
      p.cleanup();
    }
  }

  // R22-02: Real subscriber-order simulation matching @timelinekit/element/dist/runtime.js + view.js:
  // Runtime subscriber #1 renders rows BEFORE host subscriber clears conflictedCommentIdsRef, and ONLY
  // rebuilds existing row buttons when el.entryActions reference changes (`replaceSettings`).
  for (const modeCase of ['same_v1_refresh', 'fail_then_recover_v2'] as const) {
    const entryCv1 = makeEntry('c-pub-C', 1, 'pub C v1', 'participants');
    const entryCv2 = makeEntry('c-pub-C', 2, 'pub C v2', 'participants');
    let listCallCount = 0;
    let deleteCallCount = 0;
    let recover = false;

    const reactRuntime = createMockReact();
    let refCallCount = 0;
    const listeners = new Map<string, Array<() => void>>();
    let refreshCount = 0;
    let currentEntryActions:
      | ((entry: unknown) => Array<{ id: string; label: string; onSelect: (arg: { entryId: string }) => unknown }> | null)
      | null = null;
    const renderedRowButtons = new Map<string, Array<{ id: string; label: string; onSelect: (arg: { entryId: string }) => unknown }>>();
    const renderedRowKeys = new Map<string, string>();
    const controller = createTimelineController({
      provider: {
        list: async () => {
          listCallCount += 1;
          if (listCallCount === 1) {
            return {
              viewId: 'v-1',
              accessVersion: 'av-1',
              scope,
              entries: [entryCv1],
              nextCursor: null,
              capabilities: {
                commentAudiences: ['participants'],
                maxCommentBytes: 8192,
              },
            };
          }
          if (modeCase === 'fail_then_recover_v2' && !recover) {
            throw Object.assign(new Error('UNAVAILABLE'), { code: 'UNAVAILABLE' });
          }
          return {
            viewId: `v-final-${listCallCount}`,
            accessVersion: 'av-3',
            scope,
            entries: [modeCase === 'same_v1_refresh' ? entryCv1 : entryCv2],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants'],
              maxCommentBytes: 8192,
            },
          };
        },
      } as unknown as Parameters<typeof TimelineControllerMod.createTimelineController>[0]['provider'],
      context: { scope, viewerKey: 'u1:owner:member' },
      createSubmissionId: () => 'sub-r22-02',
      pageSize: 20,
    });
    // Subscriber #1 (TimelineView): caches row by id+projectionVersion, ONLY rebuilds controls on entryActions ref change
    const unsubView = controller.subscribe((state) => {
      for (const entry of state.entries) {
        const key = `${entry.id}\u0000${entry.projectionVersion}`;
        if (renderedRowKeys.get(entry.id) !== key) {
          renderedRowKeys.set(entry.id, key);
          renderedRowButtons.set(
            entry.id,
            currentEntryActions?.(entry) ?? []
          );
        }
      }
    });
    const rebuildAllRowControls = () => {
      for (const entry of controller.getState().entries) {
        renderedRowButtons.set(entry.id, currentEntryActions?.(entry) ?? []);
      }
    };
    const mountedEl = {
      className: '',
      submissionController: controller,
      configure: () => undefined,
      setContext: () => undefined,
      setAttribute: () => undefined,
      addEventListener: (event: string, cb: () => void) => {
        const arr = listeners.get(event) ?? [];
        arr.push(cb);
        listeners.set(event, arr);
      },
      removeEventListener: () => undefined,
      refresh: () => {
        refreshCount += 1;
        void controller.refresh();
      },
      destroy: () => controller.destroy(),
      remove: () => undefined,
    };
    Object.defineProperty(mountedEl, 'entryActions', {
      get: () => currentEntryActions,
      set: (next) => {
        if (currentEntryActions !== next) {
          currentEntryActions = next;
          rebuildAllRowControls();
        }
      },
    });
    const prevDocDesc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      writable: true,
      value: { createElement: () => mountedEl },
    });
    const customReact = {
      ...reactRuntime.react,
      useRef: <T,>(initial: T) => {
        const idx = refCallCount;
        refCallCount += 1;
        return reactRuntime.react.useRef(
          idx === 0 ? ({ replaceChildren: () => undefined } as unknown as T) : initial
        );
      },
    };
    const mod = loadTimelineTsxWithMocks<
      typeof import('../src/components/TimelineKitPanel')
    >(panelPath, {
      react: customReact,
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@timelinekit/element/define': {},
      '@timelinekit/element/locales/ja': { ja: {} },
      '@/lib/files-api/core': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
      },
      '@/lib/files-api/comments-activity': {
        ...commentsApiMod,
        updateComment: async () => ({}),
        deleteComment: async () => {
          deleteCallCount += 1;
          throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
        },
      },
      '@/lib/files-api/timeline-provider': {
        createFilesTimelineProvider: () => ({
          list: controller.getState().entries.length
            ? async () => ({
                viewId: 'v-probe-2',
                accessVersion: 'av-2',
                scope,
                entries: [modeCase === 'same_v1_refresh' ? entryCv1 : entryCv2],
                nextCursor: null,
                capabilities: {
                  commentAudiences: ['participants'],
                  maxCommentBytes: 8192,
                },
              })
            : async () => ({
                viewId: 'v-1',
                accessVersion: 'av-1',
                scope,
                entries: [entryCv1],
                nextCursor: null,
                capabilities: {
                  commentAudiences: ['participants'],
                  maxCommentBytes: 8192,
                },
              }),
        }),
      },
      '@/lib/timeline-comment-conflict': conflictMod,
    });
    const harness = mountHook(
      () =>
        mod.TimelineKitPanel({
          mode: 'comments',
          itemType: 'file',
          itemId: 'f-1',
          tenantId: 't-1',
          currentUserId: 'u1',
          effectiveRole: 'owner',
        }),
      undefined,
      reactRuntime
    );
    try {
      await harness.flush();
      await controller.refresh();
      await harness.flush();
      assert.equal(renderedRowButtons.get('c-pub-C')?.length, 2);

      // Capture v1 actions and trigger delete 409
      const initialV1Actions = renderedRowButtons.get('c-pub-C')!;
      await initialV1Actions
        .find((a) => a.id === 'delete')!
        .onSelect({ entryId: 'c-pub-C' });
      await harness.flush();

      if (modeCase === 'same_v1_refresh') {
        assert.equal(refreshCount, 1);
        // MUST rebuild buttons to 2 even though view subscriber #1 ran BEFORE host cleared conflict!
        assert.equal(renderedRowButtons.get('c-pub-C')?.length, 2);
      } else {
        assert.equal(renderedRowButtons.get('c-pub-C')?.length, 0);
        // Recover with v2 -> buttons MUST rebuild to 2!
        recover = true;
        await controller.refresh();
        await harness.flush();
        assert.equal(renderedRowButtons.get('c-pub-C')?.length, 2);
        // Stale v1 edit callback MUST NOT open edit box with v1 body
        initialV1Actions.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-pub-C' });
        await harness.flush();
        assert.equal(
          findTimelineVNodes(
            harness.current,
            (n) => n.props?.['data-testid'] === 'timeline-comment-edit-box'
          ).length,
          0
        );
      }
      assert.equal(deleteCallCount, 1);
    } finally {
      unsubView();
      harness.unmount();
      controller.destroy();
      if (prevDocDesc) {
        Object.defineProperty(globalThis, 'document', prevDocDesc);
      } else {
        delete (globalThis as { document?: unknown }).document;
      }
    }
  }

  // R21-03 (loadMore residual): After delete 409 -> conflict probe fails (UNAVAILABLE / RATE_LIMITED),
  // starting loadMore() emits ready && !stale with SAME list generation and MUST NOT unlock C!
  for (const failureCode of ['UNAVAILABLE', 'RATE_LIMITED'] as const) {
    const entryCv1 = makeEntry('c-pub-C', 1, 'pub C v1', 'participants');
    const entryCv2 = makeEntry('c-pub-C', 2, 'pub C v2', 'participants');
    let listCallCount = 0;
    let deleteCallCount = 0;
    let resolveLoadMore!: (page: unknown) => void;

    const p = await mountWithRealController({
      providerList: (req) => {
        listCallCount += 1;
        if (listCallCount === 1) {
          return Promise.resolve({
            viewId: 'v-1',
            accessVersion: 'av-1',
            scope,
            entries: [entryCv1],
            nextCursor: 'cursor-page-2',
            capabilities: {
              commentAudiences: ['participants'],
              maxCommentBytes: 8192,
            },
          });
        }
        if (req.cursor === 'cursor-page-2') {
          return new Promise((resolve) => {
            resolveLoadMore = resolve;
          });
        }
        if (listCallCount === 2) {
          return Promise.reject(
            Object.assign(new Error(`probe fail ${failureCode}`), {
              code: failureCode,
            })
          );
        }
        return Promise.resolve({
          viewId: 'v-recovered',
          accessVersion: 'av-2',
          scope,
          entries: [entryCv2],
          nextCursor: null,
          capabilities: {
            commentAudiences: ['participants'],
            maxCommentBytes: 8192,
          },
        });
      },
      deleteCommentFn: async () => {
        deleteCallCount += 1;
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();

      const actionsCv1 = p.getElement().entryActions?.(entryCv1) ?? [];
      await actionsCv1
        .find((a) => a.id === 'delete')!
        .onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();
      assert.equal(p.getElement().entryActions?.(entryCv1), null);

      // Start loadMore() (keeps response pending; emits ready && !stale with SAME list gen)
      const loadMorePromise = p.controller.loadMore();
      await p.harness.flush();
      assert.equal(p.controller.getState().phase, 'ready');
      assert.equal(p.controller.getState().stale, false);

      // C MUST STILL be blocked!
      assert.equal(p.getElement().entryActions?.(entryCv1), null);
      await actionsCv1
        .find((a) => a.id === 'delete')!
        .onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();
      assert.equal(deleteCallCount, 1);

      // Settle loadMore via real refresh -> actions restored on v2
      resolveLoadMore({
        viewId: 'v-1-p2',
        accessVersion: 'av-1',
        scope,
        entries: [],
        nextCursor: null,
        capabilities: {
          commentAudiences: ['participants'],
          maxCommentBytes: 8192,
        },
      });
      await loadMorePromise.catch(() => undefined);
      await p.controller.refresh();
      await p.harness.flush();
      assert.equal(p.getElement().entryActions?.(entryCv2)?.length, 2);
    } finally {
      p.cleanup();
    }
  }

  // R22-03: Editing comment B while deleting comment C hits 409 -> found_visible v2
  // => B's draft stays open, C is immediately blocked, canceling B triggers 1 refresh & updates C to v2!
  {
    const entryB = makeEntry('c-pub-B', 1, 'pub B', 'participants');
    const entryCv1 = makeEntry('c-pub-C', 1, 'pub C v1', 'participants');
    const entryCv2 = makeEntry('c-pub-C', 2, 'pub C v2', 'participants');
    let listCallCount = 0;
    let deleteCallCount = 0;

    const p = await mountWithRealController({
      providerList: async () => {
        listCallCount += 1;
        if (listCallCount === 1) {
          return {
            viewId: 'v-1',
            accessVersion: 'av-1',
            scope,
            entries: [entryB, entryCv1],
            nextCursor: null,
            capabilities: {
              commentAudiences: ['participants'],
              maxCommentBytes: 8192,
            },
          };
        }
        return {
          viewId: `v-${listCallCount}`,
          accessVersion: 'av-2',
          scope,
          entries: [entryB, entryCv2],
          nextCursor: null,
          capabilities: {
            commentAudiences: ['participants'],
            maxCommentBytes: 8192,
          },
        };
      },
      deleteCommentFn: async () => {
        deleteCallCount += 1;
        throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
      },
    });
    try {
      await p.controller.refresh();
      await p.harness.flush();

      const actionsB = p.getElement().entryActions?.(entryB) ?? [];
      const actionsCv1 = p.getElement().entryActions?.(entryCv1) ?? [];
      actionsB.find((a) => a.id === 'edit')!.onSelect({ entryId: 'c-pub-B' });
      await p.harness.flush();

      await actionsCv1
        .find((a) => a.id === 'delete')!
        .onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();

      // 1. B stays open with 'pub B' and refreshCount is still 0
      assert.equal(p.getRefreshCount(), 0);
      assert.equal(
        findTimelineVNodes(
          p.harness.current,
          (n) => n.props?.['data-testid'] === 'timeline-comment-edit-input'
        )[0]?.props?.value,
        'pub B'
      );

      // 2. C is immediately blocked from edit/delete
      assert.equal(p.getElement().entryActions?.(entryCv1), null);
      await actionsCv1
        .find((a) => a.id === 'delete')!
        .onSelect({ entryId: 'c-pub-C' });
      await p.harness.flush();
      assert.equal(deleteCallCount, 1);

      // 3. Cancel B -> triggers exactly 1 refresh, updating C to v2 with 2 buttons restored
      const cancelBtn = findTimelineVNodes(
        p.harness.current,
        (n) =>
          n.type === 'button' &&
          typeof n.props?.onClick === 'function' &&
          n.props?.['data-testid'] !== 'timeline-comment-edit-save'
      ).find((btn) => JSON.stringify(btn.props?.children ?? '').includes('キャンセル'));
      assert.ok(cancelBtn);
      (cancelBtn.props!.onClick as () => void)();
      await p.harness.flush();

      assert.equal(p.getRefreshCount(), 1);
      const refreshedC = p.controller.getState().entries.find((e) => e.id === 'c-pub-C');
      assert.equal(refreshedC?.projectionVersion, 2);
      assert.equal(p.getElement().entryActions?.(entryCv2)?.length, 2);
    } finally {
      p.cleanup();
    }
  }
});
