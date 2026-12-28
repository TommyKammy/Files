import assert from 'node:assert/strict';
import test from 'node:test';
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
import { mapTimelineHttpFailureToProviderError } from '@/lib/files-api/timeline-provider-errors';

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
