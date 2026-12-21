import {
  validateSubmissionStatus,
  validateTimelinePage,
  type ReadonlySubmissionStatus,
  type ReadonlyTimelinePage,
  type Scope,
  type SubmissionStatus,
  type TimelinePage,
} from '@timelinekit/core';
import type {
  CommentingTimelineProvider,
  GetSubmissionStatusRequest,
  SubmitCommentRequest,
  TimelineListRequest,
} from '@timelinekit/core/controller';
import { runAuthPurgeHooks } from './core';
import {
  createTimelineProviderError,
  mapTimelineHttpFailureToProviderError,
} from './timeline-provider-errors';

async function readErrorPayload(res: Response): Promise<{ code?: string; message?: string }> {
  try {
    const text = await res.text();
    if (!text) return {};
    const parsed = JSON.parse(text) as { code?: unknown; error?: unknown };
    return {
      code: typeof parsed.code === 'string' ? parsed.code : undefined,
      message: typeof parsed.error === 'string' ? parsed.error : undefined,
    };
  } catch {
    return {};
  }
}

function buildScopeBasePath(scope: Pick<Scope, 'subject'>): string {
  const itemType = encodeURIComponent(scope.subject.type);
  const itemId = encodeURIComponent(scope.subject.id);
  return `/api/items/${itemType}/${itemId}/timeline`;
}

/**
 * Host-owned `CommentingTimelineProvider` targeting `/api/items/:itemType/:itemId/timeline*`
 * using HttpOnly cookie credentials (`credentials: 'include'`) and `@timelinekit/core` validators.
 */
export function createFilesTimelineProvider(): CommentingTimelineProvider {
  return {
    async list(request: TimelineListRequest): Promise<TimelinePage> {
      const params = new URLSearchParams();
      params.set('limit', String(request.limit));
      if (request.cursor) {
        params.set('cursor', request.cursor);
      }
      for (const eventType of request.filter.eventTypes ?? []) {
        params.append('eventType', eventType);
      }
      const url = `${buildScopeBasePath(request.scope)}?${params.toString()}`;

      let res: Response;
      try {
        res = await fetch(url, {
          method: 'GET',
          credentials: 'include',
          signal: request.signal,
        });
      } catch (err) {
        if (request.signal.aborted) throw err;
        throw createTimelineProviderError('UNAVAILABLE', 'タイムラインサーバーに接続できません。');
      }

      if (!res.ok) {
        if (res.status === 401) {
          void runAuthPurgeHooks();
        }
        const errPayload = await readErrorPayload(res);
        throw mapTimelineHttpFailureToProviderError(
          res.status,
          errPayload.code,
          errPayload.message,
          res.headers.get('Retry-After')
        );
      }

      let rawJson: unknown;
      try {
        rawJson = await res.json();
      } catch {
        throw createTimelineProviderError('CONTRACT_INVALID', 'タイムライン応答の解析に失敗しました。');
      }

      const validated = validateTimelinePage(rawJson, {
        expectedScope: request.scope,
      });
      if (!validated.ok) {
        throw createTimelineProviderError(
          'CONTRACT_INVALID',
          'タイムライン応答が契約仕様を満たしていません。'
        );
      }
      return validated.value as unknown as TimelinePage & ReadonlyTimelinePage;
    },

    async submitComment(request: SubmitCommentRequest): Promise<SubmissionStatus> {
      const url = `${buildScopeBasePath(request.scope)}/comments`;

      let res: Response;
      try {
        res = await fetch(url, {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            submissionId: request.submissionId,
            audience: request.audience,
            body: request.body,
          }),
          signal: request.signal,
        });
      } catch (err) {
        if (request.signal.aborted) throw err;
        throw createTimelineProviderError('UNAVAILABLE', 'コメント送信に失敗しました。');
      }

      if (!res.ok) {
        if (res.status === 401) {
          void runAuthPurgeHooks();
        }
        const errPayload = await readErrorPayload(res);
        throw mapTimelineHttpFailureToProviderError(
          res.status,
          errPayload.code,
          errPayload.message,
          res.headers.get('Retry-After')
        );
      }

      let rawJson: unknown;
      try {
        rawJson = await res.json();
      } catch {
        throw createTimelineProviderError('CONTRACT_INVALID', '送信結果の解析に失敗しました。');
      }

      const validated = validateSubmissionStatus(rawJson, {
        expectedScope: request.scope,
        expectedSubmissionId: request.submissionId,
      });
      if (!validated.ok) {
        throw createTimelineProviderError('CONTRACT_INVALID', '送信結果が契約仕様を満たしていません。');
      }
      return validated.value as unknown as SubmissionStatus & ReadonlySubmissionStatus;
    },

    async getSubmissionStatus(
      request: GetSubmissionStatusRequest
    ): Promise<SubmissionStatus> {
      const submissionId = encodeURIComponent(request.submissionId);
      const url = `${buildScopeBasePath(request.scope)}/submissions/${submissionId}`;

      let res: Response;
      try {
        res = await fetch(url, {
          method: 'GET',
          credentials: 'include',
          signal: request.signal,
        });
      } catch (err) {
        if (request.signal.aborted) throw err;
        throw createTimelineProviderError('UNAVAILABLE', '送信状態の確認に失敗しました。');
      }

      if (!res.ok) {
        if (res.status === 401) {
          void runAuthPurgeHooks();
        }
        const errPayload = await readErrorPayload(res);
        throw mapTimelineHttpFailureToProviderError(
          res.status,
          errPayload.code,
          errPayload.message,
          res.headers.get('Retry-After')
        );
      }

      let rawJson: unknown;
      try {
        rawJson = await res.json();
      } catch {
        throw createTimelineProviderError('CONTRACT_INVALID', '送信状態の解析に失敗しました。');
      }

      const validated = validateSubmissionStatus(rawJson, {
        expectedScope: request.scope,
        expectedSubmissionId: request.submissionId,
      });
      if (!validated.ok) {
        throw createTimelineProviderError('CONTRACT_INVALID', '送信状態が契約仕様を満たしていません。');
      }
      return validated.value as unknown as SubmissionStatus & ReadonlySubmissionStatus;
    },
  };
}
