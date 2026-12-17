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
  ProviderErrorCode,
  SubmitCommentRequest,
  TimelineListRequest,
  TimelineProviderError,
} from '@timelinekit/core/controller';
import { runAuthPurgeHooks } from './core';

function createProviderError(
  code: ProviderErrorCode,
  message: string,
  retryAfterMs?: number
): TimelineProviderError {
  return {
    name: 'TimelineProviderError',
    code,
    message,
    ...(typeof retryAfterMs === 'number' ? { retryAfterMs } : {}),
  };
}

function mapHttpFailureToProviderError(
  status: number,
  code?: string,
  message?: string,
  retryAfterHeader?: string | null
): TimelineProviderError {
  if (status === 401) {
    void runAuthPurgeHooks();
    return createProviderError(
      'SESSION_EXPIRED',
      message || 'セッションの有効期限が切れました。'
    );
  }
  if (status === 403 || status === 404) {
    return createProviderError(
      'ACCESS_DENIED',
      message || 'このアイテムの履歴を閲覧または操作する権限がありません。'
    );
  }
  if (status === 409) {
    if (code === 'IDEMPOTENCY_CONFLICT') {
      return createProviderError(
        'IDEMPOTENCY_CONFLICT',
        message || '同じ投稿 ID で異なる内容が送信されました。'
      );
    }
    return createProviderError(
      'CURSOR_EXPIRED',
      message || '表示位置の有効期限が切れました。最新の履歴を再読み込みしてください。'
    );
  }
  if (status === 429) {
    const parsedRetry = retryAfterHeader ? Number.parseInt(retryAfterHeader, 10) : NaN;
    const retryAfterMs =
      Number.isFinite(parsedRetry) && parsedRetry > 0 ? parsedRetry * 1000 : 2000;
    return createProviderError(
      'RATE_LIMITED',
      message || 'リクエストが多すぎます。少し待ってから再試行してください。',
      retryAfterMs
    );
  }
  if (status === 400 || status === 422) {
    return createProviderError(
      'CONTRACT_INVALID',
      message || '入力または契約形式が正しくありません。'
    );
  }
  return createProviderError(
    'UNAVAILABLE',
    message || 'タイムラインの取得または保存に失敗しました。'
  );
}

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
        throw createProviderError('UNAVAILABLE', 'タイムラインサーバーに接続できません。');
      }

      if (!res.ok) {
        const errPayload = await readErrorPayload(res);
        throw mapHttpFailureToProviderError(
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
        throw createProviderError('CONTRACT_INVALID', 'タイムライン応答の解析に失敗しました。');
      }

      const validated = validateTimelinePage(rawJson, {
        expectedScope: request.scope,
      });
      if (!validated.ok) {
        throw createProviderError(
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
        throw createProviderError('UNAVAILABLE', 'コメント送信に失敗しました。');
      }

      if (!res.ok) {
        const errPayload = await readErrorPayload(res);
        throw mapHttpFailureToProviderError(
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
        throw createProviderError('CONTRACT_INVALID', '送信結果の解析に失敗しました。');
      }

      const validated = validateSubmissionStatus(rawJson, {
        expectedScope: request.scope,
        expectedSubmissionId: request.submissionId,
      });
      if (!validated.ok) {
        throw createProviderError('CONTRACT_INVALID', '送信結果が契約仕様を満たしていません。');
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
        throw createProviderError('UNAVAILABLE', '送信状態の確認に失敗しました。');
      }

      if (!res.ok) {
        const errPayload = await readErrorPayload(res);
        throw mapHttpFailureToProviderError(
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
        throw createProviderError('CONTRACT_INVALID', '送信状態の解析に失敗しました。');
      }

      const validated = validateSubmissionStatus(rawJson, {
        expectedScope: request.scope,
        expectedSubmissionId: request.submissionId,
      });
      if (!validated.ok) {
        throw createProviderError('CONTRACT_INVALID', '送信状態が契約仕様を満たしていません。');
      }
      return validated.value as unknown as SubmissionStatus & ReadonlySubmissionStatus;
    },
  };
}
