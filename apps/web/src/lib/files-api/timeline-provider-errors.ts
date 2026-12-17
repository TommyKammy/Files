import type {
  ProviderErrorCode,
  TimelineProviderError,
} from '@timelinekit/core/controller';
import { runAuthPurgeHooks } from './core';

export function createTimelineProviderError(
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

export function mapTimelineHttpFailureToProviderError(
  status: number,
  code?: string,
  message?: string,
  retryAfterHeader?: string | null
): TimelineProviderError {
  if (status === 401) {
    void runAuthPurgeHooks();
    return createTimelineProviderError(
      'SESSION_EXPIRED',
      message || 'セッションの有効期限が切れました。'
    );
  }
  if (status === 403 || status === 404) {
    return createTimelineProviderError(
      'ACCESS_DENIED',
      message || 'このアイテムの履歴を閲覧または操作する権限がありません。'
    );
  }
  if (status === 409) {
    if (code === 'IDEMPOTENCY_CONFLICT') {
      return createTimelineProviderError(
        'IDEMPOTENCY_CONFLICT',
        message || '同じ投稿 ID で異なる内容が送信されました。'
      );
    }
    if (code === 'VIEW_CHANGED') {
      return createTimelineProviderError(
        'VIEW_CHANGED',
        message || '閲覧権限または表示状態が変更されました。最新の履歴を再読み込みします。'
      );
    }
    return createTimelineProviderError(
      'CURSOR_EXPIRED',
      message || '表示位置の有効期限が切れました。最新の履歴を再読み込みしてください。'
    );
  }
  if (status === 429) {
    const parsedRetry = retryAfterHeader ? Number.parseInt(retryAfterHeader, 10) : NaN;
    const retryAfterMs =
      Number.isFinite(parsedRetry) && parsedRetry > 0 ? parsedRetry * 1000 : 2000;
    return createTimelineProviderError(
      'RATE_LIMITED',
      message || 'リクエストが多すぎます。少し待ってから再試行してください。',
      retryAfterMs
    );
  }
  if (status === 400 || status === 422) {
    return createTimelineProviderError(
      'CONTRACT_INVALID',
      message || '入力または契約形式が正しくありません。'
    );
  }
  return createTimelineProviderError(
    'UNAVAILABLE',
    message || 'タイムラインの取得または保存に失敗しました。'
  );
}
