import { ApiClientError } from '@/lib/files-api';
import type {
  ExternalShareExpiryMode,
  ExternalShareExpiryPolicySummary,
  PermissionEntry,
  PrincipalCandidate,
} from '@/types/files';

export type ExternalShareExpiryPolicyState = 'legacy' | 'unavailable' | 'loaded';

export const EXTERNAL_SHARE_EXPIRY_MIN_DAYS = 1;
export const EXTERNAL_SHARE_EXPIRY_MAX_DAYS = 3650;
export const MAX_POLICY_CHANGE_REASON_LEN = 1000;
const MS_PER_DAY = 86_400_000;

export const EXTERNAL_SHARE_EXPIRY_MODE_META: Record<
  ExternalShareExpiryMode,
  { label: string; shortLabel: string; description: string }
> = {
  required: {
    label: '必須（初期設定）',
    shortLabel: '必須',
    description:
      '社外共有（ゲスト・外部ゲストを含むグループ・外部リンク）には有効期限の設定が必須です。',
  },
  optional: {
    label: '任意',
    shortLabel: '任意',
    description:
      '社外共有の有効期限を任意で設定できます。上限日数を設けた場合、指定時は上限以内のみ許可されます。',
  },
  disabled: {
    label: '使わない（期限欄を非表示）',
    shortLabel: '使わない',
    description:
      '新規共有では期限入力欄を表示せず、期限付きの新規設定を無効化します。既存の期限付き共有には引き続き期限が効きます。',
  },
};

export function isExternalPrincipal(
  principal: Pick<PrincipalCandidate, 'type' | 'userType' | 'containsExternalGuests'> | null | undefined
): boolean {
  if (!principal) return false;
  if (principal.type === 'user') return principal.userType === 'guest';
  return Boolean(principal.containsExternalGuests);
}

export function isExternalPermission(
  perm: Pick<PermissionEntry, 'granteeType' | 'granteeUserType' | 'containsExternalGuests'>
): boolean {
  if (perm.granteeType === 'user') return perm.granteeUserType === 'guest';
  return Boolean(perm.containsExternalGuests);
}

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

/**
 * Converts a browser `<input type="datetime-local">` value (`YYYY-MM-DDTHH:mm`
 * or with seconds) in local time to a UTC ISO-8601 string with `Z` suffix
 * required by `apps/api-oltp` (`parseOptionalShareExpiresAt`).
 */
export function localDateTimeInputToIso(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(trimmed);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = match[6] ? Number(match[6]) : 0;
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    return null;
  }
  const dt = new Date(year, month - 1, day, hour, minute, second, 0);
  if (
    dt.getFullYear() !== year ||
    dt.getMonth() !== month - 1 ||
    dt.getDate() !== day ||
    dt.getHours() !== hour ||
    dt.getMinutes() !== minute ||
    dt.getSeconds() !== second
  ) {
    return null;
  }
  return dt.toISOString();
}

/**
 * Converts an ISO-8601 timestamp into the viewer's local `YYYY-MM-DDTHH:mm`
 * format for `<input type="datetime-local">`.
 */
export function isoToLocalDateTimeInput(iso: string | null | undefined): string {
  if (!iso) return '';
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return '';
  const dt = new Date(ms);
  return `${dt.getFullYear()}-${pad2(dt.getMonth() + 1)}-${pad2(dt.getDate())}T${pad2(dt.getHours())}:${pad2(dt.getMinutes())}`;
}

export function buildPresetLocalDateTime(daysFromNow: number, baseMs = Date.now()): string {
  const target = new Date(baseMs + daysFromNow * MS_PER_DAY);
  target.setSeconds(0, 0);
  return `${target.getFullYear()}-${pad2(target.getMonth() + 1)}-${pad2(target.getDate())}T${pad2(target.getHours())}:${pad2(target.getMinutes())}`;
}

export function parseMaxExpiryDaysInput(
  raw: string
):
  | { ok: true; value: number | null }
  | { ok: false; message: string } {
  const trimmed = raw.trim();
  if (trimmed === '') {
    return { ok: true, value: null };
  }
  if (!/^[0-9]+$/.test(trimmed)) {
    return {
      ok: false,
      message: `上限日数は ${EXTERNAL_SHARE_EXPIRY_MIN_DAYS}〜${EXTERNAL_SHARE_EXPIRY_MAX_DAYS} の整数で入力してください。`,
    };
  }
  const num = Number(trimmed);
  if (
    !Number.isSafeInteger(num) ||
    num < EXTERNAL_SHARE_EXPIRY_MIN_DAYS ||
    num > EXTERNAL_SHARE_EXPIRY_MAX_DAYS
  ) {
    return {
      ok: false,
      message: `上限日数は ${EXTERNAL_SHARE_EXPIRY_MIN_DAYS}〜${EXTERNAL_SHARE_EXPIRY_MAX_DAYS} の範囲で指定してください。`,
    };
  }
  return { ok: true, value: num };
}

/**
 * Mirrors backend `classifyPolicyTransition`: changing away from `required`,
 * or increasing/removing `maxDays` while staying in `required`, requires a
 * documented relaxation reason stored in `tenant_policy_change_history`.
 */
export function computeRequiresPolicyChangeReason(
  prev: ExternalShareExpiryPolicySummary | null | undefined,
  next: ExternalShareExpiryPolicySummary
): boolean {
  if (!prev || prev.mode !== 'required') return false;
  if (next.mode === 'optional' || next.mode === 'disabled') return true;
  if (prev.maxDays !== null && (next.maxDays === null || next.maxDays > prev.maxDays)) {
    return true;
  }
  return false;
}

export function validateShareExpiryInput(input: {
  policyState: ExternalShareExpiryPolicyState;
  policy: ExternalShareExpiryPolicySummary | null;
  isExternal: boolean;
  localValue: string;
  nowMs?: number;
  allowClearingExisting?: boolean;
}):
  | { ok: true; iso: string | null; omitField: boolean }
  | { ok: false; message: string } {
  const {
    policyState,
    policy,
    isExternal,
    localValue,
    nowMs = Date.now(),
    allowClearingExisting = false,
  } = input;

  if (policyState === 'legacy') {
    return { ok: true, iso: null, omitField: true };
  }

  if (policyState === 'unavailable' || !policy) {
    if (isExternal) {
      return {
        ok: false,
        message:
          '社外共有の期限方針を取得できないため、安全のため社外共有の作成・期限編集を停止しています。最新の権限を再読み込みしてください。',
      };
    }
    // Grants for internal members ignore any hidden expiry draft while policy is unavailable.
    if (!allowClearingExisting || !localValue.trim()) {
      return { ok: true, iso: null, omitField: true };
    }
    return {
      ok: false,
      message:
        '社外共有の期限方針を取得できないため、期限の変更を実行できません。最新の権限を再読み込みしてください。',
    };
  }

  const trimmed = localValue.trim();

  if (policy.mode === 'disabled') {
    if (allowClearingExisting && trimmed === '') {
      return { ok: true, iso: null, omitField: false };
    }
    if (trimmed !== '') {
      return {
        ok: false,
        message:
          'テナント方針で有効期限機能が無効化されているため、新しい期限は設定できません。',
      };
    }
    return { ok: true, iso: null, omitField: true };
  }

  if (trimmed === '') {
    if (isExternal && policy.mode === 'required') {
      return {
        ok: false,
        message: 'テナント方針により、社外共有には有効期限の指定が必須です。',
      };
    }
    return { ok: true, iso: null, omitField: !allowClearingExisting };
  }

  const iso = localDateTimeInputToIso(trimmed);
  if (!iso) {
    return {
      ok: false,
      message: '有効期限は正しい日時形式で入力してください。',
    };
  }

  const targetMs = Date.parse(iso);
  if (targetMs <= nowMs) {
    return {
      ok: false,
      message: '有効期限は現在より未来の日時を指定してください。',
    };
  }

  if (isExternal && policy.maxDays !== null) {
    const maxMs = nowMs + policy.maxDays * MS_PER_DAY;
    if (targetMs > maxMs) {
      return {
        ok: false,
        message: `社外共有の有効期限はテナント上限（${policy.maxDays} 日以内）で指定してください。`,
      };
    }
  }

  return { ok: true, iso, omitField: false };
}

export function isExternalSharePolicyUnavailableError(err: unknown): boolean {
  if (!(err instanceof ApiClientError)) return false;
  const code = err.code?.toUpperCase();
  if (code === 'EXTERNAL_SHARE_POLICY_UNAVAILABLE') return true;
  if (
    err.status === 503 &&
    code !== 'AUDIT_CAPACITY_HALT' &&
    code !== 'AUDIT_PERSISTENCE_UNAVAILABLE'
  ) {
    return true;
  }
  return false;
}

const NON_AUTHORITY_LOSS_403_CODES = new Set([
  'GUEST_ROLE_FORBIDDEN',
  'GUEST_ROLE_RESTRICTED',
  'OWNER_ESCALATION_BLOCKED',
  'ROLE_EXCEEDS_CALLER_CAPABILITIES',
  'INVITE_POLICY_RESTRICTED',
  'INVITE_POLICY_CANNOT_RELAX',
  'ADVANCED_ROLES_DISABLED',
  'EXTERNAL_COLLABORATORS_DISABLED',
  'EXTERNAL_DOMAIN_NOT_ALLOWED',
  'GUEST_ACCOUNT_INACTIVE',
  'GUEST_ACCOUNT_EXPIRED',
  'INHERITED_PERMISSION_READONLY',
  'WATERFALL_INHERITED_LOCKED',
]);

/**
 * Distinguishes 403 responses indicating the caller lost management/access
 * authority (which must invalidate cached state and re-authorize via reload)
 * from operation-specific validation 403s.
 */
export function isPermissionAuthorityLossError(err: unknown): boolean {
  if (!(err instanceof ApiClientError) || err.status !== 403) return false;
  const code = err.code?.toUpperCase();
  if (!code) return true;
  if (code === 'MANAGE_PERMISSION_REQUIRED' || code === 'FORBIDDEN') {
    return true;
  }
  return !NON_AUTHORITY_LOSS_403_CODES.has(code);
}

export function isExternalSharePolicyConflictError(err: unknown): boolean {
  if (!(err instanceof ApiClientError)) return false;
  const code = err.code?.toUpperCase();
  if (err.status === 409) {
    return (
      code === 'VERSION_CONFLICT' ||
      code === 'IMPACT_CHANGED' ||
      code === 'STALE_ACCESS_EPOCH'
    );
  }
  if (err.status === 400) {
    return (
      code === 'EXPECTED_VERSION_REQUIRED' ||
      code === 'IMPACT_DIGEST_REQUIRED'
    );
  }
  return false;
}

export function formatExternalShareExpiryError(
  err: unknown,
  fallback: string
): string {
  if (!(err instanceof ApiClientError)) return fallback;
  const code = err.code?.toUpperCase();
  switch (code) {
    case 'EXTERNAL_SHARE_EXPIRY_REQUIRED':
      return 'テナント方針により、社外共有には有効期限の設定が必須です。';
    case 'EXTERNAL_SHARE_EXPIRY_DISABLED':
      return 'テナント方針により社外共有の有効期限機能は無効です。期限を指定せずに再度お試しください。';
    case 'EXTERNAL_SHARE_EXPIRY_EXCEEDS_MAX':
      return '指定した有効期限がテナントの上限日数を超えています。上限以内の日時を選択してください。';
    case 'EXPIRY_IN_PAST':
      return '有効期限には現在より未来の日時を指定してください。';
    case 'EXTERNAL_SHARE_POLICY_UNAVAILABLE':
      return '社外共有の期限方針を取得できないため操作を停止しました。時間を置いて再読み込みしてください。';
    case 'POLICY_CHANGE_REASON_REQUIRED':
      return '「必須」から方針を緩和する場合は、変更理由の入力が必須です。';
    case 'BACKFILL_EXPIRY_REQUIRED':
      return '既存の無期限社外共有が存在するため、一括付与する有効期限の指定が必須です。';
    case 'IMPACT_DIGEST_REQUIRED':
      return '影響対象が変更されるため、先に「影響プレビューを実行」してから適用してください。';
    case 'IMPACT_CHANGED':
      return 'プレビュー後に対象の社外共有が変更されました。再度プレビューを実行し、内容を確認してから適用してください。';
    case 'VERSION_CONFLICT':
    case 'EXPECTED_VERSION_REQUIRED':
      return '他の管理者によって方針が更新されました。最新の設定を再読み込みし、必要に応じて再プレビューしてから適用してください。';
    case 'STALE_ACCESS_EPOCH':
      return '権限またはポリシー状態が更新されました。最新の設定を再読み込みしてから再度お試しください。';
    case 'LAST_OWNER_LOCKOUT':
      return 'この設定を適用すると永続 Owner が不在になるリソースがあります。先に社内 Owner を追加してください。';
    case 'GROUP_HAS_NON_EXPIRING_PERMISSIONS':
      return 'このグループには無期限の権限が付与されているため、期限必須モード中に外部ゲストを追加できません。';
    case 'AUDIT_CAPACITY_HALT':
    case 'AUDIT_PERSISTENCE_UNAVAILABLE':
      return '監査ログの記録容量または永続化に問題が発生したため、安全のため変更を停止しました。';
    case 'SHARE_GRANT_NOT_FOUND':
      return '対象の社外共有グラントは既に失効済みか存在しません。';
    case 'IDEMPOTENCY_CONFLICT':
      return '同じ再送防止キーが異なる操作内容で使用されました。最新状態を確認してから再度お試しください。';
    case 'IDEMPOTENCY_KEY_REQUIRED':
      return '再送防止キーが不足しています。画面を再読み込みしてから再度お試しください。';
    default:
      return err.message || fallback;
  }
}

export function resolveExternalShareExpiryPolicyState(
  response: { externalShareExpiryPolicy?: ExternalShareExpiryPolicySummary | null }
): {
  state: ExternalShareExpiryPolicyState;
  policy: ExternalShareExpiryPolicySummary | null;
} {
  if (!Object.prototype.hasOwnProperty.call(response, 'externalShareExpiryPolicy')) {
    return { state: 'legacy', policy: null };
  }
  if (!response.externalShareExpiryPolicy) {
    return { state: 'unavailable', policy: null };
  }
  return { state: 'loaded', policy: response.externalShareExpiryPolicy };
}
