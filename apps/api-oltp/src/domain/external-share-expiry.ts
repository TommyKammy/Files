export type ExternalShareExpiryMode = 'required' | 'optional' | 'disabled';

export interface ExternalShareExpiryPolicy {
  readonly mode: ExternalShareExpiryMode;
  readonly maxDays: number | null;
}

export interface PolicyTransitionClassification {
  readonly ok: true;
  readonly changed: boolean;
  readonly requiresReason: boolean;
  readonly switchedToRequired: boolean;
  readonly shortenedMaxDays: boolean;
  readonly isTightening: boolean;
  readonly isRelaxing: boolean;
}

export const EXTERNAL_SHARE_EXPIRY_MIN_DAYS = 1;
export const EXTERNAL_SHARE_EXPIRY_MAX_DAYS = 3650;
export const MAX_POLICY_CHANGE_REASON_LEN = 1000;
export const PUBLIC_LINK_GRANTEE_LABEL = 'リンクを知る人';

const MS_PER_DAY = 86_400_000;

const ISO_TIMESTAMP_WITH_TZ_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

// Reject ASCII control characters other than \t (0x09) and \n (0x0a).
const DISALLOWED_REASON_CTRL_RE = /[\u0000-\u0008\u000b-\u001f\u007f]/;

export function isExternalShareExpiryMode(value: unknown): value is ExternalShareExpiryMode {
  return value === 'required' || value === 'optional' || value === 'disabled';
}

export function parseExternalShareMaxExpiryDays(
  raw: unknown
):
  | { readonly ok: true; readonly value: number | null }
  | { readonly ok: false; readonly code: 'INVALID_REQUEST'; readonly message: string } {
  if (raw === null) {
    return { ok: true, value: null };
  }
  if (
    typeof raw !== 'number' ||
    !Number.isSafeInteger(raw) ||
    raw < EXTERNAL_SHARE_EXPIRY_MIN_DAYS ||
    raw > EXTERNAL_SHARE_EXPIRY_MAX_DAYS
  ) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: `maxDays must be null or an integer between ${EXTERNAL_SHARE_EXPIRY_MIN_DAYS} and ${EXTERNAL_SHARE_EXPIRY_MAX_DAYS}`,
    };
  }
  return { ok: true, value: raw };
}

function isValidIsoCalendarDate(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number
): boolean {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
    return false;
  }
  const probe = new Date(Date.UTC(year, month - 1, day, 0, 0, 0));
  return (
    probe.getUTCFullYear() === year &&
    probe.getUTCMonth() === month - 1 &&
    probe.getUTCDate() === day
  );
}

export function parseOptionalShareExpiresAt(
  raw: unknown
):
  | { readonly ok: true; readonly provided: boolean; readonly value: Date | null }
  | { readonly ok: false; readonly code: 'INVALID_REQUEST'; readonly message: string } {
  if (raw === undefined) {
    return { ok: true, provided: false, value: null };
  }
  if (raw === null) {
    return { ok: true, provided: true, value: null };
  }
  if (typeof raw !== 'string') {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: 'expiresAt must be null or an ISO-8601 timestamp string with timezone',
    };
  }
  const trimmed = raw.trim();
  const match = ISO_TIMESTAMP_WITH_TZ_RE.exec(trimmed);
  if (!match) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: 'expiresAt must be a valid ISO-8601 timestamp string with timezone (Z or ±HH:MM)',
    };
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const tz = match[8]!;
  if (!isValidIsoCalendarDate(year, month, day, hour, minute, second)) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: 'expiresAt contains an invalid calendar date or time',
    };
  }
  if (tz !== 'Z') {
    const tzHour = Number(tz.slice(1, 3));
    const tzMinute = Number(tz.slice(4, 6));
    if (tzHour > 23 || tzMinute > 59) {
      return {
        ok: false,
        code: 'INVALID_REQUEST',
        message: 'expiresAt contains an invalid timezone offset',
      };
    }
  }
  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: 'expiresAt is not a valid timestamp',
    };
  }
  return { ok: true, provided: true, value: new Date(parsedMs) };
}

export function computeMaxExpiryCutoff(now: Date, maxDays: number): Date {
  return new Date(now.getTime() + maxDays * MS_PER_DAY);
}

export function validateExternalShareExpiresAt(params: {
  policy: ExternalShareExpiryPolicy;
  isExternalShare: boolean;
  expiresAt: Date | null;
  now: Date;
  preserveExistingExpiry?: boolean;
}):
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly code:
        | 'EXPIRY_IN_PAST'
        | 'EXTERNAL_SHARE_EXPIRY_DISABLED'
        | 'EXTERNAL_SHARE_EXPIRY_REQUIRED'
        | 'EXTERNAL_SHARE_EXPIRY_EXCEEDS_MAX';
      readonly message: string;
    } {
  const { policy, isExternalShare, expiresAt, now, preserveExistingExpiry = false } = params;

  if (!isExternalShare) {
    if (expiresAt === null || preserveExistingExpiry) {
      return { ok: true };
    }
    if (expiresAt.getTime() <= now.getTime()) {
      return {
        ok: false,
        code: 'EXPIRY_IN_PAST',
        message: 'expiresAt must be in the future',
      };
    }
    return { ok: true };
  }

  if (policy.mode === 'disabled') {
    if (expiresAt !== null && !preserveExistingExpiry) {
      return {
        ok: false,
        code: 'EXTERNAL_SHARE_EXPIRY_DISABLED',
        message: 'External share expiry is disabled by tenant policy',
      };
    }
    return { ok: true };
  }

  if (policy.mode === 'required' && expiresAt === null) {
    return {
      ok: false,
      code: 'EXTERNAL_SHARE_EXPIRY_REQUIRED',
      message: 'expiresAt is required for external shares under tenant policy',
    };
  }

  if (expiresAt === null || preserveExistingExpiry) {
    return { ok: true };
  }

  if (expiresAt.getTime() <= now.getTime()) {
    return {
      ok: false,
      code: 'EXPIRY_IN_PAST',
      message: 'expiresAt must be in the future',
    };
  }

  if (policy.maxDays !== null) {
    const cutoff = computeMaxExpiryCutoff(now, policy.maxDays);
    if (expiresAt.getTime() > cutoff.getTime()) {
      return {
        ok: false,
        code: 'EXTERNAL_SHARE_EXPIRY_EXCEEDS_MAX',
        message: `expiresAt exceeds tenant maximum of ${policy.maxDays} days`,
      };
    }
  }

  return { ok: true };
}

export function classifyPolicyTransition(
  prev: ExternalShareExpiryPolicy,
  next: ExternalShareExpiryPolicy
):
  | PolicyTransitionClassification
  | { readonly ok: false; readonly code: 'INVALID_REQUEST'; readonly message: string } {
  if (next.mode === 'disabled' && next.maxDays !== null) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: 'maxDays must be null when mode is disabled',
    };
  }
  const changed = prev.mode !== next.mode || prev.maxDays !== next.maxDays;
  const maxDaysRelaxedWithinRequired =
    prev.mode === 'required' &&
    next.mode === 'required' &&
    prev.maxDays !== null &&
    (next.maxDays === null || next.maxDays > prev.maxDays);
  const requiresReason =
    prev.mode === 'required' &&
    (next.mode === 'optional' || next.mode === 'disabled' || maxDaysRelaxedWithinRequired);
  const switchedToRequired = prev.mode !== 'required' && next.mode === 'required';
  const shortenedMaxDays =
    next.mode !== 'disabled' &&
    next.maxDays !== null &&
    (prev.mode === 'disabled' || prev.maxDays === null || next.maxDays < prev.maxDays);
  const isTightening = switchedToRequired || shortenedMaxDays;
  const isRelaxing =
    requiresReason ||
    (prev.mode === 'optional' && next.mode === 'disabled') ||
    (prev.mode !== 'disabled' &&
      next.mode !== 'disabled' &&
      prev.maxDays !== null &&
      (next.maxDays === null || next.maxDays > prev.maxDays));

  return {
    ok: true,
    changed,
    requiresReason,
    switchedToRequired,
    shortenedMaxDays,
    isTightening,
    isRelaxing,
  };
}

export function validatePolicyChangeReason(
  raw: unknown,
  required: boolean
):
  | { readonly ok: true; readonly value: string | null }
  | {
      readonly ok: false;
      readonly code: 'POLICY_CHANGE_REASON_REQUIRED' | 'INVALID_REQUEST';
      readonly message: string;
    } {
  if (raw === undefined || raw === null) {
    if (required) {
      return {
        ok: false,
        code: 'POLICY_CHANGE_REASON_REQUIRED',
        message: 'reason is required when relaxing external share expiry from required',
      };
    }
    return { ok: true, value: null };
  }
  if (typeof raw !== 'string') {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: 'reason must be a string',
    };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    if (required) {
      return {
        ok: false,
        code: 'POLICY_CHANGE_REASON_REQUIRED',
        message: 'reason is required when relaxing external share expiry from required',
      };
    }
    return { ok: true, value: null };
  }
  if (trimmed.length > MAX_POLICY_CHANGE_REASON_LEN) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: `reason must be at most ${MAX_POLICY_CHANGE_REASON_LEN} characters`,
    };
  }
  if (DISALLOWED_REASON_CTRL_RE.test(trimmed)) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: 'reason contains disallowed control characters',
    };
  }
  return { ok: true, value: trimmed };
}

export function computeClampedExpiry(
  existingExpiresAt: Date | null,
  cutoff: Date
): Date | null {
  if (existingExpiresAt === null) return null;
  return existingExpiresAt.getTime() <= cutoff.getTime() ? existingExpiresAt : cutoff;
}
