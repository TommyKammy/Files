'use client';

import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Eye,
  Link2,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  buildPresetLocalDateTime,
  computeRequiresPolicyChangeReason,
  EXTERNAL_SHARE_EXPIRY_MAX_DAYS,
  EXTERNAL_SHARE_EXPIRY_MIN_DAYS,
  EXTERNAL_SHARE_EXPIRY_MODE_META,
  formatExternalShareExpiryError,
  isExternalSharePolicyConflictError,
  isExternalSharePolicyUnavailableError,
  localDateTimeInputToIso,
  MAX_POLICY_CHANGE_REASON_LEN,
  parseMaxExpiryDaysInput,
} from '@/lib/external-share-expiry';
import {
  ApiClientError,
  createIdempotencyKey,
  getExternalShareExpiryPolicy,
  listActiveExternalShareGrants,
  previewExternalShareExpiryPolicy,
  registerAuthPurgeHook,
  revokeExternalShareGrant,
  updateExternalShareExpiryPolicy,
} from '@/lib/files-api';
import { formatAuditDateTime } from '@/lib/formatters';
import type {
  ActiveExternalShareGrantItem,
  AuthUser,
  ExternalShareExpiryMode,
  ExternalShareExpiryPolicyDto,
  ExternalShareExpiryPolicySummary,
  ExternalShareExpiryPreviewDto,
  ExternalShareImpactItem,
} from '@/types/files';

function canViewPolicy(user: AuthUser | null): boolean {
  if (!user || user.userType === 'guest') return false;
  return user.role === 'sys_admin' || user.role === 'sec_admin';
}

function canEditPolicy(user: AuthUser | null): boolean {
  if (!user || user.userType === 'guest') return false;
  return user.role === 'sys_admin';
}

function isAuthRevocationError(err: unknown): 'unauthenticated' | 'forbidden' | null {
  if (!(err instanceof ApiClientError)) return null;
  if (err.status === 401) return 'unauthenticated';
  if (err.status === 403) return 'forbidden';
  return null;
}

function formatPolicySummary(policy: ExternalShareExpiryPolicySummary): string {
  const modeLabel = EXTERNAL_SHARE_EXPIRY_MODE_META[policy.mode].shortLabel;
  if (policy.mode === 'disabled') return modeLabel;
  return policy.maxDays !== null ? `${modeLabel}（最大 ${policy.maxDays} 日）` : `${modeLabel}（上限なし）`;
}

function matchesProposedPolicy(
  preview: ExternalShareExpiryPreviewDto | null,
  mode: ExternalShareExpiryMode,
  maxDays: number | null
): boolean {
  if (!preview) return false;
  return (
    preview.proposedPolicy.mode === mode &&
    preview.proposedPolicy.maxDays === (mode === 'disabled' ? null : maxDays)
  );
}

const MODE_ORDER: readonly ExternalShareExpiryMode[] = ['required', 'optional', 'disabled'];

export function AdminExternalShareExpirySection({
  user,
  onAuthRevoked,
}: {
  user: AuthUser | null;
  onAuthRevoked?: (reason: 'unauthenticated' | 'forbidden') => void;
}) {
  const baseId = useId();
  const canView = canViewPolicy(user);
  const canEdit = canEditPolicy(user);
  const userScopeKey = user
    ? `${user.tenantId}:${user.id}:${user.role}:${user.userType}`
    : '';

  const [loadedScopeKey, setLoadedScopeKey] = useState<string>('');
  const [policy, setPolicy] = useState<ExternalShareExpiryPolicyDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [draftMode, setDraftMode] = useState<ExternalShareExpiryMode>('required');
  const [draftMaxDaysInput, setDraftMaxDaysInput] = useState('');
  const [draftReason, setDraftReason] = useState('');
  const [draftBackfillLocal, setDraftBackfillLocal] = useState('');

  const [maxDaysError, setMaxDaysError] = useState<string | null>(null);
  const [reasonError, setReasonError] = useState<string | null>(null);
  const [backfillError, setBackfillError] = useState<string | null>(null);

  const [preview, setPreview] = useState<ExternalShareExpiryPreviewDto | null>(null);
  const [previewItems, setPreviewItems] = useState<ExternalShareImpactItem[]>([]);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewLoadingMore, setPreviewLoadingMore] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [requiresRepreviewAfterConflict, setRequiresRepreviewAfterConflict] = useState(false);

  const [activeGrants, setActiveGrants] = useState<ActiveExternalShareGrantItem[]>([]);
  const [activeGrantsTotal, setActiveGrantsTotal] = useState(0);
  const [activeGrantsHasMore, setActiveGrantsHasMore] = useState(false);
  const [activeGrantsCursor, setActiveGrantsCursor] = useState<string | null>(null);
  const [activeGrantsLoading, setActiveGrantsLoading] = useState(false);
  const [activeGrantsLoadingMore, setActiveGrantsLoadingMore] = useState(false);
  const [activeGrantsError, setActiveGrantsError] = useState<string | null>(null);

  const [saving, setSaving] = useState(false);
  const [revokingGrantIds, setRevokingGrantIds] = useState<ReadonlySet<string>>(
    () => new Set()
  );
  const [notice, setNotice] = useState<{
    tone: 'success' | 'warning' | 'error';
    text: string;
  } | null>(null);
  const [conflictNotice, setConflictNotice] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const authRevokedRef = useRef(false);
  const scopeGenRef = useRef(0);
  const epochGenRef = useRef(0);
  const renderEpochGen = epochGenRef.current;
  const draftGenRef = useRef(0);
  const policyReqIdRef = useRef(0);
  const previewReqIdRef = useRef(0);
  const grantsReqIdRef = useRef(0);
  const grantsPageEpochRef = useRef(0);
  const activeGrantsFirstPageInFlightRef = useRef(false);
  const previewRef = useRef<ExternalShareExpiryPreviewDto | null>(null);
  previewRef.current = preview;
  const previewInFlightRef = useRef(false);
  const draftDirtyRef = useRef(false);
  const draftBaseVersionRef = useRef<string | null>(null);
  const draftModeRef = useRef<ExternalShareExpiryMode>(draftMode);
  draftModeRef.current = draftMode;
  const draftMaxDaysInputRef = useRef<string>(draftMaxDaysInput);
  draftMaxDaysInputRef.current = draftMaxDaysInput;
  const policyVersionRef = useRef<string | null>(null);
  policyVersionRef.current = policy?.version ?? null;
  const saveTokenRef = useRef<symbol | null>(null);
  const revokingGrantTokensRef = useRef<Map<string, symbol>>(new Map());
  const pendingRevokeGrantIntentRef = useRef<Map<string, { signature: string; key: string }>>(
    new Map()
  );
  const onAuthRevokedRef = useRef(onAuthRevoked);
  onAuthRevokedRef.current = onAuthRevoked;
  const maxDaysInputRef = useRef<HTMLInputElement | null>(null);
  const reasonInputRef = useRef<HTMLTextAreaElement | null>(null);
  const backfillInputRef = useRef<HTMLInputElement | null>(null);
  const initialHydratedRef = useRef(false);

  const scopeMatches = loadedScopeKey === userScopeKey;

  const invalidatePreview = useCallback(() => {
    previewReqIdRef.current += 1;
    previewInFlightRef.current = false;
    setPreview(null);
    setPreviewItems([]);
    setPreviewLoading(false);
    setPreviewLoadingMore(false);
  }, []);

  const handleStaleAccessEpoch = useCallback(
    (message: string) => {
      epochGenRef.current += 1;
      draftGenRef.current += 1;
      policyReqIdRef.current += 1;
      grantsPageEpochRef.current += 1;
      activeGrantsFirstPageInFlightRef.current = false;
      draftDirtyRef.current = false;
      draftBaseVersionRef.current = null;
      initialHydratedRef.current = false;
      saveTokenRef.current = null;
      revokingGrantTokensRef.current.clear();
      pendingRevokeGrantIntentRef.current.clear();
      setLoading(false);
      setSaving(false);
      setRevokingGrantIds(new Set());
      setPolicy(null);
      setLoadError(message);
      setDraftMode('required');
      setDraftMaxDaysInput('');
      setDraftReason('');
      setDraftBackfillLocal('');
      setMaxDaysError(null);
      setReasonError(null);
      setBackfillError(null);
      setNotice(null);
      setActiveGrants([]);
      setActiveGrantsTotal(0);
      setActiveGrantsCursor(null);
      setActiveGrantsHasMore(false);
      setActiveGrantsLoading(false);
      setActiveGrantsLoadingMore(false);
      invalidatePreview();
      setRequiresRepreviewAfterConflict(true);
      setActiveGrantsError(message);
    },
    [invalidatePreview]
  );

  const enterPolicyUnavailableState = useCallback(
    (err: unknown) => {
      policyReqIdRef.current += 1;
      previewReqIdRef.current += 1;
      previewInFlightRef.current = false;
      setLoading(false);
      setPolicy(null);
      setPreview(null);
      setPreviewItems([]);
      setPreviewLoading(false);
      setPreviewLoadingMore(false);
      setConflictNotice(null);
      setNotice(null);
      setLoadError(
        formatExternalShareExpiryError(
          err,
          '社外共有期限方針を取得できないため、安全のため変更操作を停止しました。'
        )
      );
    },
    []
  );

  const purgeState = useCallback((reason?: 'unauthenticated' | 'forbidden') => {
    scopeGenRef.current += 1;
    epochGenRef.current += 1;
    draftGenRef.current += 1;
    policyReqIdRef.current += 1;
    previewReqIdRef.current += 1;
    previewInFlightRef.current = false;
    grantsReqIdRef.current += 1;
    grantsPageEpochRef.current += 1;
    activeGrantsFirstPageInFlightRef.current = false;
    draftDirtyRef.current = false;
    draftBaseVersionRef.current = null;
    saveTokenRef.current = null;
    revokingGrantTokensRef.current.clear();
    pendingRevokeGrantIntentRef.current.clear();
    initialHydratedRef.current = false;
    setLoadedScopeKey('');
    setPolicy(null);
    setLoading(false);
    setLoadError(null);
    setDraftMode('required');
    setDraftMaxDaysInput('');
    setDraftReason('');
    setDraftBackfillLocal('');
    setMaxDaysError(null);
    setReasonError(null);
    setBackfillError(null);
    setPreview(null);
    setPreviewItems([]);
    setPreviewLoading(false);
    setPreviewLoadingMore(false);
    setPreviewError(null);
    setRequiresRepreviewAfterConflict(false);
    setActiveGrants([]);
    setActiveGrantsTotal(0);
    setActiveGrantsHasMore(false);
    setActiveGrantsCursor(null);
    setActiveGrantsLoading(false);
    setActiveGrantsLoadingMore(false);
    setActiveGrantsError(null);
    setSaving(false);
    setRevokingGrantIds(new Set());
    setNotice(null);
    setConflictNotice(null);
    if (reason) {
      authRevokedRef.current = true;
      onAuthRevokedRef.current?.(reason);
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      policyReqIdRef.current += 1;
      previewReqIdRef.current += 1;
      grantsReqIdRef.current += 1;
      saveTokenRef.current = null;
      revokingGrantTokensRef.current.clear();
      pendingRevokeGrantIntentRef.current.clear();
    };
  }, []);

  useEffect(() => {
    return registerAuthPurgeHook(() => {
      authRevokedRef.current = true;
      purgeState();
    });
  }, [purgeState]);

  const loadActiveGrants = useCallback(
    async (options?: { cursor?: string; append?: boolean }) => {
      if (!mountedRef.current || authRevokedRef.current || !canView) return;
      const isAppend = Boolean(options?.append);
      if (isAppend && (activeGrantsLoading || activeGrantsFirstPageInFlightRef.current)) {
        return;
      }
      const scopeGen = scopeGenRef.current;
      const epochGen = epochGenRef.current;
      const pageEpoch = isAppend
        ? grantsPageEpochRef.current
        : (grantsPageEpochRef.current += 1);
      const reqId = grantsReqIdRef.current + 1;
      grantsReqIdRef.current = reqId;
      setActiveGrantsError(null);
      if (isAppend) {
        setActiveGrantsLoadingMore(true);
      } else {
        activeGrantsFirstPageInFlightRef.current = true;
        setActiveGrantsLoading(true);
        setActiveGrantsLoadingMore(false);
        setActiveGrantsCursor(null);
        setActiveGrantsHasMore(false);
      }
      try {
        const res = await listActiveExternalShareGrants({
          limit: 100,
          ...(options?.cursor ? { cursor: options.cursor } : {}),
        });
        if (
          !mountedRef.current ||
          authRevokedRef.current ||
          scopeGenRef.current !== scopeGen ||
          epochGenRef.current !== epochGen ||
          grantsPageEpochRef.current !== pageEpoch ||
          grantsReqIdRef.current !== reqId
        ) {
          return;
        }
        setLoadedScopeKey(userScopeKey);
        setActiveGrantsTotal(res.totalCount);
        setActiveGrantsHasMore(res.hasMore);
        setActiveGrantsCursor(res.nextCursor);
        setActiveGrants((prev) => (isAppend ? [...prev, ...res.items] : res.items));
      } catch (err) {
        if (
          !mountedRef.current ||
          authRevokedRef.current ||
          scopeGenRef.current !== scopeGen ||
          epochGenRef.current !== epochGen ||
          grantsPageEpochRef.current !== pageEpoch ||
          grantsReqIdRef.current !== reqId
        ) {
          return;
        }
        const revoked = isAuthRevocationError(err);
        if (revoked) {
          purgeState(revoked);
          return;
        }
        if (
          err instanceof ApiClientError &&
          err.status === 409 &&
          err.code?.toUpperCase() === 'STALE_ACCESS_EPOCH'
        ) {
          handleStaleAccessEpoch(
            '認可情報が更新されたため一覧とプレビューをクリアしました。先頭ページから再読み込みしてください。'
          );
          return;
        }
        if (
          isAppend &&
          err instanceof ApiClientError &&
          err.status === 400 &&
          err.code?.toUpperCase() === 'INVALID_REQUEST'
        ) {
          setActiveGrantsCursor(null);
          setActiveGrantsHasMore(false);
          setActiveGrantsError(
            '一覧のページカーソルが無効または期限切れになりました。先頭ページから再読み込みしてください。'
          );
          return;
        }
        setActiveGrantsError(
          formatExternalShareExpiryError(err, '有効な社外共有グラント一覧の取得に失敗しました。')
        );
      } finally {
        if (
          mountedRef.current &&
          !authRevokedRef.current &&
          scopeGenRef.current === scopeGen &&
          epochGenRef.current === epochGen &&
          grantsPageEpochRef.current === pageEpoch &&
          grantsReqIdRef.current === reqId
        ) {
          if (!isAppend) {
            activeGrantsFirstPageInFlightRef.current = false;
          }
          setActiveGrantsLoading(false);
          setActiveGrantsLoadingMore(false);
        }
      }
    },
    [activeGrantsLoading, canView, handleStaleAccessEpoch, purgeState, userScopeKey]
  );

  const loadPolicy = useCallback(
    async (options?: {
      syncDraft?: boolean;
      keepConflictNotice?: boolean;
      expectedDraftGen?: number;
    }): Promise<ExternalShareExpiryPolicyDto | null> => {
      if (!mountedRef.current || authRevokedRef.current || !canView) return null;
      const scopeGen = scopeGenRef.current;
      const epochGen = epochGenRef.current;
      const reqId = policyReqIdRef.current + 1;
      policyReqIdRef.current = reqId;
      setLoading(true);
      setLoadError(null);
      if (!options?.keepConflictNotice) {
        setConflictNotice(null);
      }
      try {
        const res = await getExternalShareExpiryPolicy();
        if (
          !mountedRef.current ||
          authRevokedRef.current ||
          scopeGenRef.current !== scopeGen ||
          epochGenRef.current !== epochGen ||
          policyReqIdRef.current !== reqId
        ) {
          return null;
        }
        const prevVersion = policyVersionRef.current;
        setLoadedScopeKey(userScopeKey);
        setPolicy(res);
        const shouldSyncDraft =
          !draftDirtyRef.current ||
          !initialHydratedRef.current ||
          (options?.syncDraft === true &&
            (options.expectedDraftGen === undefined ||
              draftGenRef.current === options.expectedDraftGen));
        if (shouldSyncDraft) {
          const nextMaxDaysInput =
            res.mode === 'disabled' || res.maxDays === null ? '' : String(res.maxDays);
          if (
            res.mode !== draftModeRef.current ||
            nextMaxDaysInput !== draftMaxDaysInputRef.current
          ) {
            draftGenRef.current += 1;
          }
          setDraftMode(res.mode);
          setDraftMaxDaysInput(nextMaxDaysInput);
          draftDirtyRef.current = false;
          draftBaseVersionRef.current = res.version;
          initialHydratedRef.current = true;
          if (prevVersion !== null && prevVersion !== res.version) {
            invalidatePreview();
          }
        } else if (
          draftBaseVersionRef.current !== null &&
          res.version !== draftBaseVersionRef.current
        ) {
          invalidatePreview();
          setRequiresRepreviewAfterConflict(true);
          setConflictNotice(
            (prev) =>
              prev ??
              `他の管理者によって方針が更新されました（最新: v${res.version}）。現在の入力内容で「再プレビューを実行」してから保存してください。`
          );
        }
        return res;
      } catch (err) {
        if (
          !mountedRef.current ||
          authRevokedRef.current ||
          scopeGenRef.current !== scopeGen ||
          epochGenRef.current !== epochGen ||
          policyReqIdRef.current !== reqId
        ) {
          return null;
        }
        const revoked = isAuthRevocationError(err);
        if (revoked) {
          purgeState(revoked);
          return null;
        }
        if (
          err instanceof ApiClientError &&
          err.status === 409 &&
          err.code?.toUpperCase() === 'STALE_ACCESS_EPOCH'
        ) {
          const msg = formatExternalShareExpiryError(
            err,
            '認可情報が更新されたため一覧とプレビューをクリアしました。再読み込みしてください。'
          );
          handleStaleAccessEpoch(msg);
          return null;
        }
        setPolicy(null);
        invalidatePreview();
        setLoadError(
          formatExternalShareExpiryError(err, '社外共有期限方針の取得に失敗しました。')
        );
        return null;
      } finally {
        if (
          mountedRef.current &&
          !authRevokedRef.current &&
          scopeGenRef.current === scopeGen &&
          epochGenRef.current === epochGen &&
          policyReqIdRef.current === reqId
        ) {
          setLoading(false);
        }
      }
    },
    [canView, handleStaleAccessEpoch, invalidatePreview, purgeState, userScopeKey]
  );

  useEffect(() => {
    authRevokedRef.current = false;
    purgeState();
    if (canView) {
      void loadPolicy({ syncDraft: true });
      void loadActiveGrants();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [userScopeKey, canView]);

  const parsedDraftMaxDays = useMemo(
    () =>
      draftMode === 'disabled'
        ? { ok: true as const, value: null }
        : parseMaxExpiryDaysInput(draftMaxDaysInput),
    [draftMode, draftMaxDaysInput]
  );

  const draftSummary: ExternalShareExpiryPolicySummary | null = parsedDraftMaxDays.ok
    ? {
        mode: draftMode,
        maxDays: draftMode === 'disabled' ? null : parsedDraftMaxDays.value,
      }
    : null;

  const visiblePolicy = scopeMatches ? policy : null;
  const visiblePreview = scopeMatches ? preview : null;
  const visiblePreviewItems = scopeMatches ? previewItems : [];
  const visibleActiveGrants = scopeMatches ? activeGrants : [];

  const requiresReason = useMemo(
    () =>
      visiblePolicy && draftSummary
        ? computeRequiresPolicyChangeReason(
            { mode: visiblePolicy.mode, maxDays: visiblePolicy.maxDays },
            draftSummary
          )
        : false,
    [visiblePolicy, draftSummary]
  );

  // Clear hidden relaxation reason whenever transition stops requiring it (P2 #3).
  useEffect(() => {
    if (!requiresReason && (draftReason !== '' || reasonError !== null)) {
      setDraftReason('');
      setReasonError(null);
    }
  }, [requiresReason, draftReason, reasonError]);

  const previewIsFresh = useMemo(() => {
    if (!visiblePolicy || !draftSummary || !visiblePreview) return false;
    return (
      visiblePreview.currentVersion === visiblePolicy.version &&
      matchesProposedPolicy(visiblePreview, draftSummary.mode, draftSummary.maxDays)
    );
  }, [visiblePolicy, draftSummary, visiblePreview]);

  const previewNeedsBackfill = Boolean(previewIsFresh && visiblePreview?.needsBackfill);
  const saveBlockedByConflict = requiresRepreviewAfterConflict && !previewIsFresh;

  async function runPreview(options?: {
    overrideMode?: ExternalShareExpiryMode;
    overrideMaxDays?: number | null;
    cursor?: string;
    append?: boolean;
  }): Promise<ExternalShareExpiryPreviewDto | null> {
    if (!mountedRef.current || authRevokedRef.current || !canView || !visiblePolicy) {
      return null;
    }
    const targetMode = options?.overrideMode ?? draftMode;
    let targetMaxDays: number | null = null;
    if (targetMode !== 'disabled') {
      if (options?.overrideMaxDays !== undefined) {
        targetMaxDays = options.overrideMaxDays;
      } else {
        const parsed = parseMaxExpiryDaysInput(draftMaxDaysInput);
        if (!parsed.ok) {
          setMaxDaysError(parsed.message);
          maxDaysInputRef.current?.focus();
          return null;
        }
        targetMaxDays = parsed.value;
      }
    }
    setMaxDaysError(null);
    setPreviewError(null);
    const scopeGen = scopeGenRef.current;
    const epochGen = epochGenRef.current;
    const reqId = previewReqIdRef.current + 1;
    previewReqIdRef.current = reqId;
    previewInFlightRef.current = true;
    if (options?.append) {
      setPreviewLoadingMore(true);
    } else {
      setPreviewLoading(true);
    }
    try {
      const res = await previewExternalShareExpiryPolicy({
        mode: targetMode,
        maxDays: targetMaxDays,
        limit: 100,
        ...(options?.cursor ? { cursor: options.cursor } : {}),
      });
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        epochGenRef.current !== epochGen ||
        previewReqIdRef.current !== reqId
      ) {
        return null;
      }
      setLoadedScopeKey(userScopeKey);
      setPreview(res);
      setPreviewItems((prev) =>
        options?.append ? [...prev, ...res.existingNoExpiryShares] : res.existingNoExpiryShares
      );
      const currentDraftMaxParsed =
        draftModeRef.current === 'disabled'
          ? { ok: true as const, value: null }
          : parseMaxExpiryDaysInput(draftMaxDaysInputRef.current);
      const matchesActiveDraftAndVersion =
        currentDraftMaxParsed.ok &&
        res.currentVersion === policyVersionRef.current &&
        res.proposedPolicy.mode === draftModeRef.current &&
        res.proposedPolicy.maxDays ===
          (draftModeRef.current === 'disabled' ? null : currentDraftMaxParsed.value);
      if (matchesActiveDraftAndVersion) {
        // Clear conflictNotice only; keep requiresRepreviewAfterConflict true until save succeeds
        // so any subsequent draft edit immediately re-blocks save until re-previewed (R3-P2-02).
        setConflictNotice(null);
      }
      return res;
    } catch (err) {
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        epochGenRef.current !== epochGen ||
        previewReqIdRef.current !== reqId
      ) {
        return null;
      }
      const revoked = isAuthRevocationError(err);
      if (revoked) {
        purgeState(revoked);
        return null;
      }
      if (isExternalSharePolicyUnavailableError(err)) {
        enterPolicyUnavailableState(err);
        return null;
      }
      if (isExternalSharePolicyConflictError(err)) {
        const msg = formatExternalShareExpiryError(
          err,
          'プレビュー中に対象データまたは方針が変更されました。再度プレビューを実行してください。'
        );
        if (
          err instanceof ApiClientError &&
          err.status === 409 &&
          err.code?.toUpperCase() === 'STALE_ACCESS_EPOCH'
        ) {
          handleStaleAccessEpoch(msg);
        } else {
          invalidatePreview();
          setRequiresRepreviewAfterConflict(true);
        }
        setConflictNotice(msg);
        void loadPolicy({ keepConflictNotice: true });
      } else {
        setPreviewError(
          formatExternalShareExpiryError(err, '影響プレビューの取得に失敗しました。')
        );
      }
      return null;
    } finally {
      if (
        mountedRef.current &&
        !authRevokedRef.current &&
        scopeGenRef.current === scopeGen &&
        epochGenRef.current === epochGen &&
        previewReqIdRef.current === reqId
      ) {
        previewInFlightRef.current = false;
        setPreviewLoading(false);
        setPreviewLoadingMore(false);
      }
    }
  }

  async function handleRevokeShareGrant(grantId: string) {
    if (!mountedRef.current || authRevokedRef.current || !canView) return;
    if (revokingGrantTokensRef.current.has(grantId)) return;
    const scopeGen = scopeGenRef.current;
    const capturedEpochGen = epochGenRef.current;
    const capturedDraftGen = draftGenRef.current;
    const token = Symbol(grantId);
    revokingGrantTokensRef.current.set(grantId, token);
    setRevokingGrantIds(new Set(revokingGrantTokensRef.current.keys()));
    setNotice(null);
    setPreviewError(null);
    setActiveGrantsError(null);
    const revokeSignature = JSON.stringify([scopeGen, capturedEpochGen, grantId]);
    let revokeIdempotencyKey: string;
    const existingIntent = pendingRevokeGrantIntentRef.current.get(grantId);
    if (existingIntent?.signature === revokeSignature) {
      revokeIdempotencyKey = existingIntent.key;
    } else {
      revokeIdempotencyKey = createIdempotencyKey();
      pendingRevokeGrantIntentRef.current.set(grantId, {
        signature: revokeSignature,
        key: revokeIdempotencyKey,
      });
    }
    try {
      await revokeExternalShareGrant(grantId, {
        idempotencyKey: revokeIdempotencyKey,
      });
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        epochGenRef.current !== capturedEpochGen
      ) {
        return;
      }
      if (
        revokingGrantTokensRef.current.get(grantId) === token &&
        pendingRevokeGrantIntentRef.current.get(grantId)?.key === revokeIdempotencyKey
      ) {
        pendingRevokeGrantIntentRef.current.delete(grantId);
      }
      setActiveGrants((prev) => prev.filter((item) => item.id !== grantId));
      setActiveGrantsTotal((prev) => Math.max(0, prev - 1));
      setActiveGrantsCursor(null);
      setActiveGrantsHasMore(false);
      // Unconditionally invalidate any displayed or in-flight preview so late responses
      // cannot resurrect the revoked row or leave a stale count/digest (R4-P2-01).
      const shouldRefreshPreview =
        (previewRef.current !== null || previewInFlightRef.current) &&
        draftGenRef.current === capturedDraftGen;
      invalidatePreview();
      setNotice({
        tone: 'success',
        text: '社外共有リンクグラントを早期失効しました。一覧を更新しています。',
      });
      await Promise.all([
        loadActiveGrants(),
        shouldRefreshPreview ? runPreview() : Promise.resolve(null),
      ]);
    } catch (err) {
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        epochGenRef.current !== capturedEpochGen
      ) {
        return;
      }
      const revoked = isAuthRevocationError(err);
      if (revoked) {
        if (
          revokingGrantTokensRef.current.get(grantId) === token &&
          pendingRevokeGrantIntentRef.current.get(grantId)?.key === revokeIdempotencyKey
        ) {
          pendingRevokeGrantIntentRef.current.delete(grantId);
        }
        purgeState(revoked);
        return;
      }
      if (
        err instanceof ApiClientError &&
        err.status < 500 &&
        err.status !== 429 &&
        err.status !== 408 &&
        revokingGrantTokensRef.current.get(grantId) === token &&
        pendingRevokeGrantIntentRef.current.get(grantId)?.key === revokeIdempotencyKey
      ) {
        pendingRevokeGrantIntentRef.current.delete(grantId);
      }
      const msg = formatExternalShareExpiryError(
        err,
        '社外共有グラントの失効に失敗しました。'
      );
      if (
        err instanceof ApiClientError &&
        err.status === 409 &&
        err.code?.toUpperCase() === 'STALE_ACCESS_EPOCH'
      ) {
        handleStaleAccessEpoch(msg);
        return;
      }
      setActiveGrantsError(msg);
      setPreviewError(msg);
    } finally {
      if (revokingGrantTokensRef.current.get(grantId) === token) {
        revokingGrantTokensRef.current.delete(grantId);
        if (mountedRef.current && !authRevokedRef.current && scopeGenRef.current === scopeGen) {
          setRevokingGrantIds(new Set(revokingGrantTokensRef.current.keys()));
        }
      }
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!mountedRef.current || authRevokedRef.current || !canEdit || !visiblePolicy) return;
    if (renderEpochGen !== epochGenRef.current) return;
    if (saving || saveTokenRef.current !== null || saveBlockedByConflict) return;

    setNotice(null);
    setMaxDaysError(null);
    setReasonError(null);
    setBackfillError(null);

    const parsedMax =
      draftMode === 'disabled'
        ? { ok: true as const, value: null }
        : parseMaxExpiryDaysInput(draftMaxDaysInput);
    if (!parsedMax.ok) {
      setMaxDaysError(parsedMax.message);
      maxDaysInputRef.current?.focus();
      return;
    }

    const nextSummary: ExternalShareExpiryPolicySummary = {
      mode: draftMode,
      maxDays: draftMode === 'disabled' ? null : parsedMax.value,
    };

    const needReasonNow = computeRequiresPolicyChangeReason(
      { mode: visiblePolicy.mode, maxDays: visiblePolicy.maxDays },
      nextSummary
    );
    const trimmedReason = draftReason.trim();
    if (needReasonNow && trimmedReason.length === 0) {
      setReasonError('「必須」から緩和する場合は変更理由の入力が必須です。');
      reasonInputRef.current?.focus();
      return;
    }
    if (needReasonNow && trimmedReason.length > MAX_POLICY_CHANGE_REASON_LEN) {
      setReasonError(`変更理由は ${MAX_POLICY_CHANGE_REASON_LEN} 文字以内で入力してください。`);
      reasonInputRef.current?.focus();
      return;
    }

    let backfillIso: string | null = null;
    if (previewIsFresh && visiblePreview?.needsBackfill) {
      if (!draftBackfillLocal.trim()) {
        setBackfillError('既存の無期限社外共有に付与する有効期限を指定してください。');
        backfillInputRef.current?.focus();
        return;
      }
      const converted = localDateTimeInputToIso(draftBackfillLocal);
      if (!converted) {
        setBackfillError('一括付与する有効期限は正しい日時形式で入力してください。');
        backfillInputRef.current?.focus();
        return;
      }
      const nowMs = Date.now();
      const targetMs = Date.parse(converted);
      if (targetMs <= nowMs) {
        setBackfillError('一括付与する有効期限は現在より未来の日時を指定してください。');
        backfillInputRef.current?.focus();
        return;
      }
      if (nextSummary.maxDays !== null && targetMs > nowMs + nextSummary.maxDays * 86_400_000) {
        setBackfillError(`一括付与する有効期限は上限（${nextSummary.maxDays} 日以内）で指定してください。`);
        backfillInputRef.current?.focus();
        return;
      }
      backfillIso = converted;
    }

    const scopeGen = scopeGenRef.current;
    const capturedEpochGen = epochGenRef.current;
    const capturedDraftGen = draftGenRef.current;
    const token = Symbol('save-expiry-policy');
    saveTokenRef.current = token;
    setSaving(true);
    setConflictNotice(null);

    try {
      const updated = await updateExternalShareExpiryPolicy({
        mode: nextSummary.mode,
        maxDays: nextSummary.maxDays,
        expectedVersion: visiblePolicy.version,
        ...(previewIsFresh && visiblePreview
          ? { expectedImpactDigest: visiblePreview.impactDigest }
          : {}),
        // Only send relaxation reason when required by the current transition (P2 #3).
        ...(needReasonNow ? { reason: trimmedReason } : {}),
        ...(backfillIso ? { backfillExpiresAt: backfillIso } : {}),
      });
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        epochGenRef.current !== capturedEpochGen
      ) {
        return;
      }
      if (draftGenRef.current === capturedDraftGen) {
        setDraftReason('');
        setDraftBackfillLocal('');
      }
      setConflictNotice(null);
      setRequiresRepreviewAfterConflict(false);
      setNotice({
        tone: 'success',
        text: updated.changed
          ? `社外共有の期限方針を「${formatPolicySummary({ mode: updated.mode, maxDays: updated.maxDays })}」に更新しました（v${updated.version}、更新対象 ${updated.affectedShareCount} 件）。`
          : '現在の設定と変更はありませんでした。',
      });
      invalidatePreview();
      await Promise.all([
        loadPolicy({ syncDraft: true, expectedDraftGen: capturedDraftGen }),
        loadActiveGrants(),
      ]);
    } catch (err) {
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        epochGenRef.current !== capturedEpochGen
      ) {
        return;
      }
      const revoked = isAuthRevocationError(err);
      if (revoked) {
        purgeState(revoked);
        return;
      }
      if (isExternalSharePolicyUnavailableError(err)) {
        enterPolicyUnavailableState(err);
        return;
      }
      if (isExternalSharePolicyConflictError(err)) {
        const msg = formatExternalShareExpiryError(
          err,
          '他の変更と競合しました。最新の方針を再読み込みしました。再プレビューして影響対象を確認してから適用してください。'
        );
        setConflictNotice(msg);
        setNotice(null);
        setDraftBackfillLocal('');
        setBackfillError(null);
        // Always invalidate preview/digest on save conflict (P2 #4).
        if (
          err instanceof ApiClientError &&
          err.status === 409 &&
          err.code?.toUpperCase() === 'STALE_ACCESS_EPOCH'
        ) {
          handleStaleAccessEpoch(msg);
        } else {
          invalidatePreview();
          setRequiresRepreviewAfterConflict(true);
        }
        await loadPolicy({ syncDraft: false, keepConflictNotice: true });
        return;
      }
      setNotice({
        tone: 'error',
        text: formatExternalShareExpiryError(err, '社外共有期限方針の更新に失敗しました。'),
      });
    } finally {
      if (saveTokenRef.current === token) {
        saveTokenRef.current = null;
        if (mountedRef.current && !authRevokedRef.current && scopeGenRef.current === scopeGen) {
          setSaving(false);
        }
      }
    }
  }

  if (!canView) {
    return null;
  }

  const maxDaysInputId = `${baseId}-max-days`;
  const maxDaysHintId = `${baseId}-max-days-hint`;
  const maxDaysErrorId = `${baseId}-max-days-error`;
  const reasonInputId = `${baseId}-reason`;
  const reasonHintId = `${baseId}-reason-hint`;
  const reasonErrorId = `${baseId}-reason-error`;
  const backfillInputId = `${baseId}-backfill`;
  const backfillHintId = `${baseId}-backfill-hint`;
  const backfillErrorId = `${baseId}-backfill-error`;
  const previewCaptionId = `${baseId}-preview-caption`;
  const activeGrantsCaptionId = `${baseId}-active-grants-caption`;
  const historyCaptionId = `${baseId}-history-caption`;

  return (
    <section
      aria-labelledby={`${baseId}-heading`}
      data-testid="external-share-expiry-section"
      className="space-y-4 rounded-xl border border-[#e7e7ea] bg-white p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#eef0fc] text-[#5e6ad2]">
            <CalendarClock className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h2
              id={`${baseId}-heading`}
              className="text-[0.875rem] font-semibold text-[#111214]"
            >
              社外共有の有効期限方針
            </h2>
            <p className="text-[0.6875rem] text-[#55565a]">
              テナント全体で社外共有の期限設定を「必須 / 任意 / 使わない」から選択できます。既存の期限付き共有はモード変更後も期限切れで自動的に無効化されます。
            </p>
          </div>
        </div>

        <button
          type="button"
          data-testid="external-share-expiry-reload-btn"
          onClick={() => {
            void loadPolicy({ syncDraft: false });
            void loadActiveGrants();
          }}
          disabled={loading || activeGrantsLoading}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[#d7d7dc] bg-white px-2.5 text-[0.75rem] font-medium text-[#111214] hover:bg-[#f2f2f4] disabled:opacity-50"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading || activeGrantsLoading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          期限方針を更新
        </button>
      </div>

      {!canEdit && (
        <div
          role="note"
          data-testid="external-share-expiry-readonly-banner"
          className="flex items-center gap-2 rounded-lg border border-sky-200 bg-sky-50 px-3.5 py-2.5 text-xs text-sky-900"
        >
          <Eye className="h-4 w-4 shrink-0 text-sky-700" aria-hidden="true" />
          <span>
            設定変更は sys_admin 専用です。sec_admin は方針の閲覧・影響プレビュー・社外共有グラントの早期失効を行えます。
          </span>
        </div>
      )}

      {conflictNotice && (
        <div
          role="alert"
          aria-live="assertive"
          data-testid="external-share-expiry-conflict-notice"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
        >
          <span className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
            <span>{conflictNotice}</span>
          </span>
          <button
            type="button"
            data-testid="external-share-expiry-conflict-preview-btn"
            disabled={previewLoading || loading || !visiblePolicy}
            onClick={() => void runPreview()}
            className="inline-flex h-7 items-center gap-1 rounded-md border border-amber-300 bg-white px-2.5 text-[0.6875rem] font-medium text-amber-900 hover:bg-amber-100 disabled:opacity-50"
          >
            再プレビューを実行
          </button>
        </div>
      )}

      {notice && (
        <div
          role="status"
          aria-live="polite"
          data-testid="external-share-expiry-notice"
          className={`flex items-center gap-2 rounded-lg border px-3.5 py-2.5 text-xs ${
            notice.tone === 'success'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : notice.tone === 'warning'
                ? 'border-amber-200 bg-amber-50 text-amber-900'
                : 'border-red-200 bg-red-50 text-red-700'
          }`}
        >
          {notice.tone === 'success' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          ) : (
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      {loadError && !visiblePolicy && (
        <div
          role="alert"
          data-testid="external-share-expiry-load-error"
          className="flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3.5 py-3 text-xs text-red-800"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            {loadError} 安全のため、設定を読み込めるまで変更操作を停止しています。
          </span>
        </div>
      )}

      {(loading || (!scopeMatches && !loadError)) && !visiblePolicy ? (
        <div
          data-testid="external-share-expiry-loading"
          className="flex items-center gap-2 py-6 text-xs text-[#55565a]"
        >
          <Loader2 className="h-4 w-4 animate-spin text-[#5e6ad2]" aria-hidden="true" />
          社外共有期限方針を読み込み中...
        </div>
      ) : visiblePolicy ? (
        <>
          <div
            data-testid="external-share-expiry-current-summary"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#e7e7ea] bg-[#f9f9fa] px-3.5 py-2.5 text-xs text-[#111214]"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[#55565a]">現在の方針:</span>
              <span className="rounded-md bg-[#eef0fc] px-2 py-0.5 font-semibold text-[#3f4bb0]">
                {formatPolicySummary({ mode: visiblePolicy.mode, maxDays: visiblePolicy.maxDays })}
              </span>
              <span className="font-mono text-[0.6875rem] text-[#55565a]">
                v{visiblePolicy.version}
              </span>
            </div>
            <span className="text-[0.6875rem] text-[#55565a]">
              最終更新: {formatAuditDateTime(visiblePolicy.updatedAt)}
            </span>
          </div>

          <form
            aria-labelledby={`${baseId}-heading`}
            onSubmit={handleSubmit}
            noValidate
            className="space-y-4 rounded-xl border border-[#e7e7ea] bg-[#f9f9fa] p-4"
          >
            <fieldset disabled={saving} className="space-y-4">
              <legend className="sr-only">社外共有の有効期限設定フォーム</legend>
              <fieldset className="space-y-2.5">
                <legend className="text-xs font-semibold text-[#111214]">
                  有効期限モード
                </legend>
                <div className="space-y-2">
                  {MODE_ORDER.map((mode) => {
                    const meta = EXTERNAL_SHARE_EXPIRY_MODE_META[mode];
                    const radioId = `${baseId}-mode-${mode}`;
                    return (
                      <label
                        key={mode}
                        htmlFor={radioId}
                        className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-xs transition ${
                          draftMode === mode
                            ? 'border-[#5e6ad2] bg-white shadow-xs'
                            : 'border-[#e7e7ea] bg-white/60 hover:bg-white'
                        }`}
                      >
                        <input
                          id={radioId}
                          type="radio"
                          name="externalShareExpiryMode"
                          value={mode}
                          checked={draftMode === mode}
                          data-testid={`external-share-expiry-mode-${mode}`}
                          onChange={() => {
                            draftGenRef.current += 1;
                            draftDirtyRef.current = true;
                            invalidatePreview();
                            setDraftMode(mode);
                            if (mode === 'disabled') {
                              setDraftMaxDaysInput('');
                              setMaxDaysError(null);
                            }
                            setBackfillError(null);
                            setReasonError(null);
                          }}
                          className="mt-0.5 h-3.5 w-3.5 accent-[#5e6ad2]"
                        />
                        <span className="space-y-0.5">
                          <span className="block font-semibold text-[#111214]">
                            {meta.label}
                          </span>
                          <span className="block text-[0.6875rem] text-[#55565a]">
                            {meta.description}
                          </span>
                        </span>
                      </label>
                    );
                  })}
                </div>
              </fieldset>

              {draftMode !== 'disabled' && (
                <div className="space-y-1.5">
                  <label
                    htmlFor={maxDaysInputId}
                    className="block text-xs font-semibold text-[#111214]"
                  >
                    上限日数（任意）
                  </label>
                  <p id={maxDaysHintId} className="text-[0.6875rem] text-[#55565a]">
                    空欄の場合は上限なし。指定する場合は {EXTERNAL_SHARE_EXPIRY_MIN_DAYS}〜
                    {EXTERNAL_SHARE_EXPIRY_MAX_DAYS} の整数を入力してください。
                  </p>
                  <input
                    ref={maxDaysInputRef}
                    id={maxDaysInputId}
                    name="maxDays"
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]*"
                    autoComplete="off"
                    data-testid="external-share-expiry-max-days-input"
                    value={draftMaxDaysInput}
                    aria-invalid={maxDaysError ? 'true' : 'false'}
                    aria-describedby={
                      maxDaysError ? `${maxDaysHintId} ${maxDaysErrorId}` : maxDaysHintId
                    }
                    placeholder="例: 30"
                    onChange={(e) => {
                      draftGenRef.current += 1;
                      draftDirtyRef.current = true;
                      invalidatePreview();
                      setDraftMaxDaysInput(e.target.value);
                      if (maxDaysError) setMaxDaysError(null);
                    }}
                    className={`w-full rounded-lg border bg-white px-3 py-1.5 text-xs text-[#111214] focus:border-[#5e6ad2] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#5e6ad2]/40 sm:max-w-xs ${
                      maxDaysError ? 'border-red-500' : 'border-[#d7d7dc]'
                    }`}
                  />
                  {maxDaysError && (
                    <p
                      id={maxDaysErrorId}
                      role="alert"
                      className="text-[0.6875rem] font-medium text-red-700"
                    >
                      {maxDaysError}
                    </p>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  data-testid="external-share-expiry-preview-btn"
                  disabled={previewLoading || saving}
                  onClick={() => void runPreview()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[#d7d7dc] bg-white px-3 text-xs font-medium text-[#111214] hover:bg-[#f2f2f4] disabled:opacity-50"
                >
                  {previewLoading && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                  影響プレビューを実行
                </button>
                {visiblePreview && !previewIsFresh && (
                  <span
                    data-testid="external-share-expiry-preview-stale"
                    className="rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 text-[0.6875rem] font-medium text-amber-800"
                  >
                    設定が変更されたためプレビューは最新ではありません
                  </span>
                )}
              </div>

              {previewError && (
                <div
                  role="alert"
                  className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
                >
                  {previewError}
                </div>
              )}

              {visiblePreview && (
                <div
                  data-testid="external-share-expiry-preview-result"
                  className="space-y-3 rounded-lg border border-[#d7d7dc] bg-white p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-3">
                      <span>
                        影響対象合計:{' '}
                        <strong data-testid="external-share-expiry-total-affected">
                          {visiblePreview.totalAffectedCount}
                        </strong>{' '}
                        件
                      </span>
                      <span className="text-[#55565a]">
                        無期限: {visiblePreview.totalNoExpiryCount} 件（権限{' '}
                        {visiblePreview.affectedNoExpiryPermissionsCount} / グラント{' '}
                        {visiblePreview.affectedNoExpiryShareGrantsCount}）
                      </span>
                      <span className="text-[#55565a]">
                        上限超過:{' '}
                        {visiblePreview.affectedExceedingPermissionsCount +
                          visiblePreview.affectedExceedingShareGrantsCount}{' '}
                        件
                      </span>
                    </div>
                    <span
                      className="font-mono text-[0.6875rem] text-[#55565a]"
                      title={visiblePreview.impactDigest}
                    >
                      digest: {visiblePreview.impactDigest.slice(0, 12)}
                    </span>
                  </div>

                  {visiblePreview.cutoffExpiresAt && (
                    <p className="text-[0.6875rem] text-[#55565a]">
                      新上限適用後のカットオフ日時: {formatAuditDateTime(visiblePreview.cutoffExpiresAt)}
                    </p>
                  )}

                  {visiblePreviewItems.length > 0 ? (
                    <div
                      role="region"
                      tabIndex={0}
                      aria-labelledby={previewCaptionId}
                      className="max-h-60 overflow-auto rounded-lg border border-[#e7e7ea]"
                    >
                      <table className="w-full min-w-[600px] border-collapse text-left text-xs">
                        <caption id={previewCaptionId} className="sr-only">
                          影響を受ける既存の無期限社外共有一覧
                        </caption>
                        <thead className="sticky top-0 bg-[#f2f2f4] text-[0.6875rem] text-[#55565a]">
                          <tr>
                            <th scope="col" className="px-3 py-2 font-medium">種別</th>
                            <th scope="col" className="px-3 py-2 font-medium">対象</th>
                            <th scope="col" className="px-3 py-2 font-medium">共有先</th>
                            <th scope="col" className="px-3 py-2 font-medium">権限</th>
                            <th scope="col" className="px-3 py-2 font-medium">操作</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#e7e7ea]">
                          {visiblePreviewItems.map((item) => (
                            <tr
                              key={`${item.shareType}:${item.id}`}
                              data-testid={`external-share-preview-row-${item.shareType}-${item.id}`}
                            >
                              <td className="px-3 py-2 font-mono text-[0.6875rem] text-[#55565a]">
                                {item.shareType === 'share_grant' ? '共有グラント' : '権限'}
                              </td>
                              <th scope="row" className="px-3 py-2 font-medium text-[#111214]">
                                <span>{item.targetName}</span>
                                <span className="ml-1.5 font-mono text-[0.625rem] font-normal text-[#55565a]">
                                  ({item.id.slice(0, 8)})
                                </span>
                              </th>
                              <td className="px-3 py-2 text-[#55565a]">{item.granteeLabel}</td>
                              <td className="px-3 py-2 text-[#55565a]">{item.role}</td>
                              <td className="px-3 py-2">
                                {item.shareType === 'share_grant' ? (
                                  <button
                                    type="button"
                                    data-testid={`external-share-revoke-grant-${item.id}`}
                                    aria-label={`${item.targetName} (ID: ${item.id}) の社外共有グラントを早期失効`}
                                    disabled={revokingGrantIds.has(item.id)}
                                    onClick={() => void handleRevokeShareGrant(item.id)}
                                    className="inline-flex h-7 items-center gap-1 rounded-md border border-red-200 bg-white px-2 text-[0.6875rem] font-medium text-red-700 hover:bg-red-50 disabled:opacity-50"
                                  >
                                    {revokingGrantIds.has(item.id) ? (
                                      <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                                    ) : (
                                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                                    )}
                                    早期失効
                                  </button>
                                ) : (
                                  <span className="text-[0.6875rem] text-[#55565a]">
                                    一括期限付与または対象画面で解除
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <p className="text-[0.6875rem] text-[#55565a]">
                      無期限の社外共有はありません。
                    </p>
                  )}

                  {visiblePreview.hasMore && visiblePreview.nextCursor && (
                    <div className="flex justify-end">
                      <button
                        type="button"
                        disabled={previewLoadingMore}
                        onClick={() =>
                          void runPreview({
                            overrideMode: visiblePreview.proposedPolicy.mode,
                            overrideMaxDays: visiblePreview.proposedPolicy.maxDays,
                            cursor: visiblePreview.nextCursor ?? undefined,
                            append: true,
                          })
                        }
                        className="inline-flex h-7 items-center gap-1 rounded-md border border-[#d7d7dc] bg-white px-2.5 text-[0.6875rem] font-medium text-[#111214] hover:bg-[#f2f2f4] disabled:opacity-50"
                      >
                        {previewLoadingMore && (
                          <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                        )}
                        さらに読み込む
                      </button>
                    </div>
                  )}
                </div>
              )}

              {previewNeedsBackfill && canEdit && (
                <div className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label
                      htmlFor={backfillInputId}
                      className="text-xs font-semibold text-amber-950"
                    >
                      既存無期限共有への一括付与期限（必須）
                    </label>
                    <div className="flex items-center gap-1">
                      {([7, 30] as const)
                        .filter(
                          (d) =>
                            !draftSummary ||
                            draftSummary.maxDays === null ||
                            d <= draftSummary.maxDays
                        )
                        .map((days) => (
                          <button
                            key={days}
                            type="button"
                            onClick={() => {
                              draftGenRef.current += 1;
                              setDraftBackfillLocal(buildPresetLocalDateTime(days));
                              setBackfillError(null);
                            }}
                            className="rounded border border-amber-300 bg-white px-2 py-0.5 text-[0.625rem] font-medium text-amber-900 hover:bg-amber-100"
                          >
                            {days}日後
                          </button>
                        ))}
                    </div>
                  </div>
                  <p id={backfillHintId} className="text-[0.6875rem] text-amber-900">
                    「必須」を適用するため、未期限の既存社外共有 {visiblePreview?.totalNoExpiryCount ?? 0} 件にまとめて設定する未来の有効期限を指定してください。
                  </p>
                  <input
                    ref={backfillInputRef}
                    id={backfillInputId}
                    name="backfillExpiresAt"
                    type="datetime-local"
                    data-testid="external-share-expiry-backfill-input"
                    value={draftBackfillLocal}
                    required
                    aria-invalid={backfillError ? 'true' : 'false'}
                    aria-describedby={
                      backfillError ? `${backfillHintId} ${backfillErrorId}` : backfillHintId
                    }
                    onChange={(e) => {
                      draftGenRef.current += 1;
                      setDraftBackfillLocal(e.target.value);
                      if (backfillError) setBackfillError(null);
                    }}
                    className={`w-full rounded-lg border bg-white px-3 py-1.5 text-xs text-[#111214] sm:max-w-xs ${
                      backfillError ? 'border-red-500' : 'border-amber-300'
                    }`}
                  />
                  {backfillError && (
                    <p
                      id={backfillErrorId}
                      role="alert"
                      className="text-[0.6875rem] font-medium text-red-700"
                    >
                      {backfillError}
                    </p>
                  )}
                </div>
              )}

              {requiresReason && canEdit && (
                <div className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50 p-3">
                  <label
                    htmlFor={reasonInputId}
                    className="block text-xs font-semibold text-amber-950"
                  >
                    変更理由（必須）
                  </label>
                  <p id={reasonHintId} className="text-[0.6875rem] text-amber-900">
                    「必須」から緩和する場合は理由が必須です（1〜{MAX_POLICY_CHANGE_REASON_LEN}{' '}
                    文字）。この理由は変更履歴に保存され、監査ログ本文には含めません。
                  </p>
                  <textarea
                    ref={reasonInputRef}
                    id={reasonInputId}
                    name="reason"
                    rows={2}
                    maxLength={MAX_POLICY_CHANGE_REASON_LEN}
                    required
                    data-testid="external-share-expiry-reason-input"
                    value={draftReason}
                    aria-invalid={reasonError ? 'true' : 'false'}
                    aria-describedby={
                      reasonError ? `${reasonHintId} ${reasonErrorId}` : reasonHintId
                    }
                    onChange={(e) => {
                      draftGenRef.current += 1;
                      setDraftReason(e.target.value);
                      if (reasonError) setReasonError(null);
                    }}
                    className={`w-full rounded-lg border bg-white px-3 py-1.5 text-xs text-[#111214] ${
                      reasonError ? 'border-red-500' : 'border-amber-300'
                    }`}
                  />
                  {reasonError && (
                    <p
                      id={reasonErrorId}
                      role="alert"
                      className="text-[0.6875rem] font-medium text-red-700"
                    >
                      {reasonError}
                    </p>
                  )}
                </div>
              )}

              {canEdit && (
                <div className="flex flex-wrap items-center justify-end gap-2">
                  {saveBlockedByConflict && (
                    <span className="text-[0.6875rem] font-medium text-amber-800">
                      競合が発生したため、現在の設定で「再プレビューを実行」してください。
                    </span>
                  )}
                  <button
                    type="submit"
                    data-testid="external-share-expiry-save-btn"
                    disabled={saving || saveBlockedByConflict}
                    className="inline-flex h-8 items-center gap-1.5 rounded-md bg-[#5e6ad2] px-4 text-xs font-semibold text-white hover:bg-[#4f5ac2] disabled:opacity-50"
                  >
                    {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                    期限方針を保存
                  </button>
                </div>
              )}
            </fieldset>
          </form>

          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#111214]">
                <Link2 className="h-3.5 w-3.5 text-[#5e6ad2]" aria-hidden="true" />
                有効な社外共有グラント（期限付き含む・{activeGrantsTotal} 件）
              </h3>
            </div>
            {activeGrantsError && (
              <div
                role="alert"
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
              >
                <span>{activeGrantsError}</span>
                <button
                  type="button"
                  data-testid="active-external-share-grants-reload-btn"
                  disabled={activeGrantsLoading}
                  onClick={() => void loadActiveGrants()}
                  className="inline-flex h-7 items-center gap-1 rounded-md border border-red-300 bg-white px-2.5 text-[0.6875rem] font-medium text-red-800 hover:bg-red-100 disabled:opacity-50"
                >
                  先頭ページから再読み込み
                </button>
              </div>
            )}
            {activeGrantsLoading && visibleActiveGrants.length === 0 ? (
              <p className="rounded-lg border border-[#e7e7ea] px-3.5 py-4 text-center text-xs text-[#55565a]">
                読み込み中...
              </p>
            ) : visibleActiveGrants.length === 0 ? (
              <p className="rounded-lg border border-[#e7e7ea] px-3.5 py-4 text-center text-xs text-[#55565a]">
                有効な社外共有グラントはありません。
              </p>
            ) : (
              <div
                role="region"
                tabIndex={0}
                aria-labelledby={activeGrantsCaptionId}
                className="overflow-x-auto rounded-lg border border-[#e7e7ea]"
              >
                <table
                  data-testid="active-external-share-grants-table"
                  className="w-full min-w-[640px] border-collapse text-left text-xs"
                >
                  <caption id={activeGrantsCaptionId} className="sr-only">
                    有効な社外共有グラント一覧（期限付き含む）
                  </caption>
                  <thead className="bg-[#f2f2f4] text-[0.6875rem] text-[#55565a]">
                    <tr>
                      <th scope="col" className="px-3 py-2 font-medium">ファイル</th>
                      <th scope="col" className="px-3 py-2 font-medium">共有先</th>
                      <th scope="col" className="px-3 py-2 font-medium">有効期限</th>
                      <th scope="col" className="px-3 py-2 font-medium">作成日時</th>
                      <th scope="col" className="px-3 py-2 font-medium">付与者</th>
                      <th scope="col" className="px-3 py-2 font-medium">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#e7e7ea]">
                    {visibleActiveGrants.map((grant) => {
                      const shortGrantId = grant.id.slice(0, 8);
                      const expiryLabel = grant.expiresAt
                        ? formatAuditDateTime(grant.expiresAt)
                        : '無期限';
                      return (
                        <tr
                          key={grant.id}
                          data-testid={`active-share-grant-row-${grant.id}`}
                        >
                          <th scope="row" className="px-3 py-2 font-medium text-[#111214]">
                            <span>{grant.fileName}</span>
                            <span className="ml-1.5 font-mono text-[0.625rem] font-normal text-[#55565a]">
                              ({shortGrantId})
                            </span>
                          </th>
                          <td className="px-3 py-2 text-[#55565a]">{grant.granteeLabel}</td>
                          <td className="px-3 py-2 whitespace-nowrap text-[#111214]">
                            {expiryLabel}
                          </td>
                          <td className="px-3 py-2 whitespace-nowrap text-[#55565a]">
                            {formatAuditDateTime(grant.createdAt)}
                          </td>
                          <td className="px-3 py-2 text-[#55565a]">{grant.grantedByName}</td>
                          <td className="px-3 py-2">
                            <button
                              type="button"
                              data-testid={`active-share-grant-revoke-${grant.id}`}
                              aria-label={`${grant.fileName} (ID: ${grant.id} / ${expiryLabel}) の社外共有グラントを早期失効`}
                              disabled={revokingGrantIds.has(grant.id)}
                              onClick={() => void handleRevokeShareGrant(grant.id)}
                              className="inline-flex h-7 items-center gap-1 rounded-md border border-red-200 bg-white px-2 text-[0.6875rem] font-medium text-red-700 hover:bg-red-50 disabled:opacity-50"
                            >
                              {revokingGrantIds.has(grant.id) ? (
                                <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                              ) : (
                                <Trash2 className="h-3 w-3" aria-hidden="true" />
                              )}
                              早期失効
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            {activeGrantsHasMore && activeGrantsCursor && (
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={activeGrantsLoading || activeGrantsLoadingMore || revokingGrantIds.size > 0 || saving}
                  onClick={() =>
                    void loadActiveGrants({
                      cursor: activeGrantsCursor,
                      append: true,
                    })
                  }
                  className="inline-flex h-7 items-center gap-1 rounded-md border border-[#d7d7dc] bg-white px-2.5 text-[0.6875rem] font-medium text-[#111214] hover:bg-[#f2f2f4] disabled:opacity-50"
                >
                  {activeGrantsLoadingMore && (
                    <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                  )}
                  グラントをさらに読み込む
                </button>
              </div>
            )}
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-semibold text-[#111214]">
              最近の変更履歴（最新 20 件）
            </h3>
            {visiblePolicy.recentHistory.length === 0 ? (
              <p className="rounded-lg border border-[#e7e7ea] px-3.5 py-4 text-center text-xs text-[#55565a]">
                変更履歴はまだありません。
              </p>
            ) : (
              <div
                role="region"
                tabIndex={0}
                aria-labelledby={historyCaptionId}
                className="overflow-x-auto rounded-lg border border-[#e7e7ea]"
              >
                <table
                  data-testid="external-share-expiry-history-table"
                  className="w-full min-w-[640px] border-collapse text-left text-xs"
                >
                  <caption id={historyCaptionId} className="sr-only">
                    社外共有期限方針の変更履歴
                  </caption>
                  <thead className="bg-[#f2f2f4] text-[0.6875rem] text-[#55565a]">
                    <tr>
                      <th scope="col" className="px-3 py-2 font-medium">日時</th>
                      <th scope="col" className="px-3 py-2 font-medium">変更内容</th>
                      <th scope="col" className="px-3 py-2 font-medium">影響件数</th>
                      <th scope="col" className="px-3 py-2 font-medium">変更者</th>
                      <th scope="col" className="px-3 py-2 font-medium">理由</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#e7e7ea]">
                    {visiblePolicy.recentHistory.map((item) => (
                      <tr key={item.id}>
                        <th scope="row" className="whitespace-nowrap px-3 py-2 font-normal text-[#55565a]">
                          {formatAuditDateTime(item.createdAt)}
                        </th>
                        <td className="px-3 py-2 text-[#111214]">
                          {formatPolicySummary({
                            mode: item.previousMode,
                            maxDays: item.previousMaxDays,
                          })}{' '}
                          →{' '}
                          <span className="font-medium">
                            {formatPolicySummary({
                              mode: item.newMode,
                              maxDays: item.newMaxDays,
                            })}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-[#55565a]">
                          {item.affectedShareCount} 件
                        </td>
                        <td className="px-3 py-2 text-[#55565a]">
                          {item.actorEmail ?? item.actorId}
                        </td>
                        <td className="max-w-xs break-words px-3 py-2 text-[#111214]">
                          {item.reason ?? '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      ) : null}
    </section>
  );
}
