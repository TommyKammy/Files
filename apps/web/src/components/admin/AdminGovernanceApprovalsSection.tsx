'use client';

import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Eye,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { ModalShell } from '@/components/ModalShell';
import {
  ApiClientError,
  cancelGovernanceOperation,
  decideGovernanceApproval,
  formatGovernanceConflictNotice,
  formatGovernanceDecideError,
  formatGovernanceDecisionSummary,
  getGovernanceOperation,
  GOVERNANCE_APPROVAL_STATUS_LABELS,
  GOVERNANCE_OPERATION_STATUS_LABELS,
  GOVERNANCE_PURPOSE_LABELS,
  GOVERNANCE_TRIGGER_LABELS,
  listGovernanceApprovals,
  listGovernanceRules,
  listGovernanceWorkflows,
  registerAuthPurgeHook,
  runGovernanceConflictReload,
  type GovernanceApprovalDto,
  type GovernanceApprovalStatus,
  type GovernanceOperationBundleDto,
  type GovernanceRuleDto,
  type GovernanceWorkflowDto,
} from '@/lib/files-api';
import { formatAuditDateTime } from '@/lib/formatters';
import type { AuthUser } from '@/types/files';

type ActiveTab = 'approvals' | 'definitions';
type StatusFilter = 'all' | GovernanceApprovalStatus;

const STATUS_FILTER_OPTIONS: ReadonlyArray<{ id: StatusFilter; label: string }> = [
  { id: 'pending', label: '承認待ち' },
  { id: 'approved', label: '承認済み' },
  { id: 'rejected', label: '却下' },
  { id: 'expired', label: '期限切れ' },
  { id: 'canceled', label: 'キャンセル済み' },
  { id: 'all', label: 'すべて' },
];

const APPROVAL_BADGE_CLASS: Record<GovernanceApprovalStatus, string> = {
  pending: 'border-amber-200 bg-amber-50 text-amber-800',
  approved: 'border-emerald-200 bg-emerald-50 text-emerald-800',
  rejected: 'border-rose-200 bg-rose-50 text-rose-800',
  expired: 'border-slate-200 bg-slate-100 text-slate-600',
  canceled: 'border-slate-200 bg-slate-100 text-slate-600',
};

function canAccessGovernanceQueue(user: AuthUser | null): boolean {
  if (!user || user.userType === 'guest') return false;
  return user.role === 'sys_admin' || user.role === 'sec_admin';
}

function isAuthRevocationError(err: unknown): 'unauthenticated' | 'forbidden' | null {
  if (!(err instanceof ApiClientError)) return null;
  if (err.status === 401) return 'unauthenticated';
  if (err.status === 403) return 'forbidden';
  return null;
}

export function AdminGovernanceApprovalsSection({
  user,
  onAuthRevoked,
}: {
  user: AuthUser | null;
  onAuthRevoked?: (reason: 'unauthenticated' | 'forbidden') => void;
}) {
  const baseId = useId();
  const allowed = canAccessGovernanceQueue(user);

  const [activeTab, setActiveTab] = useState<ActiveTab>('approvals');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('pending');
  const activeTabRef = useRef<ActiveTab>(activeTab);
  activeTabRef.current = activeTab;
  const statusFilterRef = useRef<StatusFilter>(statusFilter);
  statusFilterRef.current = statusFilter;

  const [authRevokedReason, setAuthRevokedReason] = useState<string | null>(null);
  const authRevokedRef = useRef(false);
  const onAuthRevokedRef = useRef(onAuthRevoked);
  onAuthRevokedRef.current = onAuthRevoked;

  const [approvals, setApprovals] = useState<GovernanceApprovalDto[]>([]);
  const [approvalsLoadedFilter, setApprovalsLoadedFilter] =
    useState<StatusFilter | null>(null);
  const approvalsLoadedFilterRef = useRef<StatusFilter | null>(null);
  const [approvalsLoading, setApprovalsLoading] = useState(false);
  const [approvalsError, setApprovalsError] = useState<string | null>(null);
  const approvalsReqIdRef = useRef(0);

  const [rules, setRules] = useState<GovernanceRuleDto[]>([]);
  const [workflows, setWorkflows] = useState<GovernanceWorkflowDto[]>([]);
  const [defsLoading, setDefsLoading] = useState(false);
  const [defsError, setDefsError] = useState<string | null>(null);
  const defsReqIdRef = useRef(0);

  const [busyOperationIds, setBusyOperationIds] = useState<ReadonlySet<string>>(
    () => new Set()
  );
  const busyOperationIdsRef = useRef<Set<string>>(new Set());
  const [staleConflictOpIds, setStaleConflictOpIds] = useState<
    ReadonlySet<string>
  >(() => new Set());
  const staleConflictOpIdsRef = useRef<Set<string>>(new Set());
  const [staleDetailOpIds, setStaleDetailOpIds] = useState<ReadonlySet<string>>(
    () => new Set()
  );
  const staleDetailOpIdsRef = useRef<Set<string>>(new Set());
  const clearStaleDetailOp = useCallback((operationId: string) => {
    if (!staleDetailOpIdsRef.current.has(operationId)) return;
    staleDetailOpIdsRef.current.delete(operationId);
    setStaleDetailOpIds(new Set(staleDetailOpIdsRef.current));
  }, []);
  const clearAllStaleDetailOps = useCallback(() => {
    if (staleDetailOpIdsRef.current.size === 0) return;
    staleDetailOpIdsRef.current.clear();
    setStaleDetailOpIds(new Set());
  }, []);
  const markStaleConflictOp = useCallback((operationId: string) => {
    staleConflictOpIdsRef.current.add(operationId);
    setStaleConflictOpIds(new Set(staleConflictOpIdsRef.current));
    staleDetailOpIdsRef.current.add(operationId);
    setStaleDetailOpIds(new Set(staleDetailOpIdsRef.current));
    // Invalidate any pre-decision list or detail GETs so they cannot overwrite
    // the conflict/terminal lock with stale pending rows.
    approvalsReqIdRef.current += 1;
    setApprovalsLoading(false);
    if (detailOpenRef.current && detailOperationIdRef.current === operationId) {
      detailReqIdRef.current += 1;
      setDetailLoading(false);
    }
  }, []);
  const clearStaleConflictOps = useCallback(() => {
    if (staleConflictOpIdsRef.current.size === 0) return;
    staleConflictOpIdsRef.current.clear();
    setStaleConflictOpIds(new Set());
  }, []);
  const addBusyOperation = useCallback((operationId: string) => {
    busyOperationIdsRef.current.add(operationId);
    setBusyOperationIds(new Set(busyOperationIdsRef.current));
  }, []);
  const removeBusyOperation = useCallback((operationId: string) => {
    busyOperationIdsRef.current.delete(operationId);
    setBusyOperationIds(new Set(busyOperationIdsRef.current));
  }, []);
  const [decisionNotice, setDecisionNotice] = useState<{
    tone: 'success' | 'warning' | 'error';
    text: string;
  } | null>(null);
  const [refusedNotices, setRefusedNotices] = useState<
    Array<{
      operationId: string;
      targetLabel: string;
      failureCode: string;
      text: string;
    }>
  >([]);
  const [conflictNotices, setConflictNotices] = useState<
    Array<{
      operationId: string;
      targetLabel: string;
      conflictCode: string;
      tone: 'warning' | 'error';
      text: string;
      reloading: boolean;
    }>
  >([]);
  const upsertConflictNotice = useCallback(
    (nextItem: {
      operationId: string;
      targetLabel: string;
      conflictCode: string;
      tone: 'warning' | 'error';
      text: string;
      reloading: boolean;
    }) => {
      setConflictNotices((prev) => [
        nextItem,
        ...prev.filter((entry) => entry.operationId !== nextItem.operationId),
      ]);
    },
    []
  );
  const removeConflictNotice = useCallback((operationId: string) => {
    setConflictNotices((prev) =>
      prev.some((entry) => entry.operationId === operationId)
        ? prev.filter((entry) => entry.operationId !== operationId)
        : prev
    );
  }, []);
  const ensureFinalizedAbortedConflictNotice = useCallback(
    (params: {
      operationId: string;
      targetLabel: string;
      conflictCode: string;
      createIfMissing: boolean;
    }) => {
      const finalizedText = `対象ファイルまたは承認状態が他で更新されたため実行しませんでした。最新の承認状態を確認してから再度判断してください。 (${params.conflictCode})`;
      setConflictNotices((prev) => {
        const existing = prev.find(
          (entry) => entry.operationId === params.operationId
        );
        if (existing) {
          if (!existing.reloading) return prev;
          return prev.map((entry) =>
            entry.operationId === params.operationId
              ? {
                  ...entry,
                  reloading: false,
                  tone: 'warning',
                  text: finalizedText,
                }
              : entry
          );
        }
        if (!params.createIfMissing) return prev;
        return [
          {
            operationId: params.operationId,
            targetLabel: params.targetLabel,
            conflictCode: params.conflictCode,
            tone: 'warning',
            text: finalizedText,
            reloading: false,
          },
          ...prev,
        ];
      });
    },
    []
  );
  const decisionNoticeGenRef = useRef(0);
  const mutationSeqRef = useRef(0);
  const reloadingNoticeGenRef = useRef<number | null>(null);
  const setManagedDecisionNotice = useCallback(
    (
      next: { tone: 'success' | 'warning' | 'error'; text: string } | null,
      options?: { isConflictReloading?: boolean; noticeGen?: number }
    ) => {
      if (options?.isConflictReloading && options.noticeGen !== undefined) {
        reloadingNoticeGenRef.current = options.noticeGen;
      } else {
        reloadingNoticeGenRef.current = null;
      }
      setDecisionNotice(next);
    },
    []
  );
  const clearStaleConflictReloadingNotice = useCallback(() => {
    if (
      reloadingNoticeGenRef.current !== null &&
      reloadingNoticeGenRef.current === decisionNoticeGenRef.current
    ) {
      decisionNoticeGenRef.current += 1;
      setManagedDecisionNotice(null);
    }
  }, [setManagedDecisionNotice]);
  const clearOwnedReloadingNotice = useCallback(
    (ownerNoticeGen: number) => {
      if (
        reloadingNoticeGenRef.current === ownerNoticeGen &&
        decisionNoticeGenRef.current === ownerNoticeGen
      ) {
        setManagedDecisionNotice(null);
      }
    },
    [setManagedDecisionNotice]
  );

  const [detailBundle, setDetailBundle] =
    useState<GovernanceOperationBundleDto | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [detailOpen, setDetailOpen] = useState(false);
  const detailOpenRef = useRef(false);
  const detailOperationIdRef = useRef<string | null>(null);
  const detailReqIdRef = useRef(0);

  const closeDetailModal = useCallback(() => {
    detailOpenRef.current = false;
    detailOperationIdRef.current = null;
    detailReqIdRef.current += 1;
    clearAllStaleDetailOps();
    setDetailOpen(false);
    setDetailLoading(false);
    setDetailError(null);
    setDetailBundle(null);
  }, [clearAllStaleDetailOps]);

  const userScopeKey = user
    ? `${user.tenantId}:${user.id}:${user.role}:${user.userType}`
    : null;
  const prevUserScopeRef = useRef<string | null>(userScopeKey);
  const scopeGenRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      scopeGenRef.current += 1;
      decisionNoticeGenRef.current += 1;
      mutationSeqRef.current += 1;
      reloadingNoticeGenRef.current = null;
      approvalsReqIdRef.current += 1;
      defsReqIdRef.current += 1;
      detailReqIdRef.current += 1;
      busyOperationIdsRef.current.clear();
      staleConflictOpIdsRef.current.clear();
      staleDetailOpIdsRef.current.clear();
    };
  }, []);

  const purgeGovernanceState = useCallback(
    (reason: 'unauthenticated' | 'forbidden') => {
      if (!mountedRef.current) return;
      scopeGenRef.current += 1;
      decisionNoticeGenRef.current += 1;
      mutationSeqRef.current += 1;
      approvalsReqIdRef.current += 1;
      defsReqIdRef.current += 1;
      detailReqIdRef.current += 1;
      detailOpenRef.current = false;
      detailOperationIdRef.current = null;
      busyOperationIdsRef.current.clear();
      clearStaleConflictOps();
      clearAllStaleDetailOps();
      authRevokedRef.current = true;
      setApprovals([]);
      approvalsLoadedFilterRef.current = null;
      setApprovalsLoadedFilter(null);
      setApprovalsError(null);
      setApprovalsLoading(false);
      setRules([]);
      setWorkflows([]);
      setDefsError(null);
      setDefsLoading(false);
      setDetailOpen(false);
      setDetailBundle(null);
      setDetailError(null);
      setDetailLoading(false);
      setManagedDecisionNotice(null);
      setRefusedNotices([]);
      setConflictNotices([]);
      setBusyOperationIds(new Set());
      setAuthRevokedReason(
        reason === 'unauthenticated'
          ? 'セッションが失効しました。再度サインインしてください。'
          : '管理者権限が取り消されたため、ガバナンス情報を消去しました。'
      );
      onAuthRevokedRef.current?.(reason);
    },
    [clearAllStaleDetailOps, clearStaleConflictOps, setManagedDecisionNotice]
  );

  useEffect(() => {
    if (prevUserScopeRef.current === userScopeKey) return;
    prevUserScopeRef.current = userScopeKey;
    scopeGenRef.current += 1;
    decisionNoticeGenRef.current += 1;
    mutationSeqRef.current += 1;
    reloadingNoticeGenRef.current = null;
    approvalsReqIdRef.current += 1;
    defsReqIdRef.current += 1;
    detailReqIdRef.current += 1;
    detailOpenRef.current = false;
    detailOperationIdRef.current = null;
    busyOperationIdsRef.current.clear();
    clearStaleConflictOps();
    clearAllStaleDetailOps();
    authRevokedRef.current = false;
    setAuthRevokedReason(null);
    setApprovals([]);
    approvalsLoadedFilterRef.current = null;
    setApprovalsLoadedFilter(null);
    setApprovalsError(null);
    setApprovalsLoading(false);
    setRules([]);
    setWorkflows([]);
    setDefsError(null);
    setDefsLoading(false);
    setDetailOpen(false);
    setDetailBundle(null);
    setDetailError(null);
    setDetailLoading(false);
    setManagedDecisionNotice(null);
    setRefusedNotices([]);
    setConflictNotices([]);
    setBusyOperationIds(new Set());
  }, [clearAllStaleDetailOps, clearStaleConflictOps, setManagedDecisionNotice, userScopeKey]);

  useEffect(() => {
    return registerAuthPurgeHook(() => {
      purgeGovernanceState('unauthenticated');
    });
  }, [purgeGovernanceState]);

  const loadApprovalsDetailed = useCallback(
    async (
      explicitFilter?: StatusFilter
    ): Promise<'reloaded' | 'superseded' | 'failed'> => {
      if (!mountedRef.current || !allowed || authRevokedRef.current) {
        return 'superseded';
      }
      const scopeGen = scopeGenRef.current;
      const targetFilter = explicitFilter ?? statusFilterRef.current;
      const reqId = approvalsReqIdRef.current + 1;
      approvalsReqIdRef.current = reqId;
      setApprovalsLoading(true);
      try {
        const res = await listGovernanceApprovals({
          status: targetFilter,
          limit: 50,
        });
        if (
          !mountedRef.current ||
          authRevokedRef.current ||
          scopeGenRef.current !== scopeGen ||
          approvalsReqIdRef.current !== reqId ||
          statusFilterRef.current !== targetFilter
        ) {
          return 'superseded';
        }
        setApprovals(res.approvals);
        approvalsLoadedFilterRef.current = targetFilter;
        setApprovalsLoadedFilter(targetFilter);
        clearStaleConflictOps();
        setApprovalsError(null);
        return 'reloaded';
      } catch (err) {
        if (
          !mountedRef.current ||
          authRevokedRef.current ||
          scopeGenRef.current !== scopeGen ||
          approvalsReqIdRef.current !== reqId ||
          statusFilterRef.current !== targetFilter
        ) {
          return 'superseded';
        }
        const revoked = isAuthRevocationError(err);
        if (revoked) {
          purgeGovernanceState(revoked);
          return 'superseded';
        }
        setApprovalsError(
          err instanceof ApiClientError
            ? err.message
            : '承認キューの取得に失敗しました。'
        );
        return 'failed';
      } finally {
        if (
          mountedRef.current &&
          !authRevokedRef.current &&
          scopeGenRef.current === scopeGen &&
          approvalsReqIdRef.current === reqId
        ) {
          setApprovalsLoading(false);
        }
      }
    },
    [allowed, clearStaleConflictOps, purgeGovernanceState]
  );

  const loadApprovals = useCallback(
    async (explicitFilter?: StatusFilter): Promise<boolean> =>
      (await loadApprovalsDetailed(explicitFilter)) === 'reloaded',
    [loadApprovalsDetailed]
  );

  const loadDefinitions = useCallback(async () => {
    if (!mountedRef.current || !allowed || authRevokedRef.current) return;
    const scopeGen = scopeGenRef.current;
    const reqId = defsReqIdRef.current + 1;
    defsReqIdRef.current = reqId;
    setDefsLoading(true);
    try {
      const [rulesRes, workflowsRes] = await Promise.all([
        listGovernanceRules({ limit: 50 }),
        listGovernanceWorkflows({ limit: 50 }),
      ]);
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        defsReqIdRef.current !== reqId
      ) {
        return;
      }
      setRules(rulesRes.rules);
      setWorkflows(workflowsRes.workflows);
      setDefsError(null);
    } catch (err) {
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        defsReqIdRef.current !== reqId
      ) {
        return;
      }
      const revoked = isAuthRevocationError(err);
      if (revoked) {
        purgeGovernanceState(revoked);
        return;
      }
      setDefsError(
        err instanceof ApiClientError
          ? err.message
          : 'ルール・ワークフロー定義の取得に失敗しました。'
      );
    } finally {
      if (
        mountedRef.current &&
        !authRevokedRef.current &&
        scopeGenRef.current === scopeGen &&
        defsReqIdRef.current === reqId
      ) {
        setDefsLoading(false);
      }
    }
  }, [allowed, purgeGovernanceState]);

  useEffect(() => {
    if (!allowed || authRevokedRef.current) return;
    if (activeTab === 'approvals') {
      void loadApprovals(statusFilter);
    } else {
      void loadDefinitions();
    }
  }, [allowed, activeTab, statusFilter, userScopeKey, loadApprovals, loadDefinitions]);

  if (!allowed) return null;

  if (authRevokedReason) {
    return (
      <section
        data-testid="governance-access-denied"
        role="alert"
        className="rounded-xl border border-amber-200 bg-amber-50 p-5 text-xs text-amber-900"
      >
        {authRevokedReason}
      </section>
    );
  }

  async function reloadDetailForOperation(
    opId: string,
    scopeGen: number
  ): Promise<'reloaded' | 'superseded' | 'failed'> {
    if (!mountedRef.current || authRevokedRef.current || scopeGenRef.current !== scopeGen) {
      return 'superseded';
    }
    const reqId = detailReqIdRef.current + 1;
    detailReqIdRef.current = reqId;
    setDetailLoading(true);
    try {
      const refreshed = await getGovernanceOperation(opId);
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        detailReqIdRef.current !== reqId
      ) {
        return 'superseded';
      }
      setDetailBundle(refreshed);
      setDetailError(null);
      clearStaleDetailOp(opId);
      return 'reloaded';
    } catch (detailErr) {
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        detailReqIdRef.current !== reqId
      ) {
        return 'superseded';
      }
      const detailRevoked = isAuthRevocationError(detailErr);
      if (detailRevoked) {
        purgeGovernanceState(detailRevoked);
        return 'superseded';
      }
      setDetailError(
        detailErr instanceof ApiClientError
          ? detailErr.message
          : '操作詳細の取得に失敗しました。'
      );
      return 'failed';
    } finally {
      if (
        mountedRef.current &&
        !authRevokedRef.current &&
        scopeGenRef.current === scopeGen &&
        detailReqIdRef.current === reqId
      ) {
        setDetailLoading(false);
      }
    }
  }

  async function handleDecide(
    approval: GovernanceApprovalDto,
    decision: 'approved' | 'rejected',
    reason?: 'returned'
  ) {
    const opId = approval.operationId;
    const targetLabel = approval.targetName ?? approval.targetId;
    if (
      !mountedRef.current ||
      authRevokedRef.current ||
      approvalsLoadedFilterRef.current !== statusFilterRef.current ||
      staleConflictOpIdsRef.current.has(opId) ||
      busyOperationIdsRef.current.has(opId)
    ) {
      return;
    }
    const scopeGen = scopeGenRef.current;
    const myNoticeGen = decisionNoticeGenRef.current + 1;
    decisionNoticeGenRef.current = myNoticeGen;
    mutationSeqRef.current += 1;
    addBusyOperation(opId);
    setManagedDecisionNotice(null);
    try {
      const bundle = await decideGovernanceApproval(approval.id, {
        decision,
        expectedTargetVersion: approval.targetVersion,
        ...(reason ? { reason } : {}),
      });
      if (!mountedRef.current || authRevokedRef.current || scopeGenRef.current !== scopeGen) return;
      if (bundle.operation.status !== 'pending_approval') {
        markStaleConflictOp(opId);
      }
      const summary = formatGovernanceDecisionSummary(bundle);
      if (bundle.operation.status === 'refused') {
        mutationSeqRef.current += 1;
        const nextItem = {
          operationId: bundle.operation.id,
          targetLabel:
            bundle.operation.targetName ?? bundle.operation.targetId,
          failureCode: bundle.operation.failureCode ?? 'HOST_REFUSED',
          text: summary.text,
        };
        setRefusedNotices((prev) => [
          nextItem,
          ...prev.filter((item) => item.operationId !== nextItem.operationId),
        ]);
        removeConflictNotice(opId);
        if (decisionNoticeGenRef.current === myNoticeGen) {
          setManagedDecisionNotice(null);
        }
      } else {
        mutationSeqRef.current += 1;
        removeConflictNotice(opId);
        setRefusedNotices((prev) =>
          prev.some((item) => item.operationId === opId)
            ? prev.filter((item) => item.operationId !== opId)
            : prev
        );
        if (
          decisionNoticeGenRef.current === myNoticeGen ||
          reloadingNoticeGenRef.current !== null
        ) {
          if (decisionNoticeGenRef.current !== myNoticeGen) {
            decisionNoticeGenRef.current += 1;
          }
          setManagedDecisionNotice(summary);
        }
      }
      if (detailOpenRef.current && detailOperationIdRef.current === bundle.operation.id) {
        detailReqIdRef.current += 1;
        setDetailLoading(false);
        setDetailError(null);
        setDetailBundle(bundle);
        clearStaleDetailOp(bundle.operation.id);
      }
      if (activeTabRef.current === 'approvals') {
        await loadApprovals(statusFilterRef.current);
      }
    } catch (err) {
      if (!mountedRef.current || authRevokedRef.current || scopeGenRef.current !== scopeGen) return;
      const revoked = isAuthRevocationError(err);
      if (revoked) {
        purgeGovernanceState(revoked);
        return;
      }
      const formatted = formatGovernanceDecideError(err);
      if (formatted.shouldReload && formatted.conflictCode) {
        const conflictCode = formatted.conflictCode;
        mutationSeqRef.current += 1;
        const conflictMutationSeq = mutationSeqRef.current;
        if (decisionNoticeGenRef.current === myNoticeGen) {
          setManagedDecisionNotice(
            {
              tone: formatted.tone,
              text: formatted.text,
            },
            { isConflictReloading: true, noticeGen: myNoticeGen }
          );
          removeConflictNotice(opId);
        } else {
          upsertConflictNotice({
            operationId: opId,
            targetLabel,
            conflictCode,
            tone: formatted.tone,
            text: formatted.text,
            reloading: true,
          });
        }
        markStaleConflictOp(opId);
        const reloadOutcome = await runGovernanceConflictReload({
          conflictCode,
          isApprovalsTabActive: () => activeTabRef.current === 'approvals',
          reloadApprovals: () => loadApprovalsDetailed(statusFilterRef.current),
          isDetailOpenForOperation: () =>
            detailOpenRef.current && detailOperationIdRef.current === opId,
          reloadDetail: () => reloadDetailForOperation(opId, scopeGen),
          // Keep reload liveness decoupled from notice generation so an older
          // conflict that invalidated a newer GET still refreshes the current filter.
          isStillActive: () =>
            mountedRef.current &&
            !authRevokedRef.current &&
            scopeGenRef.current === scopeGen,
          onNotice: (notice) => {
            if (decisionNoticeGenRef.current === myNoticeGen) {
              setManagedDecisionNotice(notice);
              removeConflictNotice(opId);
            } else {
              upsertConflictNotice({
                operationId: opId,
                targetLabel,
                conflictCode,
                tone: notice.tone,
                text: notice.text,
                reloading: false,
              });
            }
          },
        });
        if (reloadOutcome === 'aborted') {
          clearOwnedReloadingNotice(myNoticeGen);
          if (
            mountedRef.current &&
            !authRevokedRef.current &&
            scopeGenRef.current === scopeGen
          ) {
            const supersededByOtherMutation =
              mutationSeqRef.current !== conflictMutationSeq;
            ensureFinalizedAbortedConflictNotice({
              operationId: opId,
              targetLabel,
              conflictCode,
              createIfMissing: supersededByOtherMutation,
            });
          }
        }
      } else if (decisionNoticeGenRef.current === myNoticeGen) {
        setManagedDecisionNotice({
          tone: formatted.tone,
          text: formatted.text,
        });
      }
    } finally {
      if (
        mountedRef.current &&
        !authRevokedRef.current &&
        scopeGenRef.current === scopeGen
      ) {
        removeBusyOperation(opId);
      }
    }
  }

  async function handleInspect(operationId: string) {
    if (!mountedRef.current || authRevokedRef.current) return;
    const scopeGen = scopeGenRef.current;
    const reqId = detailReqIdRef.current + 1;
    detailReqIdRef.current = reqId;
    detailOpenRef.current = true;
    detailOperationIdRef.current = operationId;
    setDetailOpen(true);
    setDetailLoading(true);
    setDetailError(null);
    setDetailBundle(null);
    try {
      const bundle = await getGovernanceOperation(operationId);
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        detailReqIdRef.current !== reqId
      ) {
        return;
      }
      setDetailBundle(bundle);
      clearStaleDetailOp(operationId);
    } catch (err) {
      if (
        !mountedRef.current ||
        authRevokedRef.current ||
        scopeGenRef.current !== scopeGen ||
        detailReqIdRef.current !== reqId
      ) {
        return;
      }
      const revoked = isAuthRevocationError(err);
      if (revoked) {
        purgeGovernanceState(revoked);
        return;
      }
      setDetailError(
        err instanceof ApiClientError
          ? err.message
          : '操作詳細の取得に失敗しました。'
      );
    } finally {
      if (
        mountedRef.current &&
        !authRevokedRef.current &&
        scopeGenRef.current === scopeGen &&
        detailReqIdRef.current === reqId
      ) {
        setDetailLoading(false);
      }
    }
  }

  async function handleCancelOperation(operationId: string) {
    const targetLabel =
      detailBundle?.operation.id === operationId
        ? (detailBundle.operation.targetName ?? detailBundle.operation.targetId)
        : (approvals.find((item) => item.operationId === operationId)
            ?.targetName ?? operationId);
    if (
      !mountedRef.current ||
      authRevokedRef.current ||
      !detailOpenRef.current ||
      detailOperationIdRef.current !== operationId ||
      staleDetailOpIdsRef.current.has(operationId) ||
      busyOperationIdsRef.current.has(operationId)
    ) {
      return;
    }
    const scopeGen = scopeGenRef.current;
    const myNoticeGen = decisionNoticeGenRef.current + 1;
    decisionNoticeGenRef.current = myNoticeGen;
    mutationSeqRef.current += 1;
    addBusyOperation(operationId);
    setManagedDecisionNotice(null);
    try {
      const bundle = await cancelGovernanceOperation(operationId);
      if (!mountedRef.current || authRevokedRef.current || scopeGenRef.current !== scopeGen) return;
      markStaleConflictOp(operationId);
      const summary = formatGovernanceDecisionSummary(bundle);
      if (bundle.operation.status === 'refused') {
        mutationSeqRef.current += 1;
        const nextItem = {
          operationId: bundle.operation.id,
          targetLabel:
            bundle.operation.targetName ?? bundle.operation.targetId,
          failureCode: bundle.operation.failureCode ?? 'HOST_REFUSED',
          text: summary.text,
        };
        setRefusedNotices((prev) => [
          nextItem,
          ...prev.filter((item) => item.operationId !== nextItem.operationId),
        ]);
        removeConflictNotice(operationId);
        if (decisionNoticeGenRef.current === myNoticeGen) {
          setManagedDecisionNotice(null);
        }
      } else {
        mutationSeqRef.current += 1;
        removeConflictNotice(operationId);
        setRefusedNotices((prev) =>
          prev.some((item) => item.operationId === operationId)
            ? prev.filter((item) => item.operationId !== operationId)
            : prev
        );
        if (
          decisionNoticeGenRef.current === myNoticeGen ||
          reloadingNoticeGenRef.current !== null
        ) {
          if (decisionNoticeGenRef.current !== myNoticeGen) {
            decisionNoticeGenRef.current += 1;
          }
          setManagedDecisionNotice(summary);
        }
      }
      if (detailOpenRef.current && detailOperationIdRef.current === bundle.operation.id) {
        detailReqIdRef.current += 1;
        setDetailLoading(false);
        setDetailError(null);
        setDetailBundle(bundle);
        clearStaleDetailOp(bundle.operation.id);
      }
      if (activeTabRef.current === 'approvals') {
        await loadApprovals(statusFilterRef.current);
      }
    } catch (err) {
      if (!mountedRef.current || authRevokedRef.current || scopeGenRef.current !== scopeGen) return;
      const revoked = isAuthRevocationError(err);
      if (revoked) {
        purgeGovernanceState(revoked);
        return;
      }
      const formatted = formatGovernanceDecideError(err);
      if (formatted.shouldReload && formatted.conflictCode) {
        const conflictCode = formatted.conflictCode;
        mutationSeqRef.current += 1;
        const conflictMutationSeq = mutationSeqRef.current;
        markStaleConflictOp(operationId);
        if (decisionNoticeGenRef.current === myNoticeGen) {
          setManagedDecisionNotice(
            {
              tone: formatted.tone,
              text: formatted.text,
            },
            { isConflictReloading: true, noticeGen: myNoticeGen }
          );
          removeConflictNotice(operationId);
        } else {
          upsertConflictNotice({
            operationId,
            targetLabel,
            conflictCode,
            tone: formatted.tone,
            text: formatted.text,
            reloading: true,
          });
        }
        const reloadOutcome = await runGovernanceConflictReload({
          conflictCode,
          isApprovalsTabActive: () => activeTabRef.current === 'approvals',
          reloadApprovals: () => loadApprovalsDetailed(statusFilterRef.current),
          isDetailOpenForOperation: () =>
            detailOpenRef.current && detailOperationIdRef.current === operationId,
          reloadDetail: () => reloadDetailForOperation(operationId, scopeGen),
          // Keep reload liveness decoupled from notice generation so an older
          // conflict that invalidated a newer GET still refreshes the current filter.
          isStillActive: () =>
            mountedRef.current &&
            !authRevokedRef.current &&
            scopeGenRef.current === scopeGen,
          onNotice: (notice) => {
            if (decisionNoticeGenRef.current === myNoticeGen) {
              setManagedDecisionNotice(notice);
              removeConflictNotice(operationId);
            } else {
              upsertConflictNotice({
                operationId,
                targetLabel,
                conflictCode,
                tone: notice.tone,
                text: notice.text,
                reloading: false,
              });
            }
          },
        });
        if (reloadOutcome === 'aborted') {
          clearOwnedReloadingNotice(myNoticeGen);
          if (
            mountedRef.current &&
            !authRevokedRef.current &&
            scopeGenRef.current === scopeGen
          ) {
            const supersededByOtherMutation =
              mutationSeqRef.current !== conflictMutationSeq;
            ensureFinalizedAbortedConflictNotice({
              operationId,
              targetLabel,
              conflictCode,
              createIfMissing: supersededByOtherMutation,
            });
          }
        }
        return;
      }
      const message =
        err instanceof ApiClientError
          ? err.message
          : '申請のキャンセルに失敗しました。';
      if (detailOpenRef.current && detailOperationIdRef.current === operationId) {
        setDetailError(message);
      } else if (decisionNoticeGenRef.current === myNoticeGen) {
        setManagedDecisionNotice({ tone: 'error', text: message });
      }
    } finally {
      if (
        mountedRef.current &&
        !authRevokedRef.current &&
        scopeGenRef.current === scopeGen
      ) {
        removeBusyOperation(operationId);
      }
    }
  }

  const tabId = (tab: ActiveTab) => `${baseId}-tab-${tab}`;
  const panelId = (tab: ActiveTab) => `${baseId}-panel-${tab}`;
  const approvalsCaptionId = `${baseId}-approvals-caption`;
  const rulesCaptionId = `${baseId}-rules-caption`;
  const workflowsCaptionId = `${baseId}-workflows-caption`;

  return (
    <section
      aria-label="Draflow ガバナンス承認と定義"
      className="space-y-4 rounded-xl border border-[#e7e7ea] bg-white p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#eef0fc] text-[#5e6ad2]">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-[0.875rem] font-semibold text-[#111214]">
              ガバナンス承認・自動化ワークフロー (Draflow)
            </h2>
            <p className="text-[0.6875rem] text-[#55565a]">
              承認は業務完了ではなく、承認後に Files ホストが最終認可と業務コミットを実行します。
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => {
            if (activeTab === 'approvals') {
              clearStaleConflictReloadingNotice();
              void loadApprovals(statusFilterRef.current);
            } else {
              void loadDefinitions();
            }
          }}
          disabled={activeTab === 'approvals' ? approvalsLoading : defsLoading}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[#d7d7dc] bg-white px-2.5 text-[0.75rem] font-medium text-[#111214] hover:bg-[#f2f2f4] disabled:opacity-50"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${
              (activeTab === 'approvals' ? approvalsLoading : defsLoading)
                ? 'animate-spin'
                : ''
            }`}
            aria-hidden="true"
          />
          再読み込み
        </button>
      </div>

      <div
        role="tablist"
        aria-label="ガバナンス表示切替"
        className="inline-flex gap-1 rounded-lg bg-[#f2f2f4] p-1 text-xs"
      >
        {(
          [
            { id: 'approvals', label: '承認キュー' },
            { id: 'definitions', label: 'ルール・ワークフロー' },
          ] as const
        ).map((tab) => {
          const selected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              id={tabId(tab.id)}
              type="button"
              role="tab"
              aria-selected={selected}
              aria-controls={panelId(tab.id)}
              data-testid={`governance-tab-${tab.id}`}
              onClick={() => setActiveTab(tab.id)}
              className={`rounded-md px-3 py-1.5 font-medium transition ${
                selected
                  ? 'bg-white text-[#111214] shadow-xs'
                  : 'text-[#55565a] hover:text-[#111214]'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {decisionNotice && (
        <div
          role="status"
          aria-live="polite"
          data-testid="governance-decision-notice"
          className={`flex items-center justify-between gap-3 rounded-lg border px-3.5 py-2.5 text-xs ${
            decisionNotice.tone === 'success'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : decisionNotice.tone === 'warning'
                ? 'border-amber-200 bg-amber-50 text-amber-900'
                : 'border-red-200 bg-red-50 text-red-700'
          }`}
        >
          <span className="flex items-center gap-2">
            {decisionNotice.tone === 'success' ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            )}
            {decisionNotice.text}
          </span>
          <button
            type="button"
            aria-label="通知を閉じる"
            onClick={() => setManagedDecisionNotice(null)}
            className="rounded p-0.5 hover:bg-black/5"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      {refusedNotices.map((item) => (
        <div
          key={item.operationId}
          role="alert"
          data-testid={`governance-refused-notice-${item.operationId}`}
          className="flex items-start justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
        >
          <span className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              <strong className="mr-1.5 font-semibold">
                {item.targetLabel} (op: {item.operationId.slice(0, 8)} / {item.failureCode}):
              </strong>
              {item.text}
            </span>
          </span>
          <button
            type="button"
            aria-label="拒否通知を閉じる"
            onClick={() =>
              setRefusedNotices((prev) =>
                prev.filter((entry) => entry.operationId !== item.operationId)
              )
            }
            className="rounded p-0.5 hover:bg-black/5"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      ))}

      {conflictNotices.map((item) => (
        <div
          key={item.operationId}
          role="alert"
          data-testid={`governance-conflict-notice-${item.operationId}`}
          className={`flex items-start justify-between gap-3 rounded-lg border px-3.5 py-2.5 text-xs ${
            item.tone === 'error'
              ? 'border-red-200 bg-red-50 text-red-700'
              : 'border-amber-200 bg-amber-50 text-amber-900'
          }`}
        >
          <span className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              <strong className="mr-1.5 font-semibold">
                {item.targetLabel} (op: {item.operationId.slice(0, 8)} / {item.conflictCode}):
              </strong>
              {item.text}
            </span>
          </span>
          <button
            type="button"
            aria-label="競合通知を閉じる"
            onClick={() => removeConflictNotice(item.operationId)}
            className="rounded p-0.5 hover:bg-black/5"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      ))}

      <div
        id={panelId(activeTab)}
        role="tabpanel"
        aria-labelledby={tabId(activeTab)}
        className="space-y-4"
      >
        {activeTab === 'approvals' ? (
          <>
            <div className="flex flex-wrap gap-1.5" role="group" aria-label="承認ステータス絞り込み">
              {STATUS_FILTER_OPTIONS.map((opt) => {
                const active = statusFilter === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    data-testid={`governance-filter-${opt.id}`}
                    aria-pressed={active}
                    onClick={() => {
                      if (opt.id !== statusFilter) {
                        clearStaleConflictReloadingNotice();
                        setApprovals([]);
                        approvalsLoadedFilterRef.current = null;
                        setApprovalsLoadedFilter(null);
                        clearStaleConflictOps();
                        setApprovalsError(null);
                      }
                      setStatusFilter(opt.id);
                    }}
                    className={`h-7 rounded-full border px-3 text-[0.6875rem] font-medium transition ${
                      active
                        ? 'border-[#5e6ad2] bg-[#eef0fc] text-[#3f4a9e]'
                        : 'border-[#e7e7ea] bg-white text-[#55565a] hover:bg-[#f2f2f4]'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>

            {approvalsError && (
              <div
                role="alert"
                className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
              >
                {approvalsError}
              </div>
            )}

            <div
              tabIndex={0}
              role="region"
              aria-labelledby={approvalsCaptionId}
              className="max-h-[32rem] overflow-auto rounded-lg border border-[#e7e7ea]"
            >
              <table className="w-full min-w-[46rem] border-separate border-spacing-0 text-left text-xs">
                <caption id={approvalsCaptionId} className="sr-only">
                  ガバナンス承認リクエスト一覧
                </caption>
                <thead className="sticky top-0 z-10 bg-[#f9f9fa] text-[0.6875rem] font-medium text-[#55565a]">
                  <tr>
                    <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                      対象ファイル
                    </th>
                    <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                      目的
                    </th>
                    <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                      申請者
                    </th>
                    <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                      状態
                    </th>
                    <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                      期限
                    </th>
                    <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2 text-right">
                      操作
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#efeff1]">
                  {approvalsLoading && approvals.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-8 text-center text-[#676b72]">
                        <Loader2 className="mr-2 inline h-4 w-4 animate-spin text-[#5e6ad2]" />
                        読み込み中...
                      </td>
                    </tr>
                  ) : approvals.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-8 text-center text-[#676b72]">
                        該当する承認リクエストはありません。
                      </td>
                    </tr>
                  ) : (
                    approvals.map((row) => {
                      const rowBusy = busyOperationIds.has(row.operationId);
                      const rowStaleConflict = staleConflictOpIds.has(row.operationId);
                      const filterMismatch = approvalsLoadedFilter !== statusFilter;
                      const actionDisabled = rowBusy || filterMismatch || rowStaleConflict;
                      return (
                        <tr
                          key={row.id}
                          data-testid={`governance-approval-row-${row.operationId}`}
                          className="hover:bg-[#f9f9fa]"
                        >
                          <th
                            scope="row"
                            className="sticky left-0 bg-white px-3 py-2.5 font-medium text-[#111214]"
                          >
                            <div className="max-w-[16rem] truncate">
                              {row.targetName ?? row.targetId}
                            </div>
                            <div className="text-[0.625rem] font-normal text-[#676b72]">
                              {row.definitionId}@r{row.definitionRevision}・対象版 v{row.targetVersion}
                            </div>
                          </th>
                          <td className="px-3 py-2.5 text-[#3c3f46]">
                            {GOVERNANCE_PURPOSE_LABELS[row.purpose] ?? row.purpose}
                          </td>
                          <td className="px-3 py-2.5 text-[#3c3f46]">
                            {row.requestedByName ?? row.requestedBy}
                          </td>
                          <td className="px-3 py-2.5">
                            <span
                              className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[0.625rem] font-semibold ${APPROVAL_BADGE_CLASS[row.status]}`}
                            >
                              {GOVERNANCE_APPROVAL_STATUS_LABELS[row.status]}
                            </span>
                            {row.receiptDigest && (
                              <div className="mt-0.5 font-mono text-[0.625rem] text-[#676b72]">
                                receipt:{row.receiptDigest.slice(0, 10)}
                              </div>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 text-[#55565a]">
                            {formatAuditDateTime(row.expiresAt)}
                          </td>
                          <td className="px-3 py-2.5 text-right">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              <button
                                type="button"
                                data-testid="governance-inspect-btn"
                                onClick={() => void handleInspect(row.operationId)}
                                className="inline-flex h-7 items-center gap-1 rounded-md border border-[#d7d7dc] bg-white px-2 text-[0.6875rem] font-medium text-[#111214] hover:bg-[#f2f2f4]"
                              >
                                <Eye className="h-3 w-3" aria-hidden="true" />
                                詳細
                              </button>
                              {row.status === 'pending' && (
                                <>
                                  <button
                                    type="button"
                                    disabled={actionDisabled}
                                    data-testid="governance-approve-btn"
                                    onClick={() => void handleDecide(row, 'approved')}
                                    className="inline-flex h-7 items-center gap-1 rounded-md bg-[#5e6ad2] px-2 text-[0.6875rem] font-medium text-white hover:bg-[#4f5ac2] disabled:opacity-50"
                                  >
                                    <Check className="h-3 w-3" aria-hidden="true" />
                                    承認して実行
                                  </button>
                                  <button
                                    type="button"
                                    disabled={actionDisabled}
                                    data-testid="governance-return-btn"
                                    onClick={() =>
                                      void handleDecide(row, 'rejected', 'returned')
                                    }
                                    className="inline-flex h-7 items-center gap-1 rounded-md border border-amber-300 bg-amber-50 px-2 text-[0.6875rem] font-medium text-amber-900 hover:bg-amber-100 disabled:opacity-50"
                                  >
                                    <RotateCcw className="h-3 w-3" aria-hidden="true" />
                                    差戻し
                                  </button>
                                  <button
                                    type="button"
                                    disabled={actionDisabled}
                                    data-testid="governance-reject-btn"
                                    onClick={() => void handleDecide(row, 'rejected')}
                                    className="inline-flex h-7 items-center gap-1 rounded-md border border-rose-300 bg-rose-50 px-2 text-[0.6875rem] font-medium text-rose-800 hover:bg-rose-100 disabled:opacity-50"
                                  >
                                    <XCircle className="h-3 w-3" aria-hidden="true" />
                                    却下
                                  </button>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </>
        ) : (
          <div className="space-y-5">
            {defsError && (
              <div
                role="alert"
                className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
              >
                {defsError}
              </div>
            )}

            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-[#111214]">
                ピン留め済みワークフロー ({workflows.length})
              </h3>
              <div
                tabIndex={0}
                role="region"
                aria-labelledby={workflowsCaptionId}
                className="overflow-auto rounded-lg border border-[#e7e7ea]"
              >
                <table className="w-full min-w-[40rem] border-separate border-spacing-0 text-left text-xs">
                  <caption id={workflowsCaptionId} className="sr-only">
                    登録済みガバナンスワークフロー一覧
                  </caption>
                  <thead className="sticky top-0 z-10 bg-[#f9f9fa] text-[0.6875rem] font-medium text-[#55565a]">
                    <tr>
                      <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                        ワークフロー
                      </th>
                      <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                        トリガー
                      </th>
                      <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                        固定ルール
                      </th>
                      <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                        承認ポリシー
                      </th>
                      <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                        状態
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#efeff1]">
                    {defsLoading && workflows.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-3 py-6 text-center text-[#676b72]">
                          読み込み中...
                        </td>
                      </tr>
                    ) : workflows.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-3 py-6 text-center text-[#676b72]">
                          登録済みのワークフローはありません。
                        </td>
                      </tr>
                    ) : (
                      workflows.map((wf) => (
                        <tr key={`${wf.definitionId}@${wf.revision}`}>
                          <th scope="row" className="px-3 py-2 font-medium text-[#111214]">
                            <div>{wf.name}</div>
                            <div className="font-mono text-[0.625rem] font-normal text-[#676b72]">
                              {wf.definitionId}@r{wf.revision}
                            </div>
                          </th>
                          <td className="px-3 py-2 text-[#3c3f46]">
                            {GOVERNANCE_TRIGGER_LABELS[wf.triggerEvent] ?? wf.triggerEvent}
                          </td>
                          <td className="px-3 py-2 font-mono text-[0.6875rem] text-[#3c3f46]">
                            {wf.pinnedRuleId}@r{wf.pinnedRuleRevision}
                          </td>
                          <td className="px-3 py-2 font-mono text-[0.6875rem] text-[#3c3f46]">
                            {wf.approvalPolicyId}@r{wf.approvalPolicyRevision}
                          </td>
                          <td className="px-3 py-2">
                            <span
                              className={`inline-flex rounded-full border px-2 py-0.5 text-[0.625rem] font-semibold ${
                                wf.active
                                  ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                                  : 'border-slate-200 bg-slate-100 text-slate-600'
                              }`}
                            >
                              {wf.active ? '有効' : '無効'}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-[#111214]">
                不変ルール定義 ({rules.length})
              </h3>
              <div
                tabIndex={0}
                role="region"
                aria-labelledby={rulesCaptionId}
                className="overflow-auto rounded-lg border border-[#e7e7ea]"
              >
                <table className="w-full min-w-[36rem] border-separate border-spacing-0 text-left text-xs">
                  <caption id={rulesCaptionId} className="sr-only">
                    登録済みガバナンスルール定義一覧
                  </caption>
                  <thead className="sticky top-0 z-10 bg-[#f9f9fa] text-[0.6875rem] font-medium text-[#55565a]">
                    <tr>
                      <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                        ルール ID / リビジョン
                      </th>
                      <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                        ダイジェスト
                      </th>
                      <th scope="col" className="border-b border-[#e7e7ea] px-3 py-2">
                        登録日時
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#efeff1]">
                    {defsLoading && rules.length === 0 ? (
                      <tr>
                        <td colSpan={3} className="px-3 py-6 text-center text-[#676b72]">
                          読み込み中...
                        </td>
                      </tr>
                    ) : rules.length === 0 ? (
                      <tr>
                        <td colSpan={3} className="px-3 py-6 text-center text-[#676b72]">
                          登録済みのルールはありません。
                        </td>
                      </tr>
                    ) : (
                      rules.map((r) => (
                        <tr key={`${r.ruleId}@${r.revision}`}>
                          <th scope="row" className="px-3 py-2 font-mono font-medium text-[#111214]">
                            {r.ruleId}@r{r.revision}
                          </th>
                          <td className="px-3 py-2 font-mono text-[0.6875rem] text-[#55565a]">
                            {r.contentDigest.slice(0, 16)}…
                          </td>
                          <td className="px-3 py-2 text-[#55565a]">
                            {formatAuditDateTime(r.createdAt)}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}
      </div>

      {detailOpen && (
        <ModalShell
          label="ガバナンス操作詳細"
          onClose={closeDetailModal}
          className="w-full max-w-xl rounded-xl border border-[#e7e7ea] bg-white p-5 shadow-xl"
        >
          <div className="flex items-start justify-between gap-3">
            <h3 className="text-sm font-semibold text-[#111214]">
              ガバナンス操作詳細
            </h3>
            <button
              type="button"
              aria-label="詳細ダイアログを閉じる"
              onClick={closeDetailModal}
              className="rounded-md p-1 text-[#55565a] hover:bg-[#f2f2f4]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          {detailLoading ? (
            <div className="flex items-center justify-center py-8 text-xs text-[#676b72]">
              <Loader2 className="mr-2 h-4 w-4 animate-spin text-[#5e6ad2]" />
              読み込み中...
            </div>
          ) : detailError ? (
            <p role="alert" className="mt-3 rounded-lg bg-red-50 px-3 py-2 text-xs text-red-700">
              {detailError}
            </p>
          ) : detailBundle ? (
            <div className="mt-3 space-y-3 text-xs">
              <dl className="grid grid-cols-2 gap-2 rounded-lg border border-[#e7e7ea] bg-[#f9f9fa] p-3">
                <div>
                  <dt className="text-[0.625rem] text-[#676b72]">操作ステータス</dt>
                  <dd className="font-semibold text-[#111214]">
                    {GOVERNANCE_OPERATION_STATUS_LABELS[detailBundle.operation.status]}
                  </dd>
                </div>
                <div>
                  <dt className="text-[0.625rem] text-[#676b72]">対象ファイル</dt>
                  <dd className="truncate font-medium text-[#111214]">
                    {detailBundle.operation.targetName ?? detailBundle.operation.targetId}
                  </dd>
                </div>
                <div>
                  <dt className="text-[0.625rem] text-[#676b72]">申請者</dt>
                  <dd className="text-[#111214]">
                    {detailBundle.operation.requestedByName ??
                      detailBundle.operation.requestedBy}
                  </dd>
                </div>
                <div>
                  <dt className="text-[0.625rem] text-[#676b72]">目的</dt>
                  <dd className="text-[#111214]">
                    {GOVERNANCE_PURPOSE_LABELS[detailBundle.operation.purpose] ??
                      detailBundle.operation.purpose}
                  </dd>
                </div>
                {detailBundle.approval?.receiptDigest && (
                  <div className="col-span-2">
                    <dt className="text-[0.625rem] text-[#676b72]">承認レシートダイジェスト</dt>
                    <dd className="break-all font-mono text-[0.6875rem] text-[#3c3f46]">
                      {detailBundle.approval.receiptDigest}
                    </dd>
                  </div>
                )}
                {detailBundle.operation.failureCode && (
                  <div className="col-span-2">
                    <dt className="text-[0.625rem] text-rose-700">拒否／失敗理由</dt>
                    <dd className="font-medium text-rose-800">
                      {detailBundle.operation.failureCode}
                      {detailBundle.operation.failureReason
                        ? `: ${detailBundle.operation.failureReason}`
                        : ''}
                    </dd>
                  </div>
                )}
              </dl>

              {detailBundle.run.ruleEvidence && (
                <div>
                  <div className="mb-1 text-[0.6875rem] font-semibold text-[#3c3f46]">
                    ルール評価証跡 (ruleEvidence)
                  </div>
                  <pre className="max-h-48 overflow-auto rounded-lg border border-[#e7e7ea] bg-[#f9f9fa] p-2.5 font-mono text-[0.6875rem] text-[#111214]">
                    {JSON.stringify(detailBundle.run.ruleEvidence, null, 2)}
                  </pre>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-2">
                {detailBundle.operation.status === 'pending_approval' && (
                  <button
                    type="button"
                    data-testid="governance-detail-cancel-btn"
                    disabled={
                      busyOperationIds.has(detailBundle.operation.id) ||
                      staleDetailOpIds.has(detailBundle.operation.id)
                    }
                    onClick={() =>
                      void handleCancelOperation(detailBundle.operation.id)
                    }
                    className="h-8 rounded-md border border-rose-300 bg-rose-50 px-3 text-xs font-medium text-rose-800 hover:bg-rose-100 disabled:opacity-50"
                  >
                    申請をキャンセル
                  </button>
                )}
                <button
                  type="button"
                  onClick={closeDetailModal}
                  className="h-8 rounded-md border border-[#d7d7dc] bg-white px-3 text-xs font-medium text-[#111214] hover:bg-[#f2f2f4]"
                >
                  閉じる
                </button>
              </div>
            </div>
          ) : null}
        </ModalShell>
      )}
    </section>
  );
}
