import type {
  ActiveExternalShareGrantsListDto,
  ExternalShareExpiryMode,
  ExternalShareExpiryPolicyDto,
  ExternalShareExpiryPreviewDto,
  ExternalShareExpiryUpdateResponse,
} from '@/types/files';
import { ApiClientError, apiFetch } from './core';

export type GovernanceApprovalStatus =
  | 'pending'
  | 'approved'
  | 'rejected'
  | 'expired'
  | 'canceled';

export type GovernanceOperationStatus =
  | 'evaluating'
  | 'pending_approval'
  | 'committing'
  | 'committed'
  | 'rejected'
  | 'canceled'
  | 'expired'
  | 'refused'
  | 'failed';

export interface GovernanceRuleDto {
  ruleId: string;
  revision: number;
  contentDigest: string;
  definition: Record<string, unknown>;
  createdBy: string;
  createdAt: string;
}

export interface GovernanceWorkflowDto {
  definitionId: string;
  revision: number;
  name: string;
  triggerEvent: string;
  pinnedRuleId: string;
  pinnedRuleRevision: number;
  approvalPolicyId: string;
  approvalPolicyRevision: number;
  autoCommitWhenUnmatched: boolean;
  contentDigest: string;
  active: boolean;
  createdBy: string;
  createdAt: string;
}

export interface GovernanceOperationDto {
  id: string;
  triggerEvent: string;
  definitionId: string;
  definitionRevision: number;
  targetType: 'file';
  targetId: string;
  targetName?: string | null;
  targetVersion: string;
  requestedBy: string;
  requestedByName?: string | null;
  purpose: string;
  actionPayload: Record<string, unknown>;
  status: GovernanceOperationStatus;
  attemptCount: number;
  result: Record<string, unknown> | null;
  failureCode: string | null;
  failureReason: string | null;
  committedAt: string | null;
  canceledAt: string | null;
  canceledBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface GovernanceRunDto {
  id: string;
  operationId: string;
  definitionId: string;
  definitionRevision: number;
  status: string;
  waitKind: string | null;
  ruleEvidence: Record<string, unknown> | null;
  errorMessage: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface GovernanceApprovalDto {
  id: string;
  operationId: string;
  runId: string;
  approvalStepId: string;
  occurrence: number;
  policyId: string;
  policyRevision: number;
  definitionId: string;
  definitionRevision: number;
  targetType: 'file';
  targetId: string;
  targetName?: string | null;
  targetVersion: string;
  purpose: string;
  requestedBy: string;
  requestedByName?: string | null;
  status: GovernanceApprovalStatus;
  decidedBy: string | null;
  decidedByName?: string | null;
  decidedAt: string | null;
  decisionReason: string | null;
  receiptDigest: string | null;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface GovernanceOperationBundleDto {
  operation: GovernanceOperationDto;
  run: GovernanceRunDto;
  approval: GovernanceApprovalDto | null;
  expired?: boolean;
  replayed?: boolean;
}

export const GOVERNANCE_APPROVAL_STATUS_LABELS: Record<GovernanceApprovalStatus, string> = {
  pending: '承認待ち',
  approved: '承認済み',
  rejected: '却下',
  expired: '期限切れ',
  canceled: 'キャンセル済み',
};

export const GOVERNANCE_OPERATION_STATUS_LABELS: Record<GovernanceOperationStatus, string> = {
  evaluating: '評価中',
  pending_approval: '承認待ち',
  committing: '実行中',
  committed: '実行完了 (committed)',
  rejected: '却下 (rejected)',
  canceled: 'キャンセル済み (canceled)',
  expired: '期限切れ (expired)',
  refused: 'ホスト拒否 (refused)',
  failed: '失敗 (failed)',
};

export const GOVERNANCE_PURPOSE_LABELS: Record<string, string> = {
  share_allow: '外部共有許可',
  external_share: '外部共有',
  move_file: 'ファイル移動',
  tag_file: 'タグ付与',
  quarantine_file: '隔離移動',
};

export const GOVERNANCE_TRIGGER_LABELS: Record<string, string> = {
  'file.share_requested': '共有リクエスト',
  'file.uploaded': 'ファイルアップロード',
  'dlp.scan_completed': 'DLP スキャン完了',
  'file.classification_changed': '機密区分変更',
};

export function formatGovernanceDecisionSummary(
  bundle: GovernanceOperationBundleDto
): { tone: 'success' | 'warning' | 'error'; text: string } {
  const status = bundle.operation.status;
  if (status === 'committed') {
    return {
      tone: 'success',
      text: `承認が完了し、ホスト認可の上で業務処理を実行しました (committed / op: ${bundle.operation.id.slice(0, 8)})。`,
    };
  }
  if (status === 'refused') {
    const code = bundle.operation.failureCode ?? 'HOST_REFUSED';
    if (code === 'TARGET_VERSION_MISMATCH') {
      return {
        tone: 'warning',
        text: '承認は記録されましたが、申請後に対象ファイルが新しい版へ更新されたためホストが実行を拒否しました (refused / TARGET_VERSION_MISMATCH)。最新版を確認の上、必要に応じて再申請してください。',
      };
    }
    return {
      tone: 'warning',
      text: `承認は記録されましたが、ホスト最終認可で実行が拒否されました (refused / ${code})。`,
    };
  }
  if (status === 'rejected') {
    const isReturned = bundle.approval?.decisionReason === 'returned';
    return {
      tone: 'warning',
      text: isReturned
        ? `申請を差戻し・却下しました (rejected / returned)。`
        : `申請を却下しました (rejected)。`,
    };
  }
  if (status === 'canceled') {
    return {
      tone: 'warning',
      text: 'ガバナンス申請をキャンセルしました (canceled)。',
    };
  }
  if (status === 'expired') {
    return {
      tone: 'warning',
      text: '承認期限切れのため実行されませんでした (expired)。',
    };
  }
  return {
    tone: 'error',
    text: `処理結果: ${GOVERNANCE_OPERATION_STATUS_LABELS[status] ?? status}`,
  };
}

export const GOVERNANCE_RELOAD_CONFLICT_CODES = [
  'VERSION_CONFLICT',
  'OPERATION_ALREADY_TERMINAL',
  'OPERATION_ALREADY_COMMITTED',
  'APPROVAL_EXPIRED',
] as const;

export function getGovernanceReloadConflictCode(err: unknown): string | null {
  if (!(err instanceof ApiClientError)) return null;
  const code = err.code?.toUpperCase();
  if (!code) return null;
  if (err.status === 400 && code === 'EXPECTED_VERSION_REQUIRED') {
    return 'EXPECTED_VERSION_REQUIRED';
  }
  if (err.status !== 409) return null;
  return (GOVERNANCE_RELOAD_CONFLICT_CODES as readonly string[]).includes(code)
    ? code
    : null;
}

export function isGovernanceVersionConflictError(err: unknown): boolean {
  if (!(err instanceof ApiClientError)) return false;
  const code = err.code?.toUpperCase();
  return (
    (err.status === 409 && code === 'VERSION_CONFLICT') ||
    (err.status === 400 && code === 'EXPECTED_VERSION_REQUIRED')
  );
}

export function formatGovernanceConflictNotice(
  phase: 'reloading' | 'reloaded' | 'reload_skipped' | 'reload_failed',
  code = 'VERSION_CONFLICT'
): { tone: 'warning' | 'error'; text: string } {
  switch (phase) {
    case 'reloading':
      return {
        tone: 'warning',
        text: `対象ファイルまたは承認状態が他で更新されたため実行しませんでした。最新の承認一覧を再読み込みしています... (${code})`,
      };
    case 'reloaded':
      return {
        tone: 'warning',
        text: `対象ファイルまたは承認状態が他で更新されたため実行しませんでした。最新の承認一覧を再読み込みしました。内容を確認してから再度判断してください。 (${code})`,
      };
    case 'reload_skipped':
      return {
        tone: 'warning',
        text: `対象ファイルまたは承認状態が他で更新されたため実行しませんでした。承認キュータブへ戻り最新の承認一覧を確認してから再度判断してください。 (${code})`,
      };
    case 'reload_failed':
      return {
        tone: 'error',
        text: `対象ファイルまたは承認状態が他で更新されたため実行しませんでした。最新状態の再読み込みに失敗したため、右上の「再読み込み」から最新状態を確認してください。 (${code})`,
      };
  }
}

export function formatGovernanceDecideError(err: unknown): {
  tone: 'warning' | 'error';
  text: string;
  shouldReload: boolean;
  conflictCode: string | null;
} {
  const conflictCode = getGovernanceReloadConflictCode(err);
  if (conflictCode) {
    return {
      ...formatGovernanceConflictNotice('reloading', conflictCode),
      shouldReload: true,
      conflictCode,
    };
  }
  return {
    tone: 'error',
    shouldReload: false,
    conflictCode: null,
    text:
      err instanceof ApiClientError
        ? `${err.message}${err.code ? ` (${err.code})` : ''}`
        : '承認処理の実行に失敗しました。',
  };
}

export async function runGovernanceConflictReload(input: {
  conflictCode: string;
  isApprovalsTabActive: () => boolean;
  reloadApprovals: () => Promise<boolean | 'reloaded' | 'superseded' | 'failed'>;
  isDetailOpenForOperation: () => boolean;
  reloadDetail: () => Promise<boolean | 'reloaded' | 'superseded' | 'failed'>;
  isStillActive: () => boolean;
  onNotice: (notice: { tone: 'warning' | 'error'; text: string }) => void;
}): Promise<'reloaded' | 'reload_skipped' | 'reload_failed' | 'aborted'> {
  if (!input.isStillActive()) return 'aborted';
  const normalize = (res: boolean | 'reloaded' | 'superseded' | 'failed') =>
    res === true || res === 'reloaded'
      ? 'reloaded'
      : res === 'superseded'
        ? 'superseded'
        : 'failed';
  let listStatus: 'reloaded' | 'failed' | 'superseded' | 'skipped' = 'skipped';
  if (input.isApprovalsTabActive()) {
    listStatus = normalize(await input.reloadApprovals());
  }
  let detailStatus: 'reloaded' | 'failed' | 'superseded' | 'skipped' = 'skipped';
  if (input.isStillActive() && input.isDetailOpenForOperation()) {
    detailStatus = normalize(await input.reloadDetail());
  }
  if (
    !input.isStillActive() ||
    listStatus === 'superseded' ||
    detailStatus === 'superseded'
  ) {
    return 'aborted';
  }
  if (detailStatus === 'failed' || listStatus === 'failed') {
    input.onNotice(formatGovernanceConflictNotice('reload_failed', input.conflictCode));
    return 'reload_failed';
  }
  if (listStatus === 'skipped') {
    input.onNotice(formatGovernanceConflictNotice('reload_skipped', input.conflictCode));
    return 'reload_skipped';
  }
  input.onNotice(formatGovernanceConflictNotice('reloaded', input.conflictCode));
  return 'reloaded';
}

export function listGovernanceRules(options?: {
  limit?: number;
}): Promise<{ rules: GovernanceRuleDto[] }> {
  const params = new URLSearchParams();
  if (options?.limit) params.set('limit', String(options.limit));
  const qs = params.toString();
  return apiFetch(`/api/governance/rules${qs ? `?${qs}` : ''}`);
}

export function publishGovernanceRule(rule: Record<string, unknown>): Promise<{
  rule: GovernanceRuleDto;
}> {
  return apiFetch('/api/governance/rules', {
    method: 'POST',
    body: JSON.stringify({ rule }),
  });
}

export function listGovernanceWorkflows(options?: {
  limit?: number;
}): Promise<{ workflows: GovernanceWorkflowDto[] }> {
  const params = new URLSearchParams();
  if (options?.limit) params.set('limit', String(options.limit));
  const qs = params.toString();
  return apiFetch(`/api/governance/workflows${qs ? `?${qs}` : ''}`);
}

export function publishGovernanceWorkflow(payload: {
  definitionId: string;
  revision: number;
  name: string;
  triggerEvent: string;
  pinnedRuleId: string;
  pinnedRuleRevision: number;
  approvalPolicyId: string;
  approvalPolicyRevision: number;
  autoCommitWhenUnmatched?: boolean;
}): Promise<{ workflow: GovernanceWorkflowDto }> {
  return apiFetch('/api/governance/workflows', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function triggerGovernanceEvent(
  payload: Record<string, unknown>,
  options?: { idempotencyKey?: string }
): Promise<GovernanceOperationBundleDto> {
  return apiFetch('/api/governance/events', {
    method: 'POST',
    headers: options?.idempotencyKey
      ? { 'Idempotency-Key': options.idempotencyKey }
      : undefined,
    body: JSON.stringify(payload),
  });
}

export function getGovernanceOperation(
  operationId: string
): Promise<GovernanceOperationBundleDto> {
  return apiFetch(`/api/governance/operations/${encodeURIComponent(operationId)}`);
}

export function cancelGovernanceOperation(
  operationId: string
): Promise<GovernanceOperationBundleDto> {
  return apiFetch(`/api/governance/operations/${encodeURIComponent(operationId)}/cancel`, {
    method: 'POST',
  });
}

export function listGovernanceApprovals(options?: {
  status?: GovernanceApprovalStatus | 'all';
  limit?: number;
}): Promise<{ approvals: GovernanceApprovalDto[] }> {
  const params = new URLSearchParams();
  if (options?.status && options.status !== 'all') {
    params.set('status', options.status);
  }
  if (options?.limit) params.set('limit', String(options.limit));
  const qs = params.toString();
  return apiFetch(`/api/governance/approvals${qs ? `?${qs}` : ''}`);
}

export function decideGovernanceApproval(
  requestId: string,
  payload: {
    decision: 'approved' | 'rejected';
    reason?: 'returned';
    expectedTargetVersion?: string;
  }
): Promise<GovernanceOperationBundleDto> {
  return apiFetch(`/api/governance/approvals/${encodeURIComponent(requestId)}/decide`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function getExternalShareExpiryPolicy(): Promise<ExternalShareExpiryPolicyDto> {
  return apiFetch('/api/admin/external-share-expiry');
}

export function previewExternalShareExpiryPolicy(payload: {
  mode: ExternalShareExpiryMode;
  maxDays: number | null;
  limit?: number;
  cursor?: string;
}): Promise<ExternalShareExpiryPreviewDto> {
  return apiFetch('/api/admin/external-share-expiry/preview', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function updateExternalShareExpiryPolicy(payload: {
  mode: ExternalShareExpiryMode;
  maxDays: number | null;
  reason?: string | null;
  backfillExpiresAt?: string | null;
  expectedVersion: string;
  expectedImpactDigest?: string;
}): Promise<ExternalShareExpiryUpdateResponse> {
  return apiFetch('/api/admin/external-share-expiry', {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
}

export function listActiveExternalShareGrants(options?: {
  limit?: number;
  cursor?: string;
}): Promise<ActiveExternalShareGrantsListDto> {
  const params = new URLSearchParams();
  if (options?.limit !== undefined) params.set('limit', String(options.limit));
  if (options?.cursor) params.set('cursor', options.cursor);
  const qs = params.toString();
  return apiFetch(`/api/admin/external-share-grants${qs ? `?${qs}` : ''}`);
}
