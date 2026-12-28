import { apiFetch } from './core';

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
