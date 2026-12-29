'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ApiClientError,
  createIdempotencyKey,
  grantPermission,
  listPermissions,
  registerAuthPurgeHook,
  revokePermission,
  searchPrincipals,
  updateFolderInvitePolicy as apiUpdateFolderInvitePolicy,
  updatePermission,
  type GrantPermissionPayload,
} from '@/lib/files-api';
import { canAccess, capabilitiesForRole } from '@/lib/capabilities';
import {
  formatExternalShareExpiryError,
  isExternalPermission,
  isExternalPrincipal,
  isExternalSharePolicyUnavailableError,
  isPermissionAuthorityLossError,
  isoToLocalDateTimeInput,
  resolveExternalShareExpiryPolicyState,
  validateShareExpiryInput,
  type ExternalShareExpiryPolicyState,
} from '@/lib/external-share-expiry';
import {
  INVITE_POLICY_LABEL,
} from '@/lib/invite-policy';
import type {
  Capability,
  EffectiveBreakdownGrant,
  ExternalShareExpiryPolicySummary,
  GuestInvitationSummary,
  GuestPolicyProjection,
  InvitePolicy,
  InvitePolicyInfo,
  PermissionEntry,
  PermissionInheritanceMode,
  PrincipalCandidate,
  ResourceRole,
} from '@/types/files';

/**
 * Maps server guardrail codes to actionable Japanese messages. Unknown errors
 * fall back to the API text so the modal never hides a blocking reason.
 */
export function formatPermissionError(
  err: unknown,
  fallback: string
): string {
  if (!(err instanceof ApiClientError)) return fallback;
  const code = err.code?.toUpperCase();
  switch (code) {
    case 'ROLE_FOLDER_ONLY':
      return '投稿系ロール（Uploader / Previewer + Uploader / Viewer + Uploader）はフォルダ専用です。ファイルには付与できません。';
    case 'ADVANCED_ROLES_DISABLED':
      return '高度ロールはテナントポリシーで無効になっています。管理者が /admin のアクセス制御設定で有効化するまで付与できません。';
    case 'LAST_OWNER_PROTECTED':
    case 'LAST_OWNER_LOCKOUT':
      return 'このリソースの最後の Owner を降格・削除することはできません。先に別の Owner を付与してください。';
    case 'OWNER_ESCALATION_BLOCKED':
      return 'Owner ロールを付与できるのは Owner のみです。Co-Owner は権限を昇格できません。';
    case 'INHERITED_PERMISSION_READONLY':
      return '継承された権限は親フォルダ側で変更してください。この画面からは削除できません。';
    case 'WATERFALL_INHERITED_LOCKED': {
      const ancestor =
        typeof err.details?.ancestorFolderName === 'string'
          ? err.details.ancestorFolderName
          : '親フォルダ';
      const role =
        typeof err.details?.inheritedRole === 'string'
          ? err.details.inheritedRole
          : null;
      return `親フォルダ「${ancestor}」から${
        role ? ` ${role} ` : ''
      }権限を継承しているため、この子フォルダで再付与・変更はできません。親フォルダで変更してください。`;
    }
    case 'INVITE_POLICY_RESTRICTED': {
      const policy =
        typeof err.details?.effectiveInvitePolicy === 'string' &&
        err.details.effectiveInvitePolicy in INVITE_POLICY_LABEL
          ? INVITE_POLICY_LABEL[
              err.details.effectiveInvitePolicy as InvitePolicy
            ]
          : '現在の招待ポリシー';
      return `招待ポリシー「${policy}」により、あなたの権限ではメンバーを招待できません。所有者/共同所有者にポリシー変更を依頼してください。`;
    }
    case 'INVITE_POLICY_CANNOT_RELAX': {
      const floor =
        typeof err.details?.inheritedFloor === 'string' &&
        err.details.inheritedFloor in INVITE_POLICY_LABEL
          ? INVITE_POLICY_LABEL[err.details.inheritedFloor as InvitePolicy]
          : '上位フォルダ';
      return `上位の「${floor}」より招待ポリシーを緩めることはできません。同じか、より厳しいポリシーを選択してください。`;
    }
    case 'MANAGE_PERMISSION_REQUIRED':
      return '既存の権限の変更・削除には所有者（Owner）または共同所有者（Co-Owner）の権限が必要です。招待のみの権限では実行できません。';
    case 'ROLE_EXCEEDS_CALLER_CAPABILITIES':
      return '指定したロールはあなたの権限範囲を超えています。所有者/共同所有者の付与や、自分より強い権限の付与はできません。';
    case 'CIRCULAR_HIERARCHY':
    case 'MAX_DEPTH_EXCEEDED':
      return 'フォルダ階層の制約により、この権限操作は実行できません。';
    case 'SUSPENDED_USER_BLOCKED':
      return '停止中のユーザーには権限を付与できません。';
    case 'GUEST_ROLE_FORBIDDEN':
      return '外部ゲストには Owner / Co-Owner を付与できません。Editor はテナントポリシーで許可された場合のみ付与できます。';
    case 'GUEST_ROLE_RESTRICTED':
      return '外部ゲストに付与できるロールはテナントポリシーで制限されています。許可されたロールを選択してください。';
    case 'EXTERNAL_COLLABORATORS_DISABLED':
      return '外部ゲストコラボレーターがテナントポリシーで無効です。管理者が /admin で有効化してください。';
    case 'EXTERNAL_DOMAIN_NOT_ALLOWED':
      return 'このメールドメインは外部ゲストの許可リストに含まれていません。';
    case 'GUEST_ACCOUNT_INACTIVE':
      return 'ゲストアカウントは停止されています。管理者にお問い合わせください。';
    case 'GUEST_ACCOUNT_EXPIRED':
      return 'ゲストアカウントの有効期限が切れています。';
    case 'INVITATION_NOT_PENDING':
      return 'この招待は再送できない状態です（受諾済み・取消済み・期限切れ）。';
    case 'INVITATION_NOT_FOUND':
      return 'ゲスト招待が見つかりません。画面を再読み込みしてください。';
    case 'VERSION_CONFLICT':
      return '他のユーザーによって権限が変更されました。最新の状態を再読み込みしてから再度お試しください。';
    case 'IDEMPOTENCY_CONFLICT':
      return '同じ再送防止キーが異なる操作内容で使用されました。最新の権限一覧を確認してから再度お試しください。';
    case 'IDEMPOTENCY_KEY_REQUIRED':
      return '再送防止キーが不足しています。画面を再読み込みしてから再度お試しください。';
    case 'EXTERNAL_SHARE_EXPIRY_REQUIRED':
    case 'EXTERNAL_SHARE_EXPIRY_DISABLED':
    case 'EXTERNAL_SHARE_EXPIRY_EXCEEDS_MAX':
    case 'EXPIRY_IN_PAST':
    case 'EXTERNAL_SHARE_POLICY_UNAVAILABLE':
    case 'GROUP_HAS_NON_EXPIRING_PERMISSIONS':
    case 'AUDIT_CAPACITY_HALT':
    case 'AUDIT_PERSISTENCE_UNAVAILABLE':
      return formatExternalShareExpiryError(err, fallback);
    default:
      return err.message || fallback;
  }
}

export function isPermissionVersionConflictError(err: unknown): boolean {
  if (!(err instanceof ApiClientError)) return false;
  const code = err.code?.toUpperCase();
  return (
    (err.status === 409 && code === 'VERSION_CONFLICT') ||
    (err.status === 400 && code === 'EXPECTED_VERSION_REQUIRED')
  );
}

export function formatPermissionConflictReloadMessage(
  action: 'grant' | 'revoke' | 'update_expiry',
  reloaded: boolean
): string {
  if (!reloaded) {
    return '他のユーザーによって権限が変更されました。最新の権限一覧を再読み込みしてから再度お試しください。';
  }
  if (action === 'update_expiry') {
    return '他のユーザーによって権限が変更されたため、最新の権限一覧を再読み込みしました。入力した有効期限を確認してから再度保存してください。';
  }
  return action === 'grant'
    ? '他のユーザーによって権限が変更されたため、最新の権限一覧を再読み込みしました。内容を確認してから再度付与・変更してください。'
    : '他のユーザーによって権限が変更されたため、最新の権限一覧を再読み込みしました。内容を確認してから再度削除してください。';
}

export function classifyPermissionReloadFailure(
  err: unknown
): 'access_revoked' | 'transient' {
  if (
    err instanceof ApiClientError &&
    (err.status === 401 || err.status === 403 || err.status === 404)
  ) {
    return 'access_revoked';
  }
  return 'transient';
}

export function computePermissionModalGuards(input: {
  accessRevoked: boolean;
  requireReauthAfterAuthorityLoss?: boolean;
  reloadFailed: boolean;
  capabilities: Capability[];
  serverEffectiveRole: ResourceRole | null;
  rawCanInvite: boolean;
}): {
  canManage: boolean;
  canInvite: boolean;
  canViewPermissions: boolean;
} {
  if (input.accessRevoked || input.requireReauthAfterAuthorityLoss) {
    return {
      canManage: false,
      canInvite: false,
      canViewPermissions: false,
    };
  }
  if (input.reloadFailed) {
    return {
      canManage: false,
      canInvite: false,
      canViewPermissions: true,
    };
  }
  return {
    canManage: canAccess(
      {
        capabilities: input.capabilities,
        effectiveRole: input.serverEffectiveRole,
      },
      'permission.manage'
    ),
    canInvite: input.rawCanInvite,
    canViewPermissions: canAccess(
      {
        capabilities: input.capabilities,
        effectiveRole: input.serverEffectiveRole,
      },
      'permission.view'
    ),
  };
}

export function isRetryablePermissionMutationError(err: unknown): boolean {
  if (!(err instanceof ApiClientError)) return true;
  return err.status >= 500 || err.status === 429 || err.status === 408;
}

export async function executePermissionMutationWithConflictReload<T>(input: {
  action: 'grant' | 'revoke' | 'update_expiry';
  mutate: () => Promise<T>;
  reload: (options?: {
    keepConflictNotice?: boolean;
  }) => Promise<boolean | 'reloaded' | 'superseded' | 'failed'>;
  isStillCurrent: () => boolean;
  onSuccess: (result: T) => Promise<void> | void;
  onNonRetryableError?: () => void;
  onConflictDetected?: (message: string) => void;
  onConflictReloaded: (message: string) => void;
  onConflictReloadFailed: () => void;
  onPolicyUnavailable?: () => void;
  onAuthorityLost?: (err: unknown) => Promise<void> | void;
  onError: (message: string) => void;
  fallbackError: string;
}): Promise<
  'succeeded' | 'conflict_reloaded' | 'conflict_reload_failed' | 'authority_lost' | 'policy_unavailable' | 'error' | 'stale'
> {
  try {
    if (!input.isStillCurrent()) return 'stale';
    const result = await input.mutate();
    if (!input.isStillCurrent()) return 'stale';
    await input.onSuccess(result);
    return 'succeeded';
  } catch (err) {
    if (!input.isStillCurrent()) return 'stale';
    if (isPermissionVersionConflictError(err)) {
      input.onNonRetryableError?.();
      const conflictMsg = formatPermissionConflictReloadMessage(input.action, true);
      input.onConflictDetected?.(conflictMsg);
      const reloadRes = await input.reload({ keepConflictNotice: true });
      if (!input.isStillCurrent()) return 'stale';
      if (reloadRes === 'superseded') {
        return 'conflict_reloaded';
      }
      if (reloadRes === true || reloadRes === 'reloaded') {
        input.onConflictReloaded(conflictMsg);
        return 'conflict_reloaded';
      }
      input.onConflictReloadFailed();
      return 'conflict_reload_failed';
    }
    if (isExternalSharePolicyUnavailableError(err) && input.onPolicyUnavailable) {
      input.onPolicyUnavailable();
      input.onError(formatPermissionError(err, input.fallbackError));
      return 'policy_unavailable';
    }
    if (isPermissionAuthorityLossError(err) && input.onAuthorityLost) {
      input.onNonRetryableError?.();
      input.onError(formatPermissionError(err, input.fallbackError));
      await input.onAuthorityLost(err);
      return 'authority_lost';
    }
    if (!isRetryablePermissionMutationError(err)) {
      input.onNonRetryableError?.();
    }
    input.onError(formatPermissionError(err, input.fallbackError));
    return 'error';
  }
}

export interface PermissionsScopeTracker {
  currentGen: () => number;
  advance: () => number;
  isCurrent: (gen: number) => boolean;
}

export function createPermissionsScopeTracker(): PermissionsScopeTracker {
  let gen = 0;
  return {
    currentGen: () => gen,
    advance: () => {
      gen += 1;
      return gen;
    },
    isCurrent: (expectedGen: number) => gen === expectedGen,
  };
}

export function syncPermissionsScopeOnRender(
  tracker: PermissionsScopeTracker,
  renderedRef: {
    current: {
      targetType: 'folder' | 'file';
      targetId: string;
      scopeGen: number;
    };
  },
  targetType: 'folder' | 'file',
  targetId: string
): number {
  if (
    renderedRef.current.targetType !== targetType ||
    renderedRef.current.targetId !== targetId
  ) {
    renderedRef.current = {
      targetType,
      targetId,
      scopeGen: tracker.advance(),
    };
  }
  return renderedRef.current.scopeGen;
}

export function usePermissionsModal({
  targetType,
  targetId,
  effectiveRole,
}: {
  targetType: 'folder' | 'file';
  targetId: string;
  effectiveRole: ResourceRole;
}) {
  const [permissions, setPermissions] = useState<PermissionEntry[]>([]);
  const [capabilities, setCapabilities] = useState<Capability[]>(() =>
    capabilitiesForRole(effectiveRole)
  );
  const [advancedRolesEnabled, setAdvancedRolesEnabled] = useState(false);
  const [externalShareExpiryPolicyState, setExternalShareExpiryPolicyState] =
    useState<ExternalShareExpiryPolicyState>('legacy');
  const [externalShareExpiryPolicy, setExternalShareExpiryPolicy] =
    useState<ExternalShareExpiryPolicySummary | null>(null);
  const externalShareExpiryPolicyStateRef = useRef<ExternalShareExpiryPolicyState>(
    externalShareExpiryPolicyState
  );
  externalShareExpiryPolicyStateRef.current = externalShareExpiryPolicyState;
  const externalShareExpiryPolicyRef = useRef<ExternalShareExpiryPolicySummary | null>(
    externalShareExpiryPolicy
  );
  externalShareExpiryPolicyRef.current = externalShareExpiryPolicy;
  const [grantExpiresAtLocal, setGrantExpiresAtLocal] = useState('');
  const [grantExpiryError, setGrantExpiryError] = useState<string | null>(null);
  const [editingExpiryId, setEditingExpiryId] = useState<string | null>(null);
  const [editingExpiryLocal, setEditingExpiryLocal] = useState('');
  const [editingExpiryError, setEditingExpiryError] = useState<string | null>(null);
  const [updatingIds, setUpdatingIds] = useState<ReadonlySet<string>>(
    () => new Set()
  );
  const [permissionInheritanceMode, setPermissionInheritanceMode] =
    useState<PermissionInheritanceMode>('additive');
  const [invitePolicy, setInvitePolicy] = useState<InvitePolicyInfo | null>(null);
  const [grantableRoles, setGrantableRoles] = useState<ResourceRole[]>([]);
  const [guestInvitations, setGuestInvitations] = useState<
    GuestInvitationSummary[]
  >([]);
  const [guestPolicy, setGuestPolicy] = useState<GuestPolicyProjection | null>(
    null
  );
  const [canInvite, setCanInvite] = useState(false);
  const [policySaving, setPolicySaving] = useState(false);
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);
  const [effectiveBreakdown, setEffectiveBreakdown] = useState<
    EffectiveBreakdownGrant[]
  >([]);
  const [serverEffectiveRole, setServerEffectiveRole] =
    useState<ResourceRole | null>(effectiveRole);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [conflictNotice, setConflictNotice] = useState<string | null>(null);
  const [reloadFailed, setReloadFailed] = useState(false);
  const [accessRevoked, setAccessRevoked] = useState(false);
  const [requireReauthAfterAuthorityLoss, setRequireReauthAfterAuthorityLoss] =
    useState(false);
  const loadReqIdRef = useRef(0);
  const authGenRef = useRef(0);
  const grantGenRef = useRef(0);
  const inviteDraftGenRef = useRef(0);
  const manageGenRef = useRef(0);
  const policyGenRef = useRef(0);
  const prevGrantableRolesRef = useRef<ResourceRole[]>([]);
  type ActiveNoticeEntry = {
    kind: 'replay' | 'conflict';
    owner: 'grant' | 'manage';
    confirmedByReload: boolean;
    clearableOnAck: boolean;
  };
  const activeNoticesRef = useRef<Map<string, ActiveNoticeEntry>>(new Map());
  const grantTokenRef = useRef<symbol | null>(null);
  const selectedPrincipalRef = useRef<PrincipalCandidate | null>(null);

  function mergeNoticeItems(
    ...items: Array<string | null | undefined | readonly string[]>
  ): string[] {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const entry of items) {
      if (!entry) continue;
      const list = Array.isArray(entry) ? entry : [entry];
      for (const raw of list) {
        const trimmed = typeof raw === 'string' ? raw.trim() : '';
        if (!trimmed || seen.has(trimmed)) continue;
        seen.add(trimmed);
        out.push(trimmed);
      }
    }
    return out;
  }

  function pushNotice(
    msg: string,
    kind: 'replay' | 'conflict',
    owner: 'grant' | 'manage'
  ) {
    const trimmed = msg.trim();
    if (!trimmed) return;
    const existing = activeNoticesRef.current.get(trimmed);
    activeNoticesRef.current.set(trimmed, {
      kind: existing?.kind === 'replay' || kind === 'replay' ? 'replay' : 'conflict',
      owner,
      confirmedByReload: existing?.confirmedByReload ?? false,
      clearableOnAck: false,
    });
  }

  function getVisibleNotices(): string[] {
    const out: string[] = [];
    for (const [msg, entry] of activeNoticesRef.current.entries()) {
      if (entry.kind === 'replay' || entry.confirmedByReload) {
        out.push(msg);
      }
    }
    return out;
  }

  function pruneShownNotices() {
    for (const [msg, entry] of activeNoticesRef.current.entries()) {
      if (entry.clearableOnAck) {
        activeNoticesRef.current.delete(msg);
      }
    }
  }

  function pruneNoticesByOwner(owner: 'grant' | 'manage') {
    for (const [msg, entry] of activeNoticesRef.current.entries()) {
      if (entry.owner === owner) {
        activeNoticesRef.current.delete(msg);
      }
    }
  }

  function markAllNoticesShown() {
    for (const [msg, entry] of activeNoticesRef.current.entries()) {
      activeNoticesRef.current.set(msg, {
        ...entry,
        confirmedByReload: true,
        clearableOnAck: true,
      });
    }
  }

  function prepareNoticesForTransientReloadFailure() {
    for (const [msg, entry] of activeNoticesRef.current.entries()) {
      if (entry.kind === 'conflict' && !entry.confirmedByReload) {
        activeNoticesRef.current.delete(msg);
      } else if (entry.clearableOnAck) {
        activeNoticesRef.current.set(msg, { ...entry, clearableOnAck: false });
      }
    }
  }

  function applyConflictNotices(items: readonly string[]) {
    const deduped = mergeNoticeItems(items);
    setConflictNotice(deduped.length > 0 ? deduped.join(' ') : null);
  }

  function applyActiveNotices() {
    applyConflictNotices(getVisibleNotices());
  }

  function clearAllConflictNotices() {
    activeNoticesRef.current.clear();
    applyActiveNotices();
  }
  const revokingTokensRef = useRef<Map<string, symbol>>(new Map());
  const updatingTokensRef = useRef<Map<string, symbol>>(new Map());
  const pendingGrantIntentRef = useRef<
    Map<
      string,
      {
        key: string;
        payload: GrantPermissionPayload;
        granteeType: 'user' | 'group';
        granteeId: string;
      }
    >
  >(new Map());
  const pendingRevokeIntentRef = useRef<Map<string, string>>(new Map());
  const pendingUpdateExpiryIntentRef = useRef<
    Map<string, { permissionId: string; key: string }>
  >(new Map());

  function clearPendingGrantIntentsForGrantee(
    granteeType: 'user' | 'group',
    granteeId: string
  ) {
    for (const [intentKey, intent] of [...pendingGrantIntentRef.current.entries()]) {
      if (intent.granteeType === granteeType && intent.granteeId === granteeId) {
        pendingGrantIntentRef.current.delete(intentKey);
      }
    }
  }

  function clearPendingUpdateExpiryIntentsForPermission(permissionId: string) {
    for (const [sig, intent] of [...pendingUpdateExpiryIntentRef.current.entries()]) {
      if (intent.permissionId === permissionId) {
        pendingUpdateExpiryIntentRef.current.delete(sig);
      }
    }
  }

  function isDeletedReplayResponse(result: unknown): boolean {
    return (
      typeof result === 'object' &&
      result !== null &&
      'replayed' in result &&
      (result as { replayed?: unknown }).replayed === true &&
      'currentState' in result &&
      (result as { currentState?: unknown }).currentState === 'deleted'
    );
  }

  function isDivergedActiveReplayResponse(
    result: unknown,
    expected: {
      role?: ResourceRole;
      expiresAtProvided?: boolean;
      expiresAt?: string | null;
    }
  ): boolean {
    if (
      typeof result !== 'object' ||
      result === null ||
      !('replayed' in result) ||
      (result as { replayed?: unknown }).replayed !== true ||
      !('currentState' in result) ||
      (result as { currentState?: unknown }).currentState !== 'active'
    ) {
      return false;
    }
    const perm = (result as { permission?: unknown }).permission;
    if (typeof perm !== 'object' || perm === null) {
      return false;
    }
    const live = perm as { role?: unknown; expiresAt?: unknown };
    if (expected.role !== undefined && live.role !== expected.role) {
      return true;
    }
    if (expected.expiresAtProvided) {
      const liveExpires =
        typeof live.expiresAt === 'string'
          ? live.expiresAt
          : live.expiresAt === null
            ? null
            : undefined;
      if (liveExpires !== undefined && liveExpires !== (expected.expiresAt ?? null)) {
        return true;
      }
    }
    return false;
  }

  function snapshotGrantIntentKeysForGrantee(
    granteeType: 'user' | 'group',
    granteeId: string
  ): Map<string, string> {
    const snapshot = new Map<string, string>();
    for (const [intentKey, intent] of pendingGrantIntentRef.current.entries()) {
      if (intent.granteeType === granteeType && intent.granteeId === granteeId) {
        snapshot.set(intentKey, intent.key);
      }
    }
    return snapshot;
  }

  function clearSnapshottedGrantIntentKeys(snapshot: ReadonlyMap<string, string>) {
    for (const [intentKey, capturedKey] of snapshot.entries()) {
      if (pendingGrantIntentRef.current.get(intentKey)?.key === capturedKey) {
        pendingGrantIntentRef.current.delete(intentKey);
      }
    }
  }

  function snapshotUpdateExpiryIntentKeysForPermission(
    permissionId: string
  ): Map<string, string> {
    const snapshot = new Map<string, string>();
    for (const [sig, intent] of pendingUpdateExpiryIntentRef.current.entries()) {
      if (intent.permissionId === permissionId) {
        snapshot.set(sig, intent.key);
      }
    }
    return snapshot;
  }

  function clearSnapshottedUpdateExpiryIntentKeys(snapshot: ReadonlyMap<string, string>) {
    for (const [sig, capturedKey] of snapshot.entries()) {
      if (pendingUpdateExpiryIntentRef.current.get(sig)?.key === capturedKey) {
        pendingUpdateExpiryIntentRef.current.delete(sig);
      }
    }
  }
  const editSessionGenRef = useRef(0);
  const editingExpiryIdRef = useRef<string | null>(null);
  editingExpiryIdRef.current = editingExpiryId;
  const editingExpiryBaseRef = useRef<{ id: string; version: number | undefined } | null>(null);
  const renderEditSessionGen = editSessionGenRef.current;
  const renderEditingExpiryId = editingExpiryId;
  const policyTokenRef = useRef<symbol | null>(null);
  const renderAuthGen = authGenRef.current;
  const renderGrantGen = grantGenRef.current;
  const renderInviteDraftGen = inviteDraftGenRef.current;
  const renderManageGen = manageGenRef.current;
  const renderPolicyGen = policyGenRef.current;
  const [revokingIds, setRevokingIds] = useState<ReadonlySet<string>>(
    () => new Set()
  );
  const mountedRef = useRef(true);
  const scopeTrackerRef = useRef<PermissionsScopeTracker>(
    createPermissionsScopeTracker()
  );
  const renderedTargetRef = useRef<{
    targetType: 'folder' | 'file';
    targetId: string;
    scopeGen: number;
  }>({
    targetType,
    targetId,
    scopeGen: scopeTrackerRef.current.currentGen(),
  });
  const capturedScopeGen = syncPermissionsScopeOnRender(
    scopeTrackerRef.current,
    renderedTargetRef,
    targetType,
    targetId
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      // Keep scopeTrackerRef and authGenRef untouched here so React StrictMode
      // effect setup -> cleanup -> setup stays aligned with capturedScopeGen.
      // Real unmount leaves mountedRef.current === false permanently.
      mountedRef.current = false;
      loadReqIdRef.current += 1;
      activeNoticesRef.current.clear();
      grantTokenRef.current = null;
      revokingTokensRef.current.clear();
      updatingTokensRef.current.clear();
      pendingGrantIntentRef.current.clear();
      pendingRevokeIntentRef.current.clear();
      pendingUpdateExpiryIntentRef.current.clear();
      policyTokenRef.current = null;
    };
  }, []);

  useEffect(() => {
    return registerAuthPurgeHook(() => {
      authGenRef.current += 1;
      grantGenRef.current += 1;
      manageGenRef.current += 1;
      policyGenRef.current += 1;
      prevGrantableRolesRef.current = [];
      scopeTrackerRef.current.advance();
      loadReqIdRef.current += 1;
      clearAllConflictNotices();
      grantTokenRef.current = null;
      revokingTokensRef.current.clear();
      updatingTokensRef.current.clear();
      pendingGrantIntentRef.current.clear();
      pendingRevokeIntentRef.current.clear();
      pendingUpdateExpiryIntentRef.current.clear();
      policyTokenRef.current = null;
      setRevokingIds(new Set());
      setUpdatingIds(new Set());
      setAccessRevoked(true);
      setRequireReauthAfterAuthorityLoss(false);
      setReloadFailed(true);
      setLoading(false);
      setSubmitting(false);
      setPolicySaving(false);
      setPolicyNotice(null);
      setError('セッションが失効しました。再度サインインしてください。');
      setPermissions([]);
      setCapabilities([]);
      setInvitePolicy(null);
      externalShareExpiryPolicyStateRef.current = 'unavailable';
      externalShareExpiryPolicyRef.current = null;
      setExternalShareExpiryPolicyState('unavailable');
      setExternalShareExpiryPolicy(null);
      grantExpiresAtLocalRef.current = '';
      setGrantExpiresAtLocal('');
      setGrantExpiryError(null);
      editingExpiryBaseRef.current = null;
      setEditingExpiryId(null);
      setEditingExpiryLocal('');
      setEditingExpiryError(null);
      setGuestInvitations([]);
      setGuestPolicy(null);
      setGrantableRoles([]);
      setCanInvite(false);
      setEffectiveBreakdown([]);
      setServerEffectiveRole(null);
      selectedPrincipalRef.current = null;
      setSelectedPrincipal(null);
      setQuery('');
      setCandidates([]);
      setSearching(false);
      setRole('viewer');
    });
  }, []);

  const [query, setQuery] = useState('');
  const [candidates, setCandidates] = useState<PrincipalCandidate[]>([]);
  const [searching, setSearching] = useState(false);
  const [selectedPrincipal, setSelectedPrincipal] =
    useState<PrincipalCandidate | null>(null);
  const [role, setRole] = useState<ResourceRole>(
    targetType === 'file' && effectiveRole === 'owner' ? 'owner' : 'viewer'
  );
  const [submitting, setSubmitting] = useState(false);
  const grantExpiresAtLocalRef = useRef(grantExpiresAtLocal);
  grantExpiresAtLocalRef.current = grantExpiresAtLocal;
  const roleRef = useRef<ResourceRole>(role);
  roleRef.current = role;
  selectedPrincipalRef.current = selectedPrincipal;

  const updateSelectedPrincipal = useCallback(
    (
      next:
        | PrincipalCandidate
        | null
        | ((prev: PrincipalCandidate | null) => PrincipalCandidate | null)
    ) => {
      const prev = selectedPrincipalRef.current;
      const resolved = typeof next === 'function' ? next(prev) : next;
      if (prev === null && resolved === null) return;
      const nextState =
        resolved !== null && Object.is(prev, resolved)
          ? { ...resolved }
          : resolved;
      inviteDraftGenRef.current += 1;
      selectedPrincipalRef.current = nextState;
      setSelectedPrincipal(nextState);
    },
    []
  );

  const updateGrantExpiresAtLocal = useCallback(
    (next: string | ((prev: string) => string)) => {
      const prev = grantExpiresAtLocalRef.current;
      const resolved = typeof next === 'function' ? next(prev) : next;
      if (Object.is(prev, resolved)) return;
      inviteDraftGenRef.current += 1;
      grantExpiresAtLocalRef.current = resolved;
      setGrantExpiresAtLocal(resolved);
    },
    []
  );

  const updateRole = useCallback(
    (next: ResourceRole | ((prev: ResourceRole) => ResourceRole)) => {
      const prev = roleRef.current;
      const resolved = typeof next === 'function' ? next(prev) : next;
      if (Object.is(prev, resolved)) return;
      inviteDraftGenRef.current += 1;
      roleRef.current = resolved;
      setRole(resolved);
    },
    []
  );

  function resetInviteDraft(roleForFileOwner?: ResourceRole | null) {
    inviteDraftGenRef.current += 1;
    selectedPrincipalRef.current = null;
    setSelectedPrincipal(null);
    setQuery('');
    setCandidates([]);
    setSearching(false);
    grantExpiresAtLocalRef.current = '';
    setGrantExpiresAtLocal('');
    setGrantExpiryError(null);
    setRole(
      targetType === 'file' && roleForFileOwner === 'owner'
        ? 'owner'
        : 'viewer'
    );
  }

  const { canManage, canInvite: effectiveCanInvite, canViewPermissions } = useMemo(
    () =>
      computePermissionModalGuards({
        accessRevoked,
        requireReauthAfterAuthorityLoss,
        reloadFailed,
        capabilities,
        serverEffectiveRole,
        rawCanInvite: canInvite,
      }),
    [
      accessRevoked,
      requireReauthAfterAuthorityLoss,
      reloadFailed,
      capabilities,
      serverEffectiveRole,
      canInvite,
    ]
  );

  const selectedPrincipalLock = useMemo(() => {
    if (permissionInheritanceMode !== 'waterfall' || !selectedPrincipal) {
      return null;
    }
    const matching = permissions.filter(
      (entry) =>
        entry.granteeType === selectedPrincipal.type &&
        entry.granteeId === selectedPrincipal.id
    );
    const inherited = matching.find((entry) => entry.inherited);
    if (inherited) {
      return {
        sourceName: inherited.sourceName ?? inherited.ancestorFolderName ?? '親フォルダ',
        role: inherited.role,
        inherited: true,
      };
    }
    const locked = matching.find((entry) => entry.waterfallLocked);
    if (locked) {
      return {
        sourceName:
          locked.ancestorFolderName ?? locked.sourceName ?? '親フォルダ',
        role: locked.ancestorRole ?? locked.role,
        inherited: false,
      };
    }
    return null;
  }, [permissionInheritanceMode, selectedPrincipal, permissions]);

  async function reloadPermissionsDetailed(options?: {
    keepConflictNotice?: boolean;
    clearPendingConflict?: boolean;
    keepError?: boolean;
    scopeGen?: number;
    authGen?: number;
  }): Promise<'reloaded' | 'superseded' | 'failed'> {
    const activeScopeGen = options?.scopeGen ?? capturedScopeGen;
    const activeAuthGen = options?.authGen ?? renderAuthGen;
    if (
      !mountedRef.current ||
      authGenRef.current !== activeAuthGen ||
      !scopeTrackerRef.current.isCurrent(activeScopeGen)
    ) {
      return 'superseded';
    }
    if (options?.clearPendingConflict) {
      pruneShownNotices();
    }
    const keepConflictNotice =
      options?.keepConflictNotice ?? activeNoticesRef.current.size > 0;
    const reqId = loadReqIdRef.current + 1;
    loadReqIdRef.current = reqId;
    setLoading(true);
    if (!options?.keepError) {
      setError(null);
    }
    if (!keepConflictNotice && activeNoticesRef.current.size === 0) {
      applyActiveNotices();
    }
    try {
      const res = await listPermissions(targetType, targetId);
      if (
        !mountedRef.current ||
        authGenRef.current !== activeAuthGen ||
        !scopeTrackerRef.current.isCurrent(activeScopeGen) ||
        loadReqIdRef.current !== reqId
      ) {
        return 'superseded';
      }
      const resolvedCapabilities =
        res.effectiveCapabilities ?? res.capabilities ?? capabilitiesForRole(effectiveRole);
      const resolvedServerEffectiveRole = res.effectiveRole ?? effectiveRole;
      const resolvedCanInvite =
        typeof res.canInvite === 'boolean'
          ? res.canInvite
          : canAccess(
              {
                capabilities: resolvedCapabilities,
                effectiveRole: resolvedServerEffectiveRole,
              },
              'permission.invite'
            );
      const nextGuards = computePermissionModalGuards({
        accessRevoked: false,
        reloadFailed: false,
        capabilities: resolvedCapabilities,
        serverEffectiveRole: resolvedServerEffectiveRole,
        rawCanInvite: resolvedCanInvite,
      });
      setReloadFailed(false);
      setAccessRevoked(false);
      setRequireReauthAfterAuthorityLoss(false);
      setPermissions(res.permissions);
      setCapabilities(resolvedCapabilities);
      setAdvancedRolesEnabled(Boolean(res.advancedRolesEnabled));
      const resolvedExpiryPolicy = resolveExternalShareExpiryPolicyState(res);
      externalShareExpiryPolicyStateRef.current = resolvedExpiryPolicy.state;
      externalShareExpiryPolicyRef.current = resolvedExpiryPolicy.policy;
      setExternalShareExpiryPolicyState(resolvedExpiryPolicy.state);
      setExternalShareExpiryPolicy(resolvedExpiryPolicy.policy);
      if (resolvedExpiryPolicy.policy?.mode === 'disabled') {
        if (grantExpiresAtLocalRef.current.trim() !== '') {
          for (const [intentKey, intent] of [...pendingGrantIntentRef.current.entries()]) {
            if ('expiresAt' in intent.payload && intent.payload.expiresAt !== null) {
              pendingGrantIntentRef.current.delete(intentKey);
            }
          }
          resetInviteDraft(resolvedServerEffectiveRole);
          pushNotice(
            '有効期限機能が無効化されたため、入力中の期限付き共有内容をリセットしました。内容を確認してから再度操作してください。',
            'conflict',
            'grant'
          );
        }
        grantExpiresAtLocalRef.current = '';
        setGrantExpiresAtLocal('');
        setGrantExpiryError(null);
      } else if (resolvedExpiryPolicy.state === 'loaded') {
        setGrantExpiryError(null);
      }
      setPermissionInheritanceMode(
        res.permissionInheritanceMode ?? 'additive'
      );
      setInvitePolicy(res.invitePolicy ?? null);
      if (!res.invitePolicy?.canEditFolderPolicy) {
        policyGenRef.current += 1;
        policyTokenRef.current = null;
        setPolicySaving(false);
        setPolicyNotice(null);
      }
      setGuestInvitations(res.guestInvitations ?? []);
      setGuestPolicy(res.guestPolicy ?? null);
      const roles = res.grantableRoles ?? [];
      const prevRoles = prevGrantableRolesRef.current;
      const grantableRolesShrunk =
        prevRoles.length > 0 && prevRoles.some((r) => !roles.includes(r));
      prevGrantableRolesRef.current = roles;
      setGrantableRoles(roles);
      setCanInvite(resolvedCanInvite);
      setEffectiveBreakdown(res.effectiveBreakdown ?? []);
      setServerEffectiveRole(resolvedServerEffectiveRole);
      if (!nextGuards.canInvite || grantableRolesShrunk) {
        grantGenRef.current += 1;
        grantTokenRef.current = null;
        pendingGrantIntentRef.current.clear();
        pruneNoticesByOwner('grant');
        setSubmitting(false);
        resetInviteDraft(resolvedServerEffectiveRole);
      } else if (roles.length > 0) {
        setRole((previous) => {
          if (roles.includes(previous)) return previous;
          if (targetType === 'file' && roles.includes('owner')) return 'owner';
          return roles.includes('viewer') ? 'viewer' : roles[0]!;
        });
      }
      if (!nextGuards.canManage) {
        manageGenRef.current += 1;
        revokingTokensRef.current.clear();
        updatingTokensRef.current.clear();
        pendingRevokeIntentRef.current.clear();
        pendingUpdateExpiryIntentRef.current.clear();
        pruneNoticesByOwner('manage');
        setRevokingIds(new Set());
        setUpdatingIds(new Set());
        editingExpiryBaseRef.current = null;
        setEditingExpiryId(null);
        setEditingExpiryLocal('');
        setEditingExpiryError(null);
      } else if (editingExpiryBaseRef.current !== null) {
        const liveEditing = res.permissions.find(
          (p) => p.id === editingExpiryBaseRef.current!.id
        );
        if (!liveEditing) {
          editSessionGenRef.current += 1;
          editingExpiryBaseRef.current = null;
          setEditingExpiryId(null);
          setEditingExpiryLocal('');
          setEditingExpiryError(null);
          pushNotice(
            '編集していた権限は別の操作で削除されました。最新の権限一覧を確認してください。',
            'conflict',
            'manage'
          );
        } else if (liveEditing.version !== editingExpiryBaseRef.current.version) {
          editSessionGenRef.current += 1;
          editingExpiryBaseRef.current = null;
          setEditingExpiryId(null);
          setEditingExpiryLocal('');
          setEditingExpiryError(null);
          pushNotice(
            '編集中の権限の有効期限が別の操作で更新されました。最新の期限を確認してから再度編集してください。',
            'conflict',
            'manage'
          );
        }
      }
      markAllNoticesShown();
      applyActiveNotices();
      return 'reloaded';
    } catch (err) {
      if (
        !mountedRef.current ||
        authGenRef.current !== activeAuthGen ||
        !scopeTrackerRef.current.isCurrent(activeScopeGen) ||
        loadReqIdRef.current !== reqId
      ) {
        return 'superseded';
      }
      const failureKind = classifyPermissionReloadFailure(err);
      setReloadFailed(true);
      if (failureKind !== 'access_revoked') {
        prepareNoticesForTransientReloadFailure();
        applyActiveNotices();
      } else {
        clearAllConflictNotices();
      }
      setError(formatPermissionError(err, '権限一覧の取得に失敗しました'));
      if (failureKind === 'access_revoked') {
        authGenRef.current += 1;
        grantGenRef.current += 1;
        manageGenRef.current += 1;
        policyGenRef.current += 1;
        prevGrantableRolesRef.current = [];
        clearAllConflictNotices();
        grantTokenRef.current = null;
        revokingTokensRef.current.clear();
        updatingTokensRef.current.clear();
        pendingGrantIntentRef.current.clear();
        pendingRevokeIntentRef.current.clear();
        pendingUpdateExpiryIntentRef.current.clear();
        policyTokenRef.current = null;
        setRevokingIds(new Set());
        setUpdatingIds(new Set());
        setSubmitting(false);
        setPolicySaving(false);
        setPolicyNotice(null);
        setLoading(false);
        setAccessRevoked(true);
        setRequireReauthAfterAuthorityLoss(false);
        setPermissions([]);
        setCapabilities([]);
        setServerEffectiveRole(null);
        setEffectiveBreakdown([]);
        setInvitePolicy(null);
        externalShareExpiryPolicyStateRef.current = 'unavailable';
        externalShareExpiryPolicyRef.current = null;
        setExternalShareExpiryPolicyState('unavailable');
        setExternalShareExpiryPolicy(null);
        setEditingExpiryId(null);
        setEditingExpiryLocal('');
        setEditingExpiryError(null);
        setGuestInvitations([]);
        setGuestPolicy(null);
        setCanInvite(false);
        setGrantableRoles([]);
        resetInviteDraft(null);
      }
      return 'failed';
    } finally {
      if (
        mountedRef.current &&
        authGenRef.current === activeAuthGen &&
        scopeTrackerRef.current.isCurrent(activeScopeGen) &&
        loadReqIdRef.current === reqId
      ) {
        setLoading(false);
      }
    }
  }

  async function reloadPermissions(options?: {
    keepConflictNotice?: boolean;
    clearPendingConflict?: boolean;
    scopeGen?: number;
    authGen?: number;
  }): Promise<boolean> {
    return (await reloadPermissionsDetailed(options)) === 'reloaded';
  }

  useEffect(() => {
    const nextScopeGen = renderedTargetRef.current.scopeGen;
    loadReqIdRef.current += 1;
    grantGenRef.current += 1;
    manageGenRef.current += 1;
    policyGenRef.current += 1;
    prevGrantableRolesRef.current = [];
    clearAllConflictNotices();
    grantTokenRef.current = null;
    revokingTokensRef.current.clear();
    updatingTokensRef.current.clear();
    pendingGrantIntentRef.current.clear();
    pendingRevokeIntentRef.current.clear();
    pendingUpdateExpiryIntentRef.current.clear();
    policyTokenRef.current = null;
    setRevokingIds(new Set());
    setUpdatingIds(new Set());
    setSubmitting(false);
    setPolicySaving(false);
    setPolicyNotice(null);
    setError(null);
    setReloadFailed(false);
    setAccessRevoked(false);
    setRequireReauthAfterAuthorityLoss(false);
    externalShareExpiryPolicyStateRef.current = 'legacy';
    externalShareExpiryPolicyRef.current = null;
    setExternalShareExpiryPolicyState('legacy');
    setExternalShareExpiryPolicy(null);
    setEditingExpiryId(null);
    setEditingExpiryLocal('');
    setEditingExpiryError(null);
    resetInviteDraft(effectiveRole);
    setPermissions([]);
    setEffectiveBreakdown([]);
    setInvitePolicy(null);
    setGuestInvitations([]);
    setGuestPolicy(null);
    setCanInvite(false);
    setGrantableRoles([]);
    setCapabilities(capabilitiesForRole(effectiveRole));
    setServerEffectiveRole(effectiveRole);
    void reloadPermissions({ scopeGen: nextScopeGen });
    return () => {
      // Only cancel in-flight load requests here; target generation advances
      // exclusively in syncPermissionsScopeOnRender so StrictMode double-mounts
      // and A -> B transitions keep capturedScopeGen aligned with the tracker.
      loadReqIdRef.current += 1;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetType, targetId]);

  useEffect(() => {
    const trimmed = query.trim();
    if (!trimmed || !effectiveCanInvite) {
      setCandidates([]);
      return;
    }
    let cancelled = false;
    setSearching(true);
    const t = window.setTimeout(() => {
      searchPrincipals(trimmed, 'all')
        .then((res) => {
          if (!cancelled) setCandidates(res.principals);
        })
        .catch(() => {
          if (!cancelled) setCandidates([]);
        })
        .finally(() => {
          if (!cancelled) setSearching(false);
        });
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(t);
    };
  }, [query, effectiveCanInvite]);

  async function handleGrant(e: React.FormEvent) {
    e.preventDefault();
    const mutationScopeGen = capturedScopeGen;
    const mutationAuthGen = authGenRef.current;
    const mutationGrantGen = grantGenRef.current;
    const isStillCurrent = () =>
      mountedRef.current &&
      authGenRef.current === mutationAuthGen &&
      grantGenRef.current === mutationGrantGen &&
      scopeTrackerRef.current.isCurrent(mutationScopeGen);
    if (
      renderAuthGen !== authGenRef.current ||
      renderGrantGen !== grantGenRef.current ||
      renderInviteDraftGen !== inviteDraftGenRef.current ||
      !isStillCurrent()
    ) {
      return;
    }
    if (
      !selectedPrincipal ||
      submitting ||
      grantTokenRef.current !== null ||
      !effectiveCanInvite ||
      accessRevoked ||
      reloadFailed
    ) {
      return;
    }
    if (selectedPrincipalLock) {
      setError(
        `親フォルダ「${selectedPrincipalLock.sourceName}」から権限継承中のため、この子フォルダで再付与・変更はできません。親フォルダで変更してください。`
      );
      return;
    }
    if (grantableRoles.length > 0 && !grantableRoles.includes(role)) {
      setError(
        '選択したロールは現在の招待ポリシーまたはあなたの権限範囲では付与できません。'
      );
      return;
    }
    const existingDirect = permissions.find(
      (entry) =>
        !entry.inherited &&
        entry.granteeType === selectedPrincipal.type &&
        entry.granteeId === selectedPrincipal.id
    );
    const livePolicyState = externalShareExpiryPolicyStateRef.current;
    const livePolicy = externalShareExpiryPolicyRef.current;
    const liveGrantExpiresAtLocal = grantExpiresAtLocalRef.current;
    const expiryCheck = validateShareExpiryInput({
      policyState: livePolicyState,
      policy: livePolicy,
      isExternal: isExternalPrincipal(selectedPrincipal),
      localValue: liveGrantExpiresAtLocal,
      allowClearingExisting: false,
    });
    if (!expiryCheck.ok) {
      setGrantExpiryError(expiryCheck.message);
      setError(expiryCheck.message);
      if (typeof document !== 'undefined') {
        document.getElementById('permission-grant-expires-at')?.focus();
      }
      return;
    }
    if (
      livePolicyState === 'unavailable' &&
      liveGrantExpiresAtLocal.trim() !== ''
    ) {
      const msg =
        '社外共有の期限方針を取得できないため、期限付きの共有操作を送信できません。最新の権限を再読み込みしてから再度お試しください。';
      setGrantExpiryError(msg);
      setError(msg);
      if (typeof document !== 'undefined') {
        document.getElementById('permission-grant-expires-at')?.focus();
      }
      return;
    }
    setGrantExpiryError(null);
    const grantToken = Symbol('grant');
    grantTokenRef.current = grantToken;
    setSubmitting(true);
    setError(null);
    pruneShownNotices();
    applyActiveNotices();
    const handlePolicyUnavailable = () => {
      // Invalidate any in-flight GET so it cannot flip unavailable back to loaded (P2-03).
      // Preserve `grantExpiresAtLocal` so a retry after recovery retains the user's intent (R3 P1-02).
      loadReqIdRef.current += 1;
      setLoading(false);
      externalShareExpiryPolicyStateRef.current = 'unavailable';
      externalShareExpiryPolicyRef.current = null;
      setExternalShareExpiryPolicyState('unavailable');
      setExternalShareExpiryPolicy(null);
      setGrantExpiryError(null);
      editSessionGenRef.current += 1;
      editingExpiryBaseRef.current = null;
      setEditingExpiryId(null);
      setEditingExpiryLocal('');
      setEditingExpiryError(null);
    };
    const handleAuthorityLost = async () => {
      manageGenRef.current += 1;
      grantGenRef.current += 1;
      policyGenRef.current += 1;
      editSessionGenRef.current += 1;
      clearAllConflictNotices();
      grantTokenRef.current = null;
      revokingTokensRef.current.clear();
      updatingTokensRef.current.clear();
      pendingGrantIntentRef.current.clear();
      pendingRevokeIntentRef.current.clear();
      pendingUpdateExpiryIntentRef.current.clear();
      policyTokenRef.current = null;
      setSubmitting(false);
      setPolicySaving(false);
      setRevokingIds(new Set());
      setUpdatingIds(new Set());
      setEditingExpiryId(null);
      setEditingExpiryLocal('');
      setEditingExpiryError(null);
      // Clear cached permissions immediately so a failing re-auth GET never shows stale data (P2-02).
      setRequireReauthAfterAuthorityLoss(true);
      setPermissions([]);
      setCapabilities([]);
      setEffectiveBreakdown([]);
      setInvitePolicy(null);
      setGuestInvitations([]);
      setGuestPolicy(null);
      setCanInvite(false);
      setGrantableRoles([]);
      setServerEffectiveRole(null);
      resetInviteDraft(null);
      await reloadPermissionsDetailed({
        scopeGen: mutationScopeGen,
        authGen: mutationAuthGen,
        keepError: true,
      });
    };
    const grantIntentKey = JSON.stringify([
      targetType,
      targetId,
      selectedPrincipal.type,
      selectedPrincipal.id,
      role,
      expiryCheck.omitField ? '__omitted__' : expiryCheck.iso,
    ]);
    const existingGrantIntent = pendingGrantIntentRef.current.get(grantIntentKey);
    let grantIdempotencyKey: string;
    let grantPayloadToSend: GrantPermissionPayload;
    if (existingGrantIntent) {
      grantIdempotencyKey = existingGrantIntent.key;
      grantPayloadToSend = existingGrantIntent.payload;
    } else {
      grantPayloadToSend = {
        targetType,
        targetId,
        granteeType: selectedPrincipal.type,
        granteeId: selectedPrincipal.id,
        role,
        ...(!expiryCheck.omitField ? { expiresAt: expiryCheck.iso } : {}),
        ...(existingDirect
          ? {
              expectedPermissionId: existingDirect.id,
              expectedVersion: existingDirect.version,
            }
          : { expectedVersion: 0 }),
      };
      grantIdempotencyKey = createIdempotencyKey();
      pendingGrantIntentRef.current.set(grantIntentKey, {
        key: grantIdempotencyKey,
        payload: grantPayloadToSend,
        granteeType: selectedPrincipal.type,
        granteeId: selectedPrincipal.id,
      });
    }
    const capturedGrantIntentKeys = snapshotGrantIntentKeysForGrantee(
      grantPayloadToSend.granteeType,
      grantPayloadToSend.granteeId
    );
    try {
      await executePermissionMutationWithConflictReload({
        action: 'grant',
        mutate: () =>
          grantPermission(grantPayloadToSend, { idempotencyKey: grantIdempotencyKey }),
        reload: (opts) =>
          reloadPermissionsDetailed({
            ...opts,
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
          }),
        isStillCurrent,
        onSuccess: async (result) => {
          clearSnapshottedGrantIntentKeys(capturedGrantIntentKeys);
          let replayNotice: string | null = null;
          if (isDeletedReplayResponse(result)) {
            replayNotice =
              'この共有操作はすでに実行済みでしたが、その後ほかの操作によって取り消されています。再度共有する場合は内容を確認して新しく実行してください。';
          } else if (
            isDivergedActiveReplayResponse(result, {
              role: grantPayloadToSend.role,
              expiresAtProvided: 'expiresAt' in grantPayloadToSend,
              expiresAt: grantPayloadToSend.expiresAt ?? null,
            })
          ) {
            replayNotice =
              'この共有操作はすでに実行済みで、現在の権限はその後ほかの操作によって変更されています。最新の権限一覧を確認してください。';
          }
          if (replayNotice !== null) {
            pushNotice(replayNotice, 'replay', 'grant');
            applyActiveNotices();
          }
          inviteDraftGenRef.current += 1;
          selectedPrincipalRef.current = null;
          setSelectedPrincipal(null);
          setQuery('');
          setCandidates([]);
          grantExpiresAtLocalRef.current = '';
          setGrantExpiresAtLocal('');
          setGrantExpiryError(null);
          await reloadPermissionsDetailed({
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
            keepConflictNotice: true,
          });
        },
        onNonRetryableError: () => {
          if (pendingGrantIntentRef.current.get(grantIntentKey)?.key === grantIdempotencyKey) {
            pendingGrantIntentRef.current.delete(grantIntentKey);
          }
        },
        onConflictDetected: (message) => {
          pushNotice(message, 'conflict', 'grant');
        },
        onConflictReloaded: () => {
          setError(null);
          applyActiveNotices();
        },
        onConflictReloadFailed: () => {
          applyActiveNotices();
        },
        onPolicyUnavailable: handlePolicyUnavailable,
        onAuthorityLost: handleAuthorityLost,
        onError: (message) => {
          setError(message);
        },
        fallbackError: '権限の付与に失敗しました',
      });
    } finally {
      if (grantTokenRef.current === grantToken) {
        grantTokenRef.current = null;
        if (isStillCurrent()) {
          setSubmitting(false);
        }
      }
    }
  }

  async function handleRevoke(entry: PermissionEntry) {
    const mutationScopeGen = capturedScopeGen;
    const mutationAuthGen = authGenRef.current;
    const mutationManageGen = manageGenRef.current;
    const isStillCurrent = () =>
      mountedRef.current &&
      authGenRef.current === mutationAuthGen &&
      manageGenRef.current === mutationManageGen &&
      scopeTrackerRef.current.isCurrent(mutationScopeGen);
    if (
      renderAuthGen !== authGenRef.current ||
      renderManageGen !== manageGenRef.current ||
      !isStillCurrent()
    ) {
      return;
    }
    if (entry.inherited || !canManage || accessRevoked || reloadFailed) return;
    if (revokingTokensRef.current.has(entry.id)) return;
    const revokeToken = Symbol(entry.id);
    revokingTokensRef.current.set(entry.id, revokeToken);
    setRevokingIds(new Set(revokingTokensRef.current.keys()));
    setError(null);
    pruneShownNotices();
    applyActiveNotices();
    const revokeSignature = JSON.stringify([entry.id, entry.version ?? null]);
    let revokeIdempotencyKey = pendingRevokeIntentRef.current.get(revokeSignature);
    if (!revokeIdempotencyKey) {
      revokeIdempotencyKey = createIdempotencyKey();
      pendingRevokeIntentRef.current.set(revokeSignature, revokeIdempotencyKey);
    }
    const revokeStartInviteDraftGen = inviteDraftGenRef.current;
    const capturedGrantIntentKeysForRevoke = snapshotGrantIntentKeysForGrantee(
      entry.granteeType,
      entry.granteeId
    );
    const capturedUpdateExpiryKeysForRevoke =
      snapshotUpdateExpiryIntentKeysForPermission(entry.id);
    try {
      await executePermissionMutationWithConflictReload({
        action: 'revoke',
        mutate: () =>
          revokePermission(entry.id, {
            expectedVersion: entry.version,
            idempotencyKey: revokeIdempotencyKey,
          }),
        reload: (opts) =>
          reloadPermissionsDetailed({
            ...opts,
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
          }),
        isStillCurrent,
        onSuccess: async () => {
          if (pendingRevokeIntentRef.current.get(revokeSignature) === revokeIdempotencyKey) {
            pendingRevokeIntentRef.current.delete(revokeSignature);
          }
          clearSnapshottedGrantIntentKeys(capturedGrantIntentKeysForRevoke);
          if (
            inviteDraftGenRef.current === revokeStartInviteDraftGen &&
            selectedPrincipalRef.current !== null &&
            selectedPrincipalRef.current.type === entry.granteeType &&
            selectedPrincipalRef.current.id === entry.granteeId
          ) {
            inviteDraftGenRef.current += 1;
            selectedPrincipalRef.current = null;
            setSelectedPrincipal(null);
            setQuery('');
            setCandidates([]);
            grantExpiresAtLocalRef.current = '';
            setGrantExpiresAtLocal('');
            setGrantExpiryError(null);
          }
          clearSnapshottedUpdateExpiryIntentKeys(capturedUpdateExpiryKeysForRevoke);
          await reloadPermissionsDetailed({
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
            keepConflictNotice: true,
          });
        },
        onNonRetryableError: () => {
          if (pendingRevokeIntentRef.current.get(revokeSignature) === revokeIdempotencyKey) {
            pendingRevokeIntentRef.current.delete(revokeSignature);
          }
        },
        onConflictDetected: (message) => {
          pushNotice(message, 'conflict', 'manage');
        },
        onConflictReloaded: () => {
          setError(null);
          applyActiveNotices();
        },
        onConflictReloadFailed: () => {
          applyActiveNotices();
        },
        onAuthorityLost: async () => {
          manageGenRef.current += 1;
          grantGenRef.current += 1;
          policyGenRef.current += 1;
          editSessionGenRef.current += 1;
          clearAllConflictNotices();
          grantTokenRef.current = null;
          revokingTokensRef.current.clear();
          updatingTokensRef.current.clear();
          pendingGrantIntentRef.current.clear();
          pendingRevokeIntentRef.current.clear();
          pendingUpdateExpiryIntentRef.current.clear();
          policyTokenRef.current = null;
          setSubmitting(false);
          setPolicySaving(false);
          setRevokingIds(new Set());
          setUpdatingIds(new Set());
          setEditingExpiryId(null);
          setEditingExpiryLocal('');
          setEditingExpiryError(null);
          setRequireReauthAfterAuthorityLoss(true);
          setPermissions([]);
          setCapabilities([]);
          setEffectiveBreakdown([]);
          setInvitePolicy(null);
          setGuestInvitations([]);
          setGuestPolicy(null);
          setCanInvite(false);
          setGrantableRoles([]);
          setServerEffectiveRole(null);
          resetInviteDraft(null);
          await reloadPermissionsDetailed({
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
            keepError: true,
          });
        },
        onError: (message) => {
          setError(message);
        },
        fallbackError: '権限の削除に失敗しました',
      });
    } finally {
      if (revokingTokensRef.current.get(entry.id) === revokeToken) {
        revokingTokensRef.current.delete(entry.id);
        if (isStillCurrent()) {
          setRevokingIds(new Set(revokingTokensRef.current.keys()));
        }
      }
    }
  }

  function beginEditExpiry(entry: PermissionEntry) {
    if (entry.inherited || !canManage || accessRevoked || reloadFailed) return;
    if (updatingTokensRef.current.size > 0) return;
    editSessionGenRef.current += 1;
    editingExpiryBaseRef.current = { id: entry.id, version: entry.version };
    setEditingExpiryId(entry.id);
    setEditingExpiryLocal(isoToLocalDateTimeInput(entry.expiresAt));
    setEditingExpiryError(null);
    setError(null);
  }

  function cancelEditExpiry() {
    editSessionGenRef.current += 1;
    editingExpiryBaseRef.current = null;
    setEditingExpiryId(null);
    setEditingExpiryLocal('');
    setEditingExpiryError(null);
  }

  async function handleUpdateExpiry(
    entry: PermissionEntry,
    nextLocalValue: string | null
  ): Promise<boolean> {
    const mutationScopeGen = capturedScopeGen;
    const mutationAuthGen = authGenRef.current;
    const mutationManageGen = manageGenRef.current;
    const capturedEditId = entry.id;
    const capturedEditGen = editSessionGenRef.current;
    const isStillCurrent = () =>
      mountedRef.current &&
      authGenRef.current === mutationAuthGen &&
      manageGenRef.current === mutationManageGen &&
      scopeTrackerRef.current.isCurrent(mutationScopeGen);
    if (
      renderAuthGen !== authGenRef.current ||
      renderManageGen !== manageGenRef.current ||
      !isStillCurrent()
    ) {
      return false;
    }
    if (entry.inherited || !canManage || accessRevoked || reloadFailed) {
      return false;
    }
    if (updatingTokensRef.current.has(entry.id)) {
      return false;
    }
    const activeBase = editingExpiryBaseRef.current;
    if (
      renderEditSessionGen !== editSessionGenRef.current ||
      renderEditingExpiryId !== entry.id ||
      editingExpiryIdRef.current !== entry.id ||
      activeBase === null ||
      activeBase.id !== entry.id ||
      activeBase.version !== entry.version
    ) {
      return false;
    }
    const expectedVersion = activeBase.version;
    const localStr = nextLocalValue ?? '';
    const check = validateShareExpiryInput({
      policyState: externalShareExpiryPolicyState,
      policy: externalShareExpiryPolicy,
      isExternal: isExternalPermission(entry),
      localValue: localStr,
      allowClearingExisting: true,
    });
    if (!check.ok) {
      setEditingExpiryError(check.message);
      setError(check.message);
      if (typeof document !== 'undefined') {
        document.getElementById(`permission-edit-expiry-input-${entry.id}`)?.focus();
      }
      return false;
    }
    const updateToken = Symbol(`expiry:${entry.id}`);
    updatingTokensRef.current.set(entry.id, updateToken);
    setUpdatingIds(new Set(updatingTokensRef.current.keys()));
    setEditingExpiryError(null);
    setError(null);
    pruneShownNotices();
    applyActiveNotices();
    const updateExpirySignature = JSON.stringify([
      entry.id,
      expectedVersion ?? null,
      check.iso,
    ]);
    const existingUpdateIntent =
      pendingUpdateExpiryIntentRef.current.get(updateExpirySignature);
    let updateExpiryIdempotencyKey: string;
    if (existingUpdateIntent) {
      updateExpiryIdempotencyKey = existingUpdateIntent.key;
    } else {
      updateExpiryIdempotencyKey = createIdempotencyKey();
      pendingUpdateExpiryIntentRef.current.set(updateExpirySignature, {
        permissionId: entry.id,
        key: updateExpiryIdempotencyKey,
      });
    }
    try {
      const outcome = await executePermissionMutationWithConflictReload({
        action: 'update_expiry',
        mutate: () =>
          updatePermission(
            entry.id,
            {
              expiresAt: check.iso,
              expectedVersion,
            },
            { idempotencyKey: updateExpiryIdempotencyKey }
          ),
        reload: (opts) =>
          reloadPermissionsDetailed({
            ...opts,
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
          }),
        isStillCurrent,
        onSuccess: async (result) => {
          if (
            pendingUpdateExpiryIntentRef.current.get(updateExpirySignature)?.key ===
            updateExpiryIdempotencyKey
          ) {
            pendingUpdateExpiryIntentRef.current.delete(updateExpirySignature);
          }
          let replayNotice: string | null = null;
          if (isDeletedReplayResponse(result)) {
            replayNotice =
              '有効期限の更新操作はすでに実行済みでしたが、その後この権限は取り消されています。最新の権限一覧を確認してください。';
          } else if (
            isDivergedActiveReplayResponse(result, {
              expiresAtProvided: true,
              expiresAt: check.iso,
            })
          ) {
            replayNotice =
              '有効期限の更新操作はすでに実行済みで、現在の有効期限はその後ほかの操作によって変更されています。最新の権限一覧を確認してください。';
          }
          if (replayNotice !== null) {
            pushNotice(replayNotice, 'replay', 'manage');
            applyActiveNotices();
          }
          if (
            editingExpiryIdRef.current === capturedEditId &&
            editSessionGenRef.current === capturedEditGen
          ) {
            editingExpiryBaseRef.current = null;
            setEditingExpiryId(null);
            setEditingExpiryLocal('');
            setEditingExpiryError(null);
          }
          await reloadPermissionsDetailed({
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
            keepConflictNotice: true,
          });
        },
        onNonRetryableError: () => {
          if (
            pendingUpdateExpiryIntentRef.current.get(updateExpirySignature)?.key ===
            updateExpiryIdempotencyKey
          ) {
            pendingUpdateExpiryIntentRef.current.delete(updateExpirySignature);
          }
        },
        onConflictDetected: (message) => {
          pushNotice(message, 'conflict', 'manage');
        },
        onConflictReloaded: () => {
          setError(null);
          applyActiveNotices();
        },
        onConflictReloadFailed: () => {
          applyActiveNotices();
        },
        onPolicyUnavailable: () => {
          loadReqIdRef.current += 1;
          setLoading(false);
          externalShareExpiryPolicyStateRef.current = 'unavailable';
          externalShareExpiryPolicyRef.current = null;
          setExternalShareExpiryPolicyState('unavailable');
          setExternalShareExpiryPolicy(null);
          setGrantExpiryError(null);
          editSessionGenRef.current += 1;
          editingExpiryBaseRef.current = null;
          setEditingExpiryId(null);
          setEditingExpiryLocal('');
          setEditingExpiryError(null);
        },
        onAuthorityLost: async () => {
          manageGenRef.current += 1;
          grantGenRef.current += 1;
          policyGenRef.current += 1;
          editSessionGenRef.current += 1;
          clearAllConflictNotices();
          grantTokenRef.current = null;
          revokingTokensRef.current.clear();
          updatingTokensRef.current.clear();
          pendingGrantIntentRef.current.clear();
          pendingRevokeIntentRef.current.clear();
          pendingUpdateExpiryIntentRef.current.clear();
          policyTokenRef.current = null;
          setSubmitting(false);
          setPolicySaving(false);
          setRevokingIds(new Set());
          setUpdatingIds(new Set());
          setEditingExpiryId(null);
          setEditingExpiryLocal('');
          setEditingExpiryError(null);
          setRequireReauthAfterAuthorityLoss(true);
          setPermissions([]);
          setCapabilities([]);
          setEffectiveBreakdown([]);
          setInvitePolicy(null);
          setGuestInvitations([]);
          setGuestPolicy(null);
          setCanInvite(false);
          setGrantableRoles([]);
          setServerEffectiveRole(null);
          resetInviteDraft(null);
          await reloadPermissionsDetailed({
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
            keepError: true,
          });
        },
        onError: (message) => {
          setEditingExpiryError(message);
          setError(message);
        },
        fallbackError: '有効期限の更新に失敗しました',
      });
      return outcome === 'succeeded';
    } finally {
      if (updatingTokensRef.current.get(entry.id) === updateToken) {
        updatingTokensRef.current.delete(entry.id);
        if (isStillCurrent()) {
          setUpdatingIds(new Set(updatingTokensRef.current.keys()));
        }
      }
    }
  }

  async function handleUpdateFolderInvitePolicy(
    nextPolicy: InvitePolicy | null
  ): Promise<boolean> {
    const mutationScopeGen = capturedScopeGen;
    const mutationAuthGen = authGenRef.current;
    const mutationPolicyGen = policyGenRef.current;
    const isPolicyStillCurrent = () =>
      mountedRef.current &&
      authGenRef.current === mutationAuthGen &&
      policyGenRef.current === mutationPolicyGen &&
      scopeTrackerRef.current.isCurrent(mutationScopeGen);
    if (
      !mountedRef.current ||
      renderAuthGen !== authGenRef.current ||
      renderPolicyGen !== policyGenRef.current ||
      !scopeTrackerRef.current.isCurrent(mutationScopeGen)
    ) {
      return false;
    }
    if (
      targetType !== 'folder' ||
      !invitePolicy?.canEditFolderPolicy ||
      policySaving ||
      policyTokenRef.current !== null ||
      accessRevoked ||
      reloadFailed
    ) {
      return false;
    }
    const policyToken = Symbol('policy');
    policyTokenRef.current = policyToken;
    setPolicySaving(true);
    setError(null);
    pruneShownNotices();
    applyActiveNotices();
    setPolicyNotice(null);
    try {
      await apiUpdateFolderInvitePolicy(targetId, nextPolicy);
      if (!isPolicyStillCurrent()) {
        return false;
      }
      await reloadPermissions({
        scopeGen: mutationScopeGen,
        authGen: mutationAuthGen,
      });
      if (!isPolicyStillCurrent()) {
        return false;
      }
      setPolicyNotice(
        nextPolicy === null
          ? 'フォルダの上書き設定を解除し、上位の招待ポリシーを継承します。'
          : `フォルダ招待ポリシーを「${INVITE_POLICY_LABEL[nextPolicy]}」に更新しました。`
      );
      return true;
    } catch (err) {
      if (!isPolicyStillCurrent()) {
        return false;
      }
      setError(
        formatPermissionError(err, 'フォルダ招待ポリシーの更新に失敗しました')
      );
      return false;
    } finally {
      if (policyTokenRef.current === policyToken) {
        policyTokenRef.current = null;
        if (isPolicyStillCurrent()) {
          setPolicySaving(false);
        }
      }
    }
  }

  return {
    permissions,
    capabilities,
    advancedRolesEnabled,
    externalShareExpiryPolicyState,
    externalShareExpiryPolicy,
    grantExpiresAtLocal,
    setGrantExpiresAtLocal: updateGrantExpiresAtLocal,
    grantExpiryError,
    setGrantExpiryError,
    editingExpiryId,
    editingExpiryLocal,
    setEditingExpiryLocal,
    editingExpiryError,
    setEditingExpiryError,
    updatingIds,
    beginEditExpiry,
    cancelEditExpiry,
    handleUpdateExpiry,
    permissionInheritanceMode:
      accessRevoked || requireReauthAfterAuthorityLoss
        ? null
        : permissionInheritanceMode,
    invitePolicy,
    grantableRoles,
    guestInvitations,
    guestPolicy,
    canInvite: effectiveCanInvite,
    canViewPermissions,
    reloadFailed,
    accessRevoked,
    requireReauthAfterAuthorityLoss,
    policySaving,
    policyNotice,
    setPolicyNotice,
    effectiveBreakdown,
    effectiveRole:
      accessRevoked || requireReauthAfterAuthorityLoss
        ? null
        : (serverEffectiveRole ?? effectiveRole),
    loading,
    error,
    conflictNotice,
    query,
    setQuery,
    candidates,
    setCandidates,
    searching,
    selectedPrincipal,
    setSelectedPrincipal: updateSelectedPrincipal,
    selectedPrincipalLock,
    role,
    setRole: updateRole,
    submitting,
    revokingIds,
    canManage,
    handleGrant,
    handleRevoke,
    handleUpdateFolderInvitePolicy,
    reloadPermissions,
  };
}
