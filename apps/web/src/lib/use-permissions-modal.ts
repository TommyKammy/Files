'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ApiClientError,
  grantPermission,
  listPermissions,
  registerAuthPurgeHook,
  revokePermission,
  searchPrincipals,
  updateFolderInvitePolicy as apiUpdateFolderInvitePolicy,
  updatePermission,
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

export async function executePermissionMutationWithConflictReload<T>(input: {
  action: 'grant' | 'revoke' | 'update_expiry';
  mutate: () => Promise<T>;
  reload: (options?: {
    keepConflictNotice?: boolean;
  }) => Promise<boolean | 'reloaded' | 'superseded' | 'failed'>;
  isStillCurrent: () => boolean;
  onSuccess: () => Promise<void> | void;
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
    await input.mutate();
    if (!input.isStillCurrent()) return 'stale';
    await input.onSuccess();
    return 'succeeded';
  } catch (err) {
    if (!input.isStillCurrent()) return 'stale';
    if (isPermissionVersionConflictError(err)) {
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
      input.onError(formatPermissionError(err, input.fallbackError));
      await input.onAuthorityLost(err);
      return 'authority_lost';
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
  const manageGenRef = useRef(0);
  const policyGenRef = useRef(0);
  const prevGrantableRolesRef = useRef<ResourceRole[]>([]);
  const pendingConflictNoticeRef = useRef<string | null>(null);
  const grantTokenRef = useRef<symbol | null>(null);
  const revokingTokensRef = useRef<Map<string, symbol>>(new Map());
  const updatingTokensRef = useRef<Map<string, symbol>>(new Map());
  const editSessionGenRef = useRef(0);
  const editingExpiryIdRef = useRef<string | null>(null);
  editingExpiryIdRef.current = editingExpiryId;
  const editingExpiryBaseRef = useRef<{ id: string; version: number | undefined } | null>(null);
  const renderEditSessionGen = editSessionGenRef.current;
  const renderEditingExpiryId = editingExpiryId;
  const policyTokenRef = useRef<symbol | null>(null);
  const renderAuthGen = authGenRef.current;
  const renderGrantGen = grantGenRef.current;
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
      grantTokenRef.current = null;
      revokingTokensRef.current.clear();
      updatingTokensRef.current.clear();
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
      pendingConflictNoticeRef.current = null;
      grantTokenRef.current = null;
      revokingTokensRef.current.clear();
      updatingTokensRef.current.clear();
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
      setConflictNotice(null);
      setError('セッションが失効しました。再度サインインしてください。');
      setPermissions([]);
      setCapabilities([]);
      setInvitePolicy(null);
      setExternalShareExpiryPolicyState('unavailable');
      setExternalShareExpiryPolicy(null);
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

  function resetInviteDraft(roleForFileOwner?: ResourceRole | null) {
    setSelectedPrincipal(null);
    setQuery('');
    setCandidates([]);
    setSearching(false);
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
    keepError?: boolean;
    scopeGen?: number;
    authGen?: number;
  }): Promise<'reloaded' | 'superseded' | 'failed'> {
    const activeScopeGen = options?.scopeGen ?? capturedScopeGen;
    const activeAuthGen = options?.authGen ?? authGenRef.current;
    if (
      !mountedRef.current ||
      authGenRef.current !== activeAuthGen ||
      !scopeTrackerRef.current.isCurrent(activeScopeGen)
    ) {
      return 'superseded';
    }
    const reqId = loadReqIdRef.current + 1;
    loadReqIdRef.current = reqId;
    setLoading(true);
    if (!options?.keepError) {
      setError(null);
    }
    if (!options?.keepConflictNotice && pendingConflictNoticeRef.current === null) {
      setConflictNotice(null);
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
      setExternalShareExpiryPolicyState(resolvedExpiryPolicy.state);
      setExternalShareExpiryPolicy(resolvedExpiryPolicy.policy);
      if (resolvedExpiryPolicy.policy?.mode === 'disabled') {
        setGrantExpiresAtLocal('');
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
          pendingConflictNoticeRef.current =
            '編集していた権限は別の操作で削除されました。最新の権限一覧を確認してください。';
        } else if (liveEditing.version !== editingExpiryBaseRef.current.version) {
          editSessionGenRef.current += 1;
          editingExpiryBaseRef.current = null;
          setEditingExpiryId(null);
          setEditingExpiryLocal('');
          setEditingExpiryError(null);
          pendingConflictNoticeRef.current =
            '編集中の権限の有効期限が別の操作で更新されました。最新の期限を確認してから再度編集してください。';
        }
      }
      if (pendingConflictNoticeRef.current !== null) {
        setConflictNotice(pendingConflictNoticeRef.current);
        pendingConflictNoticeRef.current = null;
      }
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
      setConflictNotice(null);
      setError(formatPermissionError(err, '権限一覧の取得に失敗しました'));
      if (failureKind === 'access_revoked') {
        authGenRef.current += 1;
        grantGenRef.current += 1;
        manageGenRef.current += 1;
        policyGenRef.current += 1;
        prevGrantableRolesRef.current = [];
        pendingConflictNoticeRef.current = null;
        grantTokenRef.current = null;
        revokingTokensRef.current.clear();
        updatingTokensRef.current.clear();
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
    if (options?.clearPendingConflict) {
      pendingConflictNoticeRef.current = null;
    }
    const keepConflictNotice =
      options?.keepConflictNotice ?? pendingConflictNoticeRef.current !== null;
    return (
      (await reloadPermissionsDetailed({
        ...options,
        keepConflictNotice,
      })) === 'reloaded'
    );
  }

  useEffect(() => {
    const nextScopeGen = renderedTargetRef.current.scopeGen;
    loadReqIdRef.current += 1;
    grantGenRef.current += 1;
    manageGenRef.current += 1;
    policyGenRef.current += 1;
    prevGrantableRolesRef.current = [];
    pendingConflictNoticeRef.current = null;
    grantTokenRef.current = null;
    revokingTokensRef.current.clear();
    updatingTokensRef.current.clear();
    policyTokenRef.current = null;
    setRevokingIds(new Set());
    setUpdatingIds(new Set());
    setSubmitting(false);
    setPolicySaving(false);
    setPolicyNotice(null);
    setConflictNotice(null);
    setError(null);
    setReloadFailed(false);
    setAccessRevoked(false);
    setRequireReauthAfterAuthorityLoss(false);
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
    const expiryCheck = validateShareExpiryInput({
      policyState: externalShareExpiryPolicyState,
      policy: externalShareExpiryPolicy,
      isExternal: isExternalPrincipal(selectedPrincipal),
      localValue: grantExpiresAtLocal,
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
    setGrantExpiryError(null);
    const grantToken = Symbol('grant');
    grantTokenRef.current = grantToken;
    setSubmitting(true);
    setError(null);
    setConflictNotice(null);
    const handlePolicyUnavailable = () => {
      // Invalidate any in-flight GET so it cannot flip unavailable back to loaded (P2-03).
      loadReqIdRef.current += 1;
      setLoading(false);
      setExternalShareExpiryPolicyState('unavailable');
      setExternalShareExpiryPolicy(null);
      setGrantExpiresAtLocal('');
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
      grantTokenRef.current = null;
      revokingTokensRef.current.clear();
      updatingTokensRef.current.clear();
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
    try {
      await executePermissionMutationWithConflictReload({
        action: 'grant',
        mutate: () =>
          grantPermission({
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
          }),
        reload: (opts) =>
          reloadPermissionsDetailed({
            ...opts,
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
          }),
        isStillCurrent,
        onSuccess: async () => {
          setSelectedPrincipal(null);
          setQuery('');
          setCandidates([]);
          setGrantExpiresAtLocal('');
          setGrantExpiryError(null);
          await reloadPermissionsDetailed({
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
            keepConflictNotice: true,
          });
        },
        onConflictDetected: (message) => {
          pendingConflictNoticeRef.current = message;
        },
        onConflictReloaded: (message) => {
          pendingConflictNoticeRef.current = null;
          setError(null);
          setConflictNotice(message);
        },
        onConflictReloadFailed: () => {
          setConflictNotice(null);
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
    if (pendingConflictNoticeRef.current === null) {
      setConflictNotice(null);
    }
    try {
      await executePermissionMutationWithConflictReload({
        action: 'revoke',
        mutate: () =>
          revokePermission(entry.id, { expectedVersion: entry.version }),
        reload: (opts) =>
          reloadPermissionsDetailed({
            ...opts,
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
          }),
        isStillCurrent,
        onSuccess: async () => {
          await reloadPermissionsDetailed({
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
            keepConflictNotice: true,
          });
        },
        onConflictDetected: (message) => {
          pendingConflictNoticeRef.current = message;
        },
        onConflictReloaded: (message) => {
          pendingConflictNoticeRef.current = null;
          setError(null);
          setConflictNotice(message);
        },
        onConflictReloadFailed: () => {
          pendingConflictNoticeRef.current = null;
          setConflictNotice(null);
        },
        onAuthorityLost: async () => {
          manageGenRef.current += 1;
          grantGenRef.current += 1;
          policyGenRef.current += 1;
          editSessionGenRef.current += 1;
          grantTokenRef.current = null;
          revokingTokensRef.current.clear();
          updatingTokensRef.current.clear();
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
    if (pendingConflictNoticeRef.current === null) {
      setConflictNotice(null);
    }
    try {
      const outcome = await executePermissionMutationWithConflictReload({
        action: 'update_expiry',
        mutate: () =>
          updatePermission(entry.id, {
            expiresAt: check.iso,
            expectedVersion,
          }),
        reload: (opts) =>
          reloadPermissionsDetailed({
            ...opts,
            scopeGen: mutationScopeGen,
            authGen: mutationAuthGen,
          }),
        isStillCurrent,
        onSuccess: async () => {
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
        onConflictDetected: (message) => {
          pendingConflictNoticeRef.current = message;
        },
        onConflictReloaded: (message) => {
          pendingConflictNoticeRef.current = null;
          setError(null);
          setConflictNotice(message);
        },
        onConflictReloadFailed: () => {
          pendingConflictNoticeRef.current = null;
          setConflictNotice(null);
        },
        onPolicyUnavailable: () => {
          loadReqIdRef.current += 1;
          setLoading(false);
          setExternalShareExpiryPolicyState('unavailable');
          setExternalShareExpiryPolicy(null);
          setGrantExpiresAtLocal('');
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
          grantTokenRef.current = null;
          revokingTokensRef.current.clear();
          updatingTokensRef.current.clear();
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
    setConflictNotice(null);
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
    setGrantExpiresAtLocal,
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
    setSelectedPrincipal,
    selectedPrincipalLock,
    role,
    setRole,
    submitting,
    revokingIds,
    canManage,
    handleGrant,
    handleRevoke,
    handleUpdateFolderInvitePolicy,
    reloadPermissions,
  };
}
