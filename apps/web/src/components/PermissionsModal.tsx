'use client';

import { AlertTriangle, RefreshCw, Shield } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { ModalShell } from '@/components/ModalShell';
import { FolderInvitePolicyForm } from '@/components/permissions/FolderInvitePolicyForm';
import { GuestCollaborationSection } from '@/components/permissions/GuestCollaborationSection';
import { GuestSummaryCard } from '@/components/permissions/GuestSummaryCard';
import { InvitePolicyBanner } from '@/components/permissions/InvitePolicyBanner';
import { PermissionBreakdownSection } from '@/components/permissions/PermissionBreakdownSection';
import { PermissionGrantForm } from '@/components/permissions/PermissionGrantForm';
import { PermissionsList } from '@/components/permissions/PermissionsList';
import { ModalError } from '@/components/ui/ModalError';
import { ModalHeader } from '@/components/ui/ModalHeader';
import { ROLE_META, canAccess, roleGroupsForTarget } from '@/lib/capabilities';
import { guestRoleOptions } from '@/lib/guest-collaboration';
import { usePermissionsModal } from '@/lib/use-permissions-modal';
import type { Capability, InvitePolicy, ResourceRole } from '@/types/files';

export function PermissionsModal({
  targetType,
  targetId,
  targetName,
  effectiveRole,
  targetCapabilities,
  onClose,
}: {
  targetType: 'folder' | 'file';
  targetId: string;
  targetName: string;
  effectiveRole: ResourceRole;
  targetCapabilities?: Capability[];
  onClose: () => void;
}) {
  const {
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
    permissionInheritanceMode,
    invitePolicy,
    grantableRoles,
    guestInvitations,
    guestPolicy,
    canInvite,
    canViewPermissions: hookCanViewPermissions,
    reloadFailed,
    accessRevoked,
    requireReauthAfterAuthorityLoss,
    policySaving,
    policyNotice,
    setPolicyNotice,
    effectiveBreakdown,
    effectiveRole: currentEffectiveRole,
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
  } = usePermissionsModal({ targetType, targetId, effectiveRole });

  const effectiveCapabilities = targetCapabilities ?? capabilities;
  const canViewPermissions =
    !accessRevoked &&
    !requireReauthAfterAuthorityLoss &&
    hookCanViewPermissions &&
    canAccess(
      { capabilities: effectiveCapabilities, effectiveRole: currentEffectiveRole },
      'permission.view'
    );

  const guestSelected =
    selectedPrincipal?.type === 'user' && selectedPrincipal.userType === 'guest';
  const guestRoleCandidates = useMemo(
    () =>
      guestRoleOptions({
        targetType,
        advancedRolesEnabled,
        allowGuestElevatedRoles: guestPolicy?.allowGuestElevatedRoles ?? false,
        grantableRoles,
      }),
    [
      targetType,
      advancedRolesEnabled,
      guestPolicy?.allowGuestElevatedRoles,
      grantableRoles,
    ]
  );
  const guestAssignableRoles = useMemo(
    () =>
      guestRoleCandidates
        .filter((option) => option.enabled)
        .map((option) => option.role),
    [guestRoleCandidates]
  );

  const roleGroups = useMemo(() => {
    if (guestSelected) {
      return guestAssignableRoles.length > 0
        ? [
            {
              id: 'guest-allowed',
              label: '外部ゲストに付与できるロール',
              roles: guestAssignableRoles,
            },
          ]
        : [];
    }
    const grantable = new Set(grantableRoles);
    return roleGroupsForTarget(targetType, {
      advancedRolesEnabled,
    })
      .map((group) => ({
        ...group,
        roles: group.roles.filter(
          (candidate) =>
            grantable.has(candidate) &&
            (candidate !== 'owner' || currentEffectiveRole === 'owner')
        ),
      }))
      .filter((group) => group.roles.length > 0);
  }, [
    targetType,
    advancedRolesEnabled,
    currentEffectiveRole,
    grantableRoles,
    guestSelected,
    guestAssignableRoles,
  ]);

  // A guest principal must never keep a stale member-only role selection.
  useEffect(() => {
    if (!guestSelected) return;
    if (guestAssignableRoles.length === 0) return;
    if (!guestAssignableRoles.includes(role)) {
      setRole(guestAssignableRoles[0]!);
    }
  }, [guestSelected, guestAssignableRoles, role, setRole]);

  const assignableRoleIds = roleGroups.flatMap((group) => group.roles);
  // Keep the selected role legal when the advanced policy changes underneath us.
  const safeRole = assignableRoleIds.includes(role)
    ? role
    : assignableRoleIds[0] ?? 'viewer';

  const inheritedInviteFloor: InvitePolicy =
    invitePolicy?.inheritedFloor ??
    invitePolicy?.tenantPolicy ??
    'owners';
  const effectiveInvitePolicy = invitePolicy?.effectivePolicy ?? 'owners';
  const [folderPolicyChoice, setFolderPolicyChoice] = useState<
    InvitePolicy | null
  >(invitePolicy?.folderOwnPolicy ?? null);
  const [guestDetailUserId, setGuestDetailUserId] = useState<string | null>(
    null
  );

  const canEditFolderPolicy =
    targetType === 'folder' &&
    !reloadFailed &&
    !accessRevoked &&
    Boolean(invitePolicy?.canEditFolderPolicy);

  useEffect(() => {
    setFolderPolicyChoice(invitePolicy?.folderOwnPolicy ?? null);
  }, [
    invitePolicy?.folderOwnPolicy,
    canEditFolderPolicy,
    targetType,
    targetId,
  ]);

  useEffect(() => {
    setGuestDetailUserId(null);
  }, [targetType, targetId, accessRevoked]);

  const folderPolicyDirty =
    (invitePolicy?.folderOwnPolicy ?? null) !== folderPolicyChoice;

  return (
    <ModalShell
      label={`アクセス権限: ${targetName}`}
      onClose={onClose}
      className="w-full max-w-2xl overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl"
    >
      <ModalHeader
        icon={<Shield className="h-4 w-4 shrink-0 text-blue-600" />}
        title={`アクセス権限: ${targetName}`}
        subtitle={
          currentEffectiveRole
            ? `あなたの実効ロール: ${ROLE_META[currentEffectiveRole]?.label ?? currentEffectiveRole}`
            : '権限が確認できません'
        }
        onClose={onClose}
      />

      <div className="max-h-[75vh] space-y-5 overflow-y-auto p-5">
        {conflictNotice && (
          <div
            role="alert"
            aria-live="assertive"
            data-testid="permissions-conflict-notice"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
          >
            <span className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
              <span>{conflictNotice}</span>
            </span>
            <button
              type="button"
              data-testid="permissions-conflict-reload-button"
              disabled={loading}
              onClick={() => void reloadPermissions({ clearPendingConflict: true })}
              className="inline-flex h-7 items-center gap-1 rounded-md border border-amber-300 bg-white px-2.5 text-[0.6875rem] font-medium text-amber-900 transition hover:bg-amber-100 disabled:opacity-50"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              最新の権限を再読み込み
            </button>
          </div>
        )}

        {error && (
          <div className="space-y-2">
            <ModalError message={error} />
            <div className="flex justify-end">
              <button
                type="button"
                data-testid="permissions-error-reload-button"
                disabled={loading}
                onClick={() => void reloadPermissions({ clearPendingConflict: true })}
                className="inline-flex h-7 items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 text-[0.6875rem] font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-50"
              >
                <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
                最新の権限を再読み込み
              </button>
            </div>
          </div>
        )}

        {externalShareExpiryPolicyState === 'unavailable' &&
          !accessRevoked &&
          !requireReauthAfterAuthorityLoss && (
          <div
            role="alert"
            data-testid="permissions-policy-unavailable-banner"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-900"
          >
            <span className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
              <span>
                社外共有の期限方針を取得できないため、安全のため新規社外共有と期限編集を停止しています。最新の権限を再読み込みしてください。
              </span>
            </span>
            <button
              type="button"
              data-testid="permissions-policy-unavailable-reload-button"
              disabled={loading}
              onClick={() => void reloadPermissions({ clearPendingConflict: true })}
              className="inline-flex h-7 items-center gap-1 rounded-md border border-red-300 bg-white px-2.5 text-[0.6875rem] font-medium text-red-800 transition hover:bg-red-100 disabled:opacity-50"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              最新の権限を再読み込み
            </button>
          </div>
        )}

        {invitePolicy && (
          <InvitePolicyBanner
            targetType={targetType}
            targetId={targetId}
            invitePolicy={invitePolicy}
            effectiveInvitePolicy={effectiveInvitePolicy}
            canInvite={canInvite}
          />
        )}

        {permissionInheritanceMode !== null && (
          <div
            data-testid="permission-inheritance-mode"
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[0.6875rem] font-medium ${
              permissionInheritanceMode === 'waterfall'
                ? 'border-sky-200 bg-sky-50 text-sky-800'
                : 'border-slate-200 bg-slate-50 text-slate-700'
            }`}
          >
            <Shield className="h-3.5 w-3.5" />
            継承:{' '}
            {permissionInheritanceMode === 'waterfall'
              ? 'Waterfall (親優先)'
              : 'Additive (加算)'}
          </div>
        )}

        {canInvite &&
          permissionInheritanceMode === 'waterfall' &&
          selectedPrincipalLock && (
            <div
              role="alert"
              aria-live="assertive"
              data-testid="waterfall-inherited-notice"
              className="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-3 text-xs leading-relaxed text-amber-900"
            >
              親フォルダ「{selectedPrincipalLock.sourceName}」から権限継承中のため、この子フォルダで再付与・変更はできません。親フォルダで変更してください。
            </div>
          )}

        {!canViewPermissions ? (
          <div
            role="status"
            className="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-3 text-xs text-amber-800"
          >
            このリソースの権限一覧を表示する権限がありません。
          </div>
        ) : (
          <>
            {canInvite && (
              <PermissionGrantForm
                targetType={targetType}
                advancedRolesEnabled={advancedRolesEnabled}
                externalShareExpiryPolicyState={externalShareExpiryPolicyState}
                externalShareExpiryPolicy={externalShareExpiryPolicy}
                grantExpiresAtLocal={grantExpiresAtLocal}
                setGrantExpiresAtLocal={setGrantExpiresAtLocal}
                grantExpiryError={grantExpiryError}
                setGrantExpiryError={setGrantExpiryError}
                query={query}
                setQuery={setQuery}
                candidates={candidates}
                setCandidates={setCandidates}
                searching={searching}
                selectedPrincipal={selectedPrincipal}
                setSelectedPrincipal={setSelectedPrincipal}
                selectedPrincipalLock={selectedPrincipalLock}
                safeRole={safeRole}
                setRole={setRole}
                roleGroups={roleGroups}
                guestSelected={guestSelected}
                guestAssignableRoles={guestAssignableRoles}
                guestPolicy={guestPolicy}
                submitting={submitting}
                onSubmit={handleGrant}
              />
            )}

            <GuestCollaborationSection
              key={`${targetType}:${targetId}`}
              targetType={targetType}
              targetId={targetId}
              targetName={targetName}
              canInvite={canInvite}
              disabled={reloadFailed || accessRevoked}
              advancedRolesEnabled={advancedRolesEnabled}
              grantableRoles={grantableRoles}
              guestPolicy={guestPolicy}
              guestInvitations={guestInvitations}
              onReload={async () => {
                await reloadPermissions();
              }}
              onOpenGuestDetail={(userId) => {
                if (!reloadFailed && !accessRevoked) {
                  setGuestDetailUserId(userId);
                }
              }}
            />

            {targetType === 'folder' && invitePolicy?.canEditFolderPolicy && (
              <FolderInvitePolicyForm
                inheritedInviteFloor={inheritedInviteFloor}
                folderPolicyChoice={folderPolicyChoice}
                setFolderPolicyChoice={setFolderPolicyChoice}
                folderPolicyDirty={folderPolicyDirty}
                policySaving={policySaving}
                policyNotice={policyNotice}
                setPolicyNotice={setPolicyNotice}
                disabled={reloadFailed || accessRevoked}
                onSave={handleUpdateFolderInvitePolicy}
              />
            )}

            <PermissionBreakdownSection
              effectiveBreakdown={effectiveBreakdown}
              permissions={permissions}
              targetType={targetType}
            />

            <PermissionsList
              permissions={permissions}
              loading={loading}
              canManage={canManage}
              permissionInheritanceMode={permissionInheritanceMode ?? 'additive'}
              externalShareExpiryPolicyState={externalShareExpiryPolicyState}
              externalShareExpiryPolicy={externalShareExpiryPolicy}
              editingExpiryId={editingExpiryId}
              editingExpiryLocal={editingExpiryLocal}
              setEditingExpiryLocal={setEditingExpiryLocal}
              editingExpiryError={editingExpiryError}
              setEditingExpiryError={setEditingExpiryError}
              updatingIds={updatingIds}
              onBeginEditExpiry={beginEditExpiry}
              onCancelEditExpiry={cancelEditExpiry}
              onSaveExpiry={handleUpdateExpiry}
              revokingIds={revokingIds}
              onRevoke={handleRevoke}
              onOpenGuestDetail={(userId) => {
                if (!reloadFailed && !accessRevoked) {
                  setGuestDetailUserId(userId);
                }
              }}
            />

            {guestDetailUserId && !accessRevoked && canViewPermissions && (
              <GuestSummaryCard
                userId={guestDetailUserId}
                onClose={() => setGuestDetailUserId(null)}
              />
            )}
          </>
        )}
      </div>
    </ModalShell>
  );
}
