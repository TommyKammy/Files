import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import type React from 'react';
import { ApiClientError } from '@/lib/files-api/core';
import {
  grantPermission,
  revokePermission,
  updatePermission,
} from '@/lib/files-api/sharing';
import {
  classifyPermissionReloadFailure,
  computePermissionModalGuards,
  createPermissionsScopeTracker,
  executePermissionMutationWithConflictReload,
  formatPermissionConflictReloadMessage,
  isPermissionVersionConflictError,
  syncPermissionsScopeOnRender,
} from '@/lib/use-permissions-modal';

test('grantPermission sends expectedVersion and revokePermission appends expectedVersion query param', async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string; body: string | null }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(input),
      method: init?.method ?? 'GET',
      body: typeof init?.body === 'string' ? init.body : null,
    });
    return new Response(JSON.stringify({ ok: true, version: 2 }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    await grantPermission({
      targetType: 'folder',
      targetId: 'fld-1',
      granteeType: 'user',
      granteeId: 'usr-1',
      role: 'editor',
      expectedPermissionId: 'perm-1',
      expectedVersion: 1,
    });
    await revokePermission('perm-1', { expectedVersion: 2 });
    await revokePermission('perm-2');
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(calls.length, 3);
  assert.equal(calls[0]!.method, 'POST');
  assert.equal(calls[0]!.url, '/api/permissions');
  assert.deepEqual(JSON.parse(calls[0]!.body ?? '{}'), {
    targetType: 'folder',
    targetId: 'fld-1',
    granteeType: 'user',
    granteeId: 'usr-1',
    role: 'editor',
    expectedPermissionId: 'perm-1',
    expectedVersion: 1,
  });
  assert.equal(calls[1]!.method, 'DELETE');
  assert.equal(calls[1]!.url, '/api/permissions/perm-1?expectedVersion=2');
  assert.equal(calls[2]!.method, 'DELETE');
  assert.equal(calls[2]!.url, '/api/permissions/perm-2');
});

test('updatePermission expiry conflict reloads permissions with dedicated update_expiry notice', async () => {
  const events: string[] = [];
  const outcome = await executePermissionMutationWithConflictReload({
    action: 'update_expiry',
    mutate: async () => {
      throw new ApiClientError(409, 'stale', 'VERSION_CONFLICT');
    },
    reload: async () => {
      events.push('reloaded');
      return 'reloaded';
    },
    isStillCurrent: () => true,
    onSuccess: () => {
      events.push('success');
    },
    onConflictReloaded: (msg) => {
      events.push(msg);
    },
    onConflictReloadFailed: () => {
      events.push('reload_failed');
    },
    onError: (msg) => {
      events.push(`error:${msg}`);
    },
    fallbackError: 'fallback',
  });
  assert.equal(outcome, 'conflict_reloaded');
  assert.equal(events[0], 'reloaded');
  assert.match(events[1] ?? '', /入力した有効期限を確認/);

  const originalFetch = globalThis.fetch;
  let capturedUrl = '';
  let capturedMethod = '';
  let capturedBody: unknown = null;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    capturedUrl = String(input);
    capturedMethod = init?.method ?? 'GET';
    capturedBody = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    return new Response(JSON.stringify({ ok: true, id: 'perm-9', version: 4 }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;
  try {
    await updatePermission('perm-9', {
      expiresAt: '2030-06-01T00:00:00.000Z',
      expectedVersion: 3,
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(capturedUrl, '/api/permissions/perm-9');
  assert.equal(capturedMethod, 'PATCH');
  assert.deepEqual(capturedBody, {
    expiresAt: '2030-06-01T00:00:00.000Z',
    expectedVersion: 3,
  });
});

test('executePermissionMutationWithConflictReload triggers onAuthorityLost on 403 and onPolicyUnavailable on 503', async () => {
  let authorityLostCalled = 0;
  const authOutcome = await executePermissionMutationWithConflictReload({
    action: 'update_expiry',
    mutate: async () => {
      throw new ApiClientError(403, 'manage required', 'MANAGE_PERMISSION_REQUIRED');
    },
    reload: async () => 'reloaded',
    isStillCurrent: () => true,
    onSuccess: () => {},
    onConflictReloaded: () => {},
    onConflictReloadFailed: () => {},
    onAuthorityLost: async () => {
      authorityLostCalled += 1;
    },
    onError: () => {},
    fallbackError: 'fallback',
  });
  assert.equal(authOutcome, 'authority_lost');
  assert.equal(authorityLostCalled, 1);

  let policyUnavailableCalled = 0;
  const policyOutcome = await executePermissionMutationWithConflictReload({
    action: 'grant',
    mutate: async () => {
      throw new ApiClientError(503, 'policy missing', 'EXTERNAL_SHARE_POLICY_UNAVAILABLE');
    },
    reload: async () => 'reloaded',
    isStillCurrent: () => true,
    onSuccess: () => {},
    onConflictReloaded: () => {},
    onConflictReloadFailed: () => {},
    onPolicyUnavailable: () => {
      policyUnavailableCalled += 1;
    },
    onError: () => {},
    fallbackError: 'fallback',
  });
  assert.equal(policyOutcome, 'policy_unavailable');
  assert.equal(policyUnavailableCalled, 1);
});

test('permission 409 VERSION_CONFLICT helpers classify errors and return Japanese reload guidance', () => {
  assert.equal(
    isPermissionVersionConflictError(
      new ApiClientError(409, 'conflict', 'VERSION_CONFLICT')
    ),
    true
  );
  assert.equal(
    isPermissionVersionConflictError(
      new ApiClientError(409, 'name conflict', 'NAME_CONFLICT')
    ),
    false
  );
  assert.equal(
    isPermissionVersionConflictError(
      new ApiClientError(403, 'forbidden', 'VERSION_CONFLICT')
    ),
    false
  );
  assert.equal(isPermissionVersionConflictError(new Error('network')), false);

  assert.match(formatPermissionConflictReloadMessage('grant', true), /再読み込みしました/);
  assert.match(formatPermissionConflictReloadMessage('grant', true), /付与・変更/);
  assert.match(formatPermissionConflictReloadMessage('revoke', true), /再読み込みしました/);
  assert.match(formatPermissionConflictReloadMessage('revoke', true), /削除/);
  assert.match(formatPermissionConflictReloadMessage('grant', false), /再読み込みしてから/);
  assert.match(formatPermissionConflictReloadMessage('revoke', false), /再読み込みしてから/);
});

test('PR #47 PR 2/2 R2: executePermissionMutationWithConflictReload reloads once without auto-retry and fences stale targets', async () => {
  let mutateCalls = 0;
  let reloadCalls = 0;
  let lastKeepFlag: boolean | undefined;
  let conflictMsg = '';
  let errorMsg = '';

  const outcome = await executePermissionMutationWithConflictReload({
    action: 'grant',
    mutate: async () => {
      mutateCalls += 1;
      throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
    },
    reload: async (opts) => {
      reloadCalls += 1;
      lastKeepFlag = opts?.keepConflictNotice;
      return true;
    },
    isStillCurrent: () => true,
    onSuccess: () => {
      throw new Error('must not succeed');
    },
    onConflictReloaded: (msg) => {
      conflictMsg = msg;
    },
    onConflictReloadFailed: () => {
      throw new Error('reload succeeded');
    },
    onError: (msg) => {
      errorMsg = msg;
    },
    fallbackError: 'fallback',
  });

  assert.equal(outcome, 'conflict_reloaded');
  assert.equal(mutateCalls, 1);
  assert.equal(reloadCalls, 1);
  assert.equal(lastKeepFlag, true);
  assert.match(conflictMsg, /再読み込みしました/);
  assert.equal(errorMsg, '');

  // P2 #4: target switch (A -> B -> A generation bump) drops stale conflict callback
  let current = true;
  let staleConflictCalled = false;
  let staleErrorCalled = false;
  const staleOutcome = await executePermissionMutationWithConflictReload({
    action: 'revoke',
    mutate: async () => {
      current = false;
      throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
    },
    reload: async () => true,
    isStillCurrent: () => current,
    onSuccess: () => {},
    onConflictReloaded: () => {
      staleConflictCalled = true;
    },
    onConflictReloadFailed: () => {
      staleConflictCalled = true;
    },
    onError: () => {
      staleErrorCalled = true;
    },
    fallbackError: 'fallback',
  });
  assert.equal(staleOutcome, 'stale');
  assert.equal(staleConflictCalled, false);
  assert.equal(staleErrorCalled, false);

  // P2 #5: 403/401/404 reload failure revokes all modal capabilities; transient 500 disables mutations
  assert.equal(
    classifyPermissionReloadFailure(new ApiClientError(403, 'denied')),
    'access_revoked'
  );
  assert.equal(
    classifyPermissionReloadFailure(new ApiClientError(401, 'expired')),
    'access_revoked'
  );
  assert.equal(
    classifyPermissionReloadFailure(new ApiClientError(404, 'missing')),
    'access_revoked'
  );
  assert.equal(
    classifyPermissionReloadFailure(new ApiClientError(500, 'temp')),
    'transient'
  );

  assert.deepEqual(
    computePermissionModalGuards({
      accessRevoked: true,
      reloadFailed: true,
      capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
      serverEffectiveRole: 'owner',
      rawCanInvite: true,
    }),
    { canManage: false, canInvite: false, canViewPermissions: false }
  );
  assert.deepEqual(
    computePermissionModalGuards({
      accessRevoked: false,
      reloadFailed: true,
      capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
      serverEffectiveRole: 'owner',
      rawCanInvite: true,
    }),
    { canManage: false, canInvite: false, canViewPermissions: true }
  );
  assert.deepEqual(
    computePermissionModalGuards({
      accessRevoked: false,
      requireReauthAfterAuthorityLoss: true,
      reloadFailed: true,
      capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
      serverEffectiveRole: 'owner',
      rawCanInvite: true,
    }),
    { canManage: false, canInvite: false, canViewPermissions: false }
  );

  // R2-04: Monotonic scope tracker rejects stale A closure after A -> B -> A
  const tracker = createPermissionsScopeTracker();
  const genA1 = tracker.currentGen();
  const genB = tracker.advance();
  const genA2 = tracker.advance();
  assert.ok(genB > genA1 && genA2 > genB);
  assert.equal(tracker.isCurrent(genA1), false);
  assert.equal(tracker.isCurrent(genB), false);
  assert.equal(tracker.isCurrent(genA2), true);

  // R4-02: Pre-flight stale check must NOT call mutate() or reload()
  let preflightMutateCalls = 0;
  let preflightReloadCalls = 0;
  let preflightCallbackCalled = false;
  const preflightOutcome = await executePermissionMutationWithConflictReload({
    action: 'grant',
    mutate: async () => {
      preflightMutateCalls += 1;
    },
    reload: async () => {
      preflightReloadCalls += 1;
      return true;
    },
    isStillCurrent: () => false,
    onSuccess: () => {
      preflightCallbackCalled = true;
    },
    onConflictReloaded: () => {
      preflightCallbackCalled = true;
    },
    onConflictReloadFailed: () => {
      preflightCallbackCalled = true;
    },
    onError: () => {
      preflightCallbackCalled = true;
    },
    fallbackError: 'fallback',
  });
  assert.equal(preflightOutcome, 'stale');
  assert.equal(preflightMutateCalls, 0);
  assert.equal(preflightReloadCalls, 0);
  assert.equal(preflightCallbackCalled, false);

  // R3-02: syncPermissionsScopeOnRender handles StrictMode double-mount and A -> B -> A without double-bumping
  const strictTracker = createPermissionsScopeTracker();
  const strictRef: {
    current: { targetType: 'folder' | 'file'; targetId: string; scopeGen: number };
  } = {
    current: { targetType: 'folder', targetId: 'A', scopeGen: strictTracker.currentGen() },
  };
  const strictMount1 = syncPermissionsScopeOnRender(strictTracker, strictRef, 'folder', 'A');
  assert.equal(strictMount1, 0);
  // StrictMode cleanup does NOT advance tracker; second effect mount keeps capturedScopeGen aligned
  assert.equal(strictTracker.isCurrent(strictMount1), true);
  const switchToB = syncPermissionsScopeOnRender(strictTracker, strictRef, 'folder', 'B');
  assert.equal(switchToB, 1);
  assert.equal(strictTracker.isCurrent(strictMount1), false);
  assert.equal(strictTracker.isCurrent(switchToB), true);
  const switchBackToA = syncPermissionsScopeOnRender(strictTracker, strictRef, 'folder', 'A');
  assert.equal(switchBackToA, 2);
  assert.equal(strictTracker.isCurrent(strictMount1), false);
  assert.equal(strictTracker.isCurrent(switchToB), false);
  assert.equal(strictTracker.isCurrent(switchBackToA), true);

  // R2-05 & R3-05 & R5-03: Confirm PermissionsModal, GuestCollaborationSection, and FolderInvitePolicyForm wire disabled & revocation guards
  const modalSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/PermissionsModal.tsx'),
    'utf8'
  );
  const guestSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/permissions/GuestCollaborationSection.tsx'),
    'utf8'
  );
  const policyFormSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/permissions/FolderInvitePolicyForm.tsx'),
    'utf8'
  );
  assert.match(modalSrc, /key=\{`\$\{targetType\}:\$\{targetId\}`\}/);
  assert.match(modalSrc, /disabled=\{reloadFailed \|\| accessRevoked\}/);
  assert.match(
    modalSrc,
    /<FolderInvitePolicyForm[\s\S]*?disabled=\{reloadFailed \|\| accessRevoked\}/
  );
  assert.match(modalSrc, /guestDetailUserId && !accessRevoked && canViewPermissions/);
  assert.match(modalSrc, /if \(!reloadFailed && !accessRevoked\)/);
  assert.match(guestSrc, /if \(disabled\) return;/);
  assert.match(guestSrc, /guest-invitation-detail-\$\{invitation\.id\}[\s\S]{0,120}disabled=\{disabled\}/);
  assert.match(policyFormSrc, /disabled = false/);
  assert.match(policyFormSrc, /if \(disabled \|\| !folderPolicyDirty \|\| policySaving\) return;/);
  assert.match(policyFormSrc, /<fieldset disabled=\{disabled \|\| policySaving\}/);
  assert.match(policyFormSrc, /disabled=\{disabled \|\| !folderPolicyDirty \|\| policySaving\}/);
});

test('R4-02: real usePermissionsModal handlers reject stale A->B->A closures and unmounted calls with 0 API calls', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const reactRuntime = createMockReact();
  let grantCalls = 0;
  let revokeCalls = 0;
  let updatePolicyCalls = 0;

  const entryA = {
    id: 'perm-A-1',
    targetType: 'folder' as const,
    targetId: 'fld-A',
    granteeType: 'user' as const,
    granteeId: 'usr-editor',
    granteeName: 'Editor User',
    granteeEmail: 'editor@example.com',
    role: 'editor' as const,
    inherited: false,
    sourceName: 'Folder A',
    grantedBy: 'usr-owner',
    version: 1,
    createdAt: '2026-12-28T00:00:00.000Z',
  };

  await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
    {
      react: reactRuntime.react,
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        listPermissions: async (targetType: 'folder' | 'file', targetId: string) => ({
          targetType,
          targetId,
          effectiveRole: 'owner',
          capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
          advancedRolesEnabled: false,
          permissionInheritanceMode: 'additive',
          invitePolicy: {
            tenantPolicy: 'editors',
            inheritedFloor: 'editors',
            folderOwnPolicy: null,
            effectivePolicy: 'editors',
            canEditFolderPolicy: true,
          },
          grantableRoles: ['viewer', 'editor', 'owner'],
          guestInvitations: [],
          guestPolicy: null,
          permissions: targetId === 'fld-A' ? [entryA] : [],
          effectiveBreakdown: [],
        }),
        grantPermission: async () => {
          grantCalls += 1;
          return { ok: true };
        },
        revokePermission: async () => {
          revokeCalls += 1;
          return { ok: true };
        },
        updateFolderInvitePolicy: async () => {
          updatePolicyCalls += 1;
          return { ok: true };
        },
        searchPrincipals: async () => ({ principals: [] }),
      },
    },
    path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
    async (mod) => {
      const harness = mountHook(
        (props: { targetType: 'folder' | 'file'; targetId: string }) =>
          mod.usePermissionsModal({
            targetType: props.targetType,
            targetId: props.targetId,
            effectiveRole: 'owner',
          }),
        { targetType: 'folder', targetId: 'fld-A' },
        reactRuntime
      );
      await harness.flush();
      assert.equal(harness.current.canManage, true);
      assert.equal(harness.current.canInvite, true);

      harness.current.setSelectedPrincipal({
        type: 'user',
        id: 'usr-new',
        name: 'New User',
        email: 'new@example.com',
      });
      await harness.flush();

      // Capture stale A handlers before switching A -> B -> A
      const staleGrant = harness.current.handleGrant;
      const staleRevoke = harness.current.handleRevoke;
      const staleUpdatePolicy = harness.current.handleUpdateFolderInvitePolicy;

      harness.render({ targetType: 'folder', targetId: 'fld-B' });
      await harness.flush();
      harness.render({ targetType: 'folder', targetId: 'fld-A' });
      await harness.flush();

      const fakeSubmitEvent = { preventDefault: () => {} } as unknown as React.FormEvent;
      await staleGrant(fakeSubmitEvent);
      await staleRevoke(entryA);
      const stalePolicyResult = await staleUpdatePolicy('owners');
      await harness.flush();

      assert.equal(stalePolicyResult, false);
      assert.equal(grantCalls, 0);
      assert.equal(revokeCalls, 0);
      assert.equal(updatePolicyCalls, 0);
      assert.equal(harness.current.submitting, false);
      assert.equal(harness.current.policySaving, false);

      // Capture fresh A2 handlers, unmount, and invoke all 3 -> must also perform 0 API calls
      harness.current.setSelectedPrincipal({
        type: 'user',
        id: 'usr-new',
        name: 'New User',
        email: 'new@example.com',
      });
      await harness.flush();
      const freshGrant = harness.current.handleGrant;
      const freshRevoke = harness.current.handleRevoke;
      const freshUpdatePolicy = harness.current.handleUpdateFolderInvitePolicy;

      harness.unmount();

      await freshGrant(fakeSubmitEvent);
      await freshRevoke(entryA);
      const unmountedPolicyResult = await freshUpdatePolicy('owners');

      assert.equal(unmountedPolicyResult, false);
      assert.equal(grantCalls, 0);
      assert.equal(revokeCalls, 0);
      assert.equal(updatePolicyCalls, 0);
    }
  );
});

test('R7-08/09/10: permission revoke serializes per-row, auth purge/unmount block reload, and 400 EXPECTED_VERSION_REQUIRED triggers conflict reload', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );

  // R7-10: 400 EXPECTED_VERSION_REQUIRED is classified as version conflict
  assert.equal(
    isPermissionVersionConflictError(
      new ApiClientError(400, 'expectedVersion required', 'EXPECTED_VERSION_REQUIRED')
    ),
    true
  );

  const reactRuntime = createMockReact();
  let purgeCallback: (() => void) | null = null;
  let listCalls = 0;
  let revokeCalls = 0;
  let rejectRevoke!: (err: unknown) => void;

  const entryA = {
    id: 'perm-r7-1',
    targetType: 'folder' as const,
    targetId: 'fld-R7',
    granteeType: 'user' as const,
    granteeId: 'usr-editor',
    granteeName: 'Editor User',
    granteeEmail: 'editor@example.com',
    role: 'editor' as const,
    inherited: false,
    sourceName: 'Folder R7',
    grantedBy: 'usr-owner',
    version: 1,
    createdAt: '2026-12-28T00:00:00.000Z',
  };

  await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
    {
      react: reactRuntime.react,
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: (cb: () => void) => {
          purgeCallback = cb;
          return () => {
            if (purgeCallback === cb) purgeCallback = null;
          };
        },
        listPermissions: async () => {
          listCalls += 1;
          return {
            targetType: 'folder',
            targetId: 'fld-R7',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            permissionInheritanceMode: 'additive',
            invitePolicy: null,
            grantableRoles: ['viewer', 'editor', 'owner'],
            guestInvitations: [],
            guestPolicy: null,
            permissions: [entryA],
            effectiveBreakdown: [],
          };
        },
        grantPermission: async () => ({ ok: true }),
        revokePermission: () => {
          revokeCalls += 1;
          return new Promise<never>((_res, rej) => {
            rejectRevoke = rej;
          });
        },
        updateFolderInvitePolicy: async () => ({ ok: true }),
        searchPrincipals: async () => ({ principals: [] }),
      },
    },
    path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
    async (mod) => {
      const harness = mountHook(
        () =>
          mod.usePermissionsModal({
            targetType: 'folder',
            targetId: 'fld-R7',
            effectiveRole: 'owner',
          }),
        undefined,
        reactRuntime
      );
      await harness.flush();
      const initialListCalls = listCalls;

      // R7-08: Double-clicking revoke on same entry starts only 1 DELETE
      const p1 = harness.current.handleRevoke(entryA);
      const p2 = harness.current.handleRevoke(entryA);
      await harness.flush();
      assert.equal(revokeCalls, 1);
      assert.equal(harness.current.revokingIds.has(entryA.id), true);

      // R7-09: Auth purge while revoke is pending -> 409 rejects -> 0 reloads and conflictNotice stays null
      assert.ok(purgeCallback !== null);
      purgeCallback();
      await harness.flush();
      rejectRevoke(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
      await Promise.all([p1, p2]);
      await harness.flush();
      assert.equal(listCalls, initialListCalls);
      assert.equal(harness.current.conflictNotice, null);
      assert.equal(harness.current.accessRevoked, true);

      // R7-09: reloadPermissions after unmount triggers 0 GET calls
      const staleReload = harness.current.reloadPermissions;
      harness.unmount();
      const reloaded = await staleReload();
      assert.equal(reloaded, false);
      assert.equal(listCalls, initialListCalls);
    }
  );

  // Confirm PermissionsModal wires revokingIds into PermissionsList
  const modalSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/PermissionsModal.tsx'),
    'utf8'
  );
  const listSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/permissions/PermissionsList.tsx'),
    'utf8'
  );
  assert.match(modalSrc, /revokingIds=\{revokingIds\}/);
  assert.match(listSrc, /disabled=\{Boolean\(revokingIds\?\.has\(perm\.id\)\)\}/);
});

test('R8-04/07/08: StrictMode remount stays healthy, revoke lock is tokenized across A->B->A, and concurrent reload preserves conflict notice', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );

  const makeEntry = (id: string, targetId: string) => ({
    id,
    targetType: 'folder' as const,
    targetId,
    granteeType: 'user' as const,
    granteeId: `usr-${id}`,
    granteeName: `User ${id}`,
    granteeEmail: `${id}@example.com`,
    role: 'editor' as const,
    inherited: false,
    sourceName: targetId,
    grantedBy: 'usr-owner',
    version: 1,
    createdAt: '2026-12-28T00:00:00.000Z',
  });

  // R8-04: StrictMode effect setup -> cleanup -> setup keeps hook functional
  {
    const reactRuntime = createMockReact();
    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async (_t: string, id: string) => ({
            targetType: 'folder',
            targetId: id,
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            permissionInheritanceMode: 'additive',
            invitePolicy: null,
            grantableRoles: ['viewer', 'editor', 'owner'],
            guestInvitations: [],
            guestPolicy: null,
            permissions: [makeEntry('p-strict', id)],
            effectiveBreakdown: [],
          }),
          grantPermission: async () => ({ ok: true }),
          revokePermission: async () => ({ ok: true }),
          updateFolderInvitePolicy: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-strict',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        harness.remountEffects();
        await harness.flush();
        assert.equal(harness.current.loading, false);
        assert.equal(harness.current.permissions.length, 1);
        assert.equal(await harness.current.reloadPermissions(), true);
        harness.unmount();
      }
    );
  }

  // R8-07: Tokenized revoke lock prevents old A1 finally from unlocking new A2 revoke
  {
    const reactRuntime = createMockReact();
    let deleteCalls = 0;
    const resolvers: Array<() => void> = [];
    const entryA = makeEntry('perm-shared', 'fld-A');

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async (_t: string, id: string) => ({
            targetType: 'folder',
            targetId: id,
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            permissionInheritanceMode: 'additive',
            invitePolicy: null,
            grantableRoles: ['viewer', 'editor', 'owner'],
            guestInvitations: [],
            guestPolicy: null,
            permissions: id === 'fld-A' ? [entryA] : [],
            effectiveBreakdown: [],
          }),
          grantPermission: async () => ({ ok: true }),
          revokePermission: () => {
            deleteCalls += 1;
            return new Promise<{ ok: true }>((res) => {
              resolvers.push(() => res({ ok: true }));
            });
          },
          updateFolderInvitePolicy: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          (props: { targetId: string }) =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: props.targetId,
              effectiveRole: 'owner',
            }),
          { targetId: 'fld-A' },
          reactRuntime
        );
        await harness.flush();
        const pOld = harness.current.handleRevoke(entryA);
        await harness.flush();
        assert.equal(deleteCalls, 1);

        harness.render({ targetId: 'fld-B' });
        await harness.flush();
        harness.render({ targetId: 'fld-A' });
        await harness.flush();

        const pNew = harness.current.handleRevoke(entryA);
        await harness.flush();
        assert.equal(deleteCalls, 2);

        // Old A1 completes -> MUST NOT unlock A2
        resolvers[0]!();
        await pOld;
        await harness.flush();
        assert.equal(harness.current.revokingIds.has(entryA.id), true);

        const pDup = harness.current.handleRevoke(entryA);
        await pDup;
        assert.equal(deleteCalls, 2);

        resolvers[1]!();
        await pNew;
        harness.unmount();
      }
    );
  }

  // R8-08: Concurrent revoke 409 + 200 preserves conflictNotice when 200's reload supersedes 409's reload
  {
    const reactRuntime = createMockReact();
    const listResolvers: Array<() => void> = [];
    let listCallCount = 0;
    const perm1 = makeEntry('perm-1', 'fld-R8');
    const perm2 = makeEntry('perm-2', 'fld-R8');
    let rejectPerm1!: (err: unknown) => void;
    let resolvePerm2!: () => void;

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: () => {
            listCallCount += 1;
            const callIdx = listCallCount;
            const payload = {
              targetType: 'folder',
              targetId: 'fld-R8',
              effectiveRole: 'owner',
              capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
              advancedRolesEnabled: false,
              permissionInheritanceMode: 'additive',
              invitePolicy: null,
              grantableRoles: ['viewer', 'editor', 'owner'],
              guestInvitations: [],
              guestPolicy: null,
              permissions: [perm1, perm2],
              effectiveBreakdown: [],
            };
            if (callIdx === 1) {
              return Promise.resolve(payload);
            }
            return new Promise((res) => {
              listResolvers.push(() => res(payload));
            });
          },
          grantPermission: async () => ({ ok: true }),
          revokePermission: (id: string) => {
            if (id === 'perm-1') {
              return new Promise<never>((_res, rej) => {
                rejectPerm1 = rej;
              });
            }
            return new Promise<{ ok: true }>((res) => {
              resolvePerm2 = () => res({ ok: true });
            });
          },
          updateFolderInvitePolicy: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-R8',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await harness.flush();

        const p1 = harness.current.handleRevoke(perm1);
        const p2 = harness.current.handleRevoke(perm2);
        await harness.flush();

        rejectPerm1(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
        await harness.flush();
        resolvePerm2();
        await harness.flush();

        // Both reloads resolve (perm2 supersedes perm1)
        for (const resolveList of listResolvers) {
          resolveList();
        }
        await Promise.all([p1, p2]);
        await harness.flush();

        assert.equal(harness.current.error, null);
        assert.match(harness.current.conflictNotice ?? '', /再読み込み/);
        harness.unmount();
      }
    );
  }

  // R9-05: Invite policy update reload superseding a 409 revoke reload preserves pendingConflictNotice
  {
    const reactRuntime = createMockReact();
    const listResolvers: Array<() => void> = [];
    let listCallCount = 0;
    let resolvePolicy!: () => void;
    let rejectRevoke!: (err: unknown) => void;
    const perm1 = makeEntry('perm-r9', 'fld-R9');

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: () => {
            listCallCount += 1;
            const callIdx = listCallCount;
            const payload = {
              targetType: 'folder',
              targetId: 'fld-R9',
              effectiveRole: 'owner',
              capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
              advancedRolesEnabled: false,
              permissionInheritanceMode: 'additive',
              invitePolicy: {
                tenantPolicy: 'editors',
                inheritedFloor: 'editors',
                folderOwnPolicy: null,
                effectivePolicy: 'editors',
                canEditFolderPolicy: true,
              },
              grantableRoles: ['viewer', 'editor', 'owner'],
              guestInvitations: [],
              guestPolicy: null,
              permissions: [perm1],
              effectiveBreakdown: [],
            };
            if (callIdx === 1) {
              return Promise.resolve(payload);
            }
            return new Promise((res) => {
              listResolvers.push(() => res(payload));
            });
          },
          grantPermission: async () => ({ ok: true }),
          revokePermission: () =>
            new Promise<never>((_res, rej) => {
              rejectRevoke = rej;
            }),
          updateFolderInvitePolicy: () =>
            new Promise<{ ok: true }>((res) => {
              resolvePolicy = () => res({ ok: true });
            }),
          searchPrincipals: async () => ({ principals: [] }),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-R9',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await harness.flush();

        const policyPromise = harness.current.handleUpdateFolderInvitePolicy('owners');
        const revokePromise = harness.current.handleRevoke(perm1);
        await harness.flush();

        rejectRevoke(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
        await harness.flush();
        resolvePolicy();
        await harness.flush();

        for (const resolveList of listResolvers) {
          resolveList();
        }
        await Promise.all([policyPromise, revokePromise]);
        await harness.flush();

        assert.equal(harness.current.error, null);
        assert.match(harness.current.conflictNotice ?? '', /再読み込み/);
        harness.unmount();
      }
    );
  }

  // R12-03: 409 -> reload returns canInvite=false -> later reload recovers canInvite=true => old draft MUST NOT resurrect
  {
    const prevWindowDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'window');
    Object.defineProperty(globalThis, 'window', {
      configurable: true,
      writable: true,
      value: {
        setTimeout: globalThis.setTimeout.bind(globalThis),
        clearTimeout: globalThis.clearTimeout.bind(globalThis),
      },
    });
    try {
      const reactRuntime = createMockReact();
      let listCallCount = 0;
      const ownerPayload = {
        targetType: 'folder',
        targetId: 'fld-R12',
        effectiveRole: 'owner',
        capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
        advancedRolesEnabled: false,
        permissionInheritanceMode: 'additive',
        invitePolicy: null,
        grantableRoles: ['viewer', 'editor', 'owner'],
        guestInvitations: [],
        guestPolicy: null,
        permissions: [],
        effectiveBreakdown: [],
        canInvite: true,
      };
      const downgradedPayload = {
        ...ownerPayload,
        effectiveRole: 'viewer',
        capabilities: ['permission.view'],
        grantableRoles: [],
        canInvite: false,
      };
      const principalA = {
        type: 'user' as const,
        id: 'u-A',
        name: 'Alice',
        email: 'alice@example.com',
      };

      await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
        {
          react: reactRuntime.react,
          '@/lib/files-api': {
            ApiClientError,
            registerAuthPurgeHook: () => () => undefined,
            listPermissions: async () => {
              listCallCount += 1;
              // 1: initial owner, 2: post-409 downgraded, 3: recovered owner
              return listCallCount === 2 ? downgradedPayload : ownerPayload;
            },
            grantPermission: async () => {
              throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
            },
            revokePermission: async () => ({ ok: true }),
            updateFolderInvitePolicy: async () => ({ ok: true }),
            searchPrincipals: async () => ({ principals: [principalA] }),
          },
        },
        path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
        async (mod) => {
          const harness = mountHook(
            () =>
              mod.usePermissionsModal({
                targetType: 'folder',
                targetId: 'fld-R12',
                effectiveRole: 'owner',
              }),
            undefined,
            reactRuntime
          );
          await harness.flush();

          harness.current.setSelectedPrincipal(principalA);
          harness.current.setQuery('alice');
          harness.current.setCandidates([principalA]);
          harness.current.setRole('editor');
          harness.render(undefined);
          assert.equal(harness.current.selectedPrincipal?.id, 'u-A');
          assert.equal(harness.current.role, 'editor');

          await harness.current.handleGrant({
            preventDefault: () => undefined,
          } as unknown as React.FormEvent);
          await harness.flush();

          assert.equal(harness.current.canInvite, false);
          assert.equal(harness.current.selectedPrincipal, null);
          assert.equal(harness.current.query, '');
          assert.equal(harness.current.candidates.length, 0);
          assert.equal(harness.current.role, 'viewer');

          // Recover canInvite=true via explicit reload -> old draft stays cleared
          assert.equal(
            await harness.current.reloadPermissions({ clearPendingConflict: true }),
            true
          );
          await harness.flush();
          assert.equal(harness.current.canInvite, true);
          assert.equal(harness.current.selectedPrincipal, null);
          assert.equal(harness.current.query, '');
          assert.equal(harness.current.candidates.length, 0);
          assert.equal(harness.current.role, 'viewer');
          harness.unmount();
        }
      );

      // R12-03 control: 409 where reload keeps canInvite=true preserves the grant draft
      {
        const reactRuntime2 = createMockReact();
        const ownerPayloadKeep = {
          ...ownerPayload,
          targetId: 'fld-R12-keep',
        };

        await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
          {
            react: reactRuntime2.react,
            '@/lib/files-api': {
              ApiClientError,
              registerAuthPurgeHook: () => () => undefined,
              listPermissions: async () => ownerPayloadKeep,
              grantPermission: async () => {
                throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
              },
              revokePermission: async () => ({ ok: true }),
              updateFolderInvitePolicy: async () => ({ ok: true }),
              searchPrincipals: async () => ({ principals: [principalA] }),
            },
          },
          path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
          async (mod) => {
            const harness = mountHook(
              () =>
                mod.usePermissionsModal({
                  targetType: 'folder',
                  targetId: 'fld-R12-keep',
                  effectiveRole: 'owner',
                }),
              undefined,
              reactRuntime2
            );
            await harness.flush();

            harness.current.setSelectedPrincipal(principalA);
            harness.current.setQuery('alice');
            harness.current.setCandidates([principalA]);
            harness.current.setRole('editor');
            harness.render(undefined);

            await harness.current.handleGrant({
              preventDefault: () => undefined,
            } as unknown as React.FormEvent);
            await harness.flush();

            assert.equal(harness.current.canInvite, true);
            assert.equal(harness.current.selectedPrincipal?.id, 'u-A');
            assert.equal(harness.current.query, 'alice');
            assert.equal(harness.current.role, 'editor');
            harness.unmount();
          }
        );
      }
    } finally {
      if (prevWindowDescriptor) {
        Object.defineProperty(globalThis, 'window', prevWindowDescriptor);
      } else {
        delete (globalThis as { window?: unknown }).window;
      }
    }
  }

  // R13-04: 403 access_revoked resets role to 'viewer' so old 'owner' role does NOT resurrect on recovery
  {
    const prevWindowDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'window');
    Object.defineProperty(globalThis, 'window', {
      configurable: true,
      writable: true,
      value: {
        setTimeout: globalThis.setTimeout.bind(globalThis),
        clearTimeout: globalThis.clearTimeout.bind(globalThis),
      },
    });
    try {
      const reactRuntime = createMockReact();
      let listCallCount = 0;
      const ownerPayload = {
        targetType: 'folder',
        targetId: 'fld-R13-403',
        effectiveRole: 'owner',
        capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
        advancedRolesEnabled: false,
        permissionInheritanceMode: 'additive',
        invitePolicy: null,
        grantableRoles: ['viewer', 'editor', 'owner'],
        guestInvitations: [],
        guestPolicy: null,
        permissions: [],
        effectiveBreakdown: [],
        canInvite: true,
      };
      const principalA = {
        type: 'user' as const,
        id: 'u-A',
        name: 'Alice',
        email: 'alice@example.com',
      };

      await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
        {
          react: reactRuntime.react,
          '@/lib/files-api': {
            ApiClientError,
            registerAuthPurgeHook: () => () => undefined,
            listPermissions: async () => {
              listCallCount += 1;
              if (listCallCount === 2) {
                throw new ApiClientError(403, 'forbidden', 'FORBIDDEN');
              }
              return ownerPayload;
            },
            grantPermission: async () => {
              throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
            },
            revokePermission: async () => ({ ok: true }),
            updateFolderInvitePolicy: async () => ({ ok: true }),
            searchPrincipals: async () => ({ principals: [principalA] }),
          },
        },
        path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
        async (mod) => {
          const harness = mountHook(
            () =>
              mod.usePermissionsModal({
                targetType: 'folder',
                targetId: 'fld-R13-403',
                effectiveRole: 'owner',
              }),
            undefined,
            reactRuntime
          );
          await harness.flush();

          harness.current.setSelectedPrincipal(principalA);
          harness.current.setQuery('alice');
          harness.current.setCandidates([principalA]);
          harness.current.setRole('owner');
          harness.render(undefined);
          assert.equal(harness.current.role, 'owner');

          await harness.current.handleGrant({
            preventDefault: () => undefined,
          } as unknown as React.FormEvent);
          await harness.flush();

          assert.equal(harness.current.accessRevoked, true);
          assert.equal(harness.current.canInvite, false);
          assert.equal(harness.current.selectedPrincipal, null);
          assert.equal(harness.current.query, '');
          assert.equal(harness.current.candidates.length, 0);
          assert.equal(harness.current.role, 'viewer');

          // Recover owner access -> old 'owner' role must NOT resurrect
          assert.equal(
            await harness.current.reloadPermissions({ clearPendingConflict: true }),
            true
          );
          await harness.flush();
          assert.equal(harness.current.accessRevoked, false);
          assert.equal(harness.current.canInvite, true);
          assert.equal(harness.current.selectedPrincipal, null);
          assert.equal(harness.current.role, 'viewer');
          harness.unmount();
        }
      );
    } finally {
      if (prevWindowDescriptor) {
        Object.defineProperty(globalThis, 'window', prevWindowDescriptor);
      } else {
        delete (globalThis as { window?: unknown }).window;
      }
    }
  }

  // R14-05: Synchronous double-invocation of handleGrant sends only 1 POST, and A->B->A keeps new lock intact
  {
    const prevWindowDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'window');
    Object.defineProperty(globalThis, 'window', {
      configurable: true,
      writable: true,
      value: {
        setTimeout: globalThis.setTimeout.bind(globalThis),
        clearTimeout: globalThis.clearTimeout.bind(globalThis),
      },
    });
    try {
      const reactRuntime = createMockReact();
      let grantCalls = 0;
      const grantResolvers: Array<() => void> = [];
      const principalA = {
        type: 'user' as const,
        id: 'u-A',
        name: 'Alice',
        email: 'alice@example.com',
      };
      await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
        {
          react: reactRuntime.react,
          '@/lib/files-api': {
            ApiClientError,
            registerAuthPurgeHook: () => () => undefined,
            listPermissions: async (_t: string, id: string) => ({
              targetType: 'folder',
              targetId: id,
              effectiveRole: 'owner',
              capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
              advancedRolesEnabled: false,
              permissionInheritanceMode: 'additive',
              invitePolicy: null,
              grantableRoles: ['viewer', 'editor', 'owner'],
              guestInvitations: [],
              guestPolicy: null,
              permissions: [],
              effectiveBreakdown: [],
              canInvite: true,
            }),
            grantPermission: () => {
              grantCalls += 1;
              return new Promise<{ ok: true }>((res) => {
                grantResolvers.push(() => res({ ok: true }));
              });
            },
            revokePermission: async () => ({ ok: true }),
            updateFolderInvitePolicy: async () => ({ ok: true }),
            searchPrincipals: async () => ({ principals: [principalA] }),
          },
        },
        path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
        async (mod) => {
          const harness = mountHook(
            (props: { targetId: string }) =>
              mod.usePermissionsModal({
                targetType: 'folder',
                targetId: props.targetId,
                effectiveRole: 'owner',
              }),
            { targetId: 'fld-A' },
            reactRuntime
          );
          await harness.flush();

          harness.current.setSelectedPrincipal(principalA);
          harness.render({ targetId: 'fld-A' });

          // Fire handleGrant twice synchronously before re-render
          const fakeEvent = { preventDefault: () => undefined } as unknown as React.FormEvent;
          const p1 = harness.current.handleGrant(fakeEvent);
          const pDup = harness.current.handleGrant(fakeEvent);
          await pDup;
          assert.equal(grantCalls, 1);

          // Switch A -> B -> A while A1 is in-flight, start A2, resolve A1 -> A2 stays locked!
          harness.render({ targetId: 'fld-B' });
          await harness.flush();
          harness.render({ targetId: 'fld-A' });
          await harness.flush();

          harness.current.setSelectedPrincipal(principalA);
          harness.render({ targetId: 'fld-A' });
          const p2 = harness.current.handleGrant(fakeEvent);
          await harness.flush();
          assert.equal(grantCalls, 2);

          // Resolve old A1 -> MUST NOT unlock A2
          grantResolvers[0]!();
          await p1;
          await harness.flush();
          assert.equal(harness.current.submitting, true);

          const p2Dup = harness.current.handleGrant(fakeEvent);
          await p2Dup;
          assert.equal(grantCalls, 2);

          grantResolvers[1]!();
          await p2;
          await harness.flush();
          assert.equal(harness.current.submitting, false);
          harness.unmount();
        }
      );
    } finally {
      if (prevWindowDescriptor) {
        Object.defineProperty(globalThis, 'window', prevWindowDescriptor);
      } else {
        delete (globalThis as { window?: unknown }).window;
      }
    }
  }
});

test('R19-03: real GuestCollaborationSection clears external guest invite draft and preview on canInvite revoke/re-grant', async () => {
  const ts = await import('typescript');
  const { createMockReact, mountHook } = await import(
    './helpers/react-hook-harness'
  );
  const componentPath = path.join(
    process.cwd(),
    'src/components/permissions/GuestCollaborationSection.tsx'
  );
  const source = fs.readFileSync(componentPath, 'utf8');
  const transpiled = ts.transpileModule(source, {
    fileName: componentPath,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
    },
  });

  type VNode = { type?: unknown; props?: Record<string, unknown> };
  const findVNodes = (
    node: unknown,
    predicate: (v: VNode) => boolean,
    out: VNode[] = []
  ): VNode[] => {
    if (!node || typeof node !== 'object') return out;
    if (Array.isArray(node)) {
      for (const child of node) findVNodes(child, predicate, out);
      return out;
    }
    const v = node as VNode;
    if (predicate(v)) out.push(v);
    if (v.props?.children !== undefined) {
      findVNodes(v.props.children, predicate, out);
    }
    return out;
  };

  const reactRuntime = createMockReact();
  const noopIcon = () => null;
  const jsxFactory = (type: unknown, props: Record<string, unknown> | null) => ({
    type,
    props: props ?? {},
  });
  const mocks: Record<string, unknown> = {
    react: { ...reactRuntime.react, Fragment: 'Fragment' },
    'react/jsx-runtime': {
      jsx: jsxFactory,
      jsxs: jsxFactory,
      Fragment: 'Fragment',
    },
    'lucide-react': new Proxy({}, { get: () => noopIcon }),
    '@/lib/files-api': {
      ApiClientError,
      createGuestInvitation: (payload: unknown) =>
        createGuestInvitationSpy(payload),
      resendGuestInvitation: async () => ({}),
      revokeGuestInvitation: async () => ({}),
    },
    '@/lib/capabilities': {
      ROLE_META: { viewer: { label: 'Viewer' }, editor: { label: 'Editor' } },
    },
    '@/lib/guest-collaboration': await import('@/lib/guest-collaboration'),
    '@/lib/formatters': { formatDateTime: (v: string) => v },
  };
  let createGuestInvitationSpy: (payload: unknown) => Promise<{ notice?: string }> =
    async () => ({});

  const mod = {
    exports: {} as typeof import('../src/components/permissions/GuestCollaborationSection'),
  };
  const fn = new Function('require', 'module', 'exports', transpiled.outputText);
  fn(
    (id: string) => {
      if (Object.prototype.hasOwnProperty.call(mocks, id)) return mocks[id];
      throw new Error(`Unexpected require in GuestCollaborationSection test: ${id}`);
    },
    mod,
    mod.exports
  );

  const makeProps = (opts: {
    canInvite: boolean;
    allowGuestElevatedRoles: boolean;
    onReload?: () => Promise<void>;
  }) => ({
    targetType: 'folder' as const,
    targetId: 'fld-guest-1',
    targetName: 'Partner Folder',
    canInvite: opts.canInvite,
    disabled: false,
    advancedRolesEnabled: false,
    grantableRoles: ['viewer', 'editor'] as Array<'viewer' | 'editor'>,
    guestPolicy: {
      allowExternalCollaborators: true,
      externalDomainAllowlist: [],
      allowGuestElevatedRoles: opts.allowGuestElevatedRoles,
      guestGrantableRoles: opts.allowGuestElevatedRoles
        ? (['viewer', 'editor'] as Array<'viewer' | 'editor'>)
        : (['viewer'] as Array<'viewer'>),
      guestInvitationExpiryDays: 14,
    },
    guestInvitations: [],
    onReload: opts.onReload ?? (async () => undefined),
    onOpenGuestDetail: () => undefined,
  });

  const getField = (root: unknown, testId: string) =>
    findVNodes(root, (n) => n.props?.['data-testid'] === testId)[0];

  // R19-03: Full invite permission revoke & re-grant clears draft & preview
  {
    const runtime = createMockReact();
    const prevReact = mocks.react;
    mocks.react = { ...runtime.react, Fragment: 'Fragment' };
    try {
      const m = {
        exports: {} as typeof import('../src/components/permissions/GuestCollaborationSection'),
      };
      fn(
        (id: string) => {
          if (Object.prototype.hasOwnProperty.call(mocks, id)) return mocks[id];
          throw new Error(`Unexpected require in GuestCollaborationSection test: ${id}`);
        },
        m,
        m.exports
      );
      const harness = mountHook(
        (props: { canInvite: boolean }) =>
          m.exports.GuestCollaborationSection(
            makeProps({ canInvite: props.canInvite, allowGuestElevatedRoles: true })
          ),
        { canInvite: true },
        runtime
      );
      await harness.flush();

      (getField(harness.current, 'guest-invite-email')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'old@example.test' } });
      (getField(harness.current, 'guest-invite-display-name')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'Old Guest' } });
      (getField(harness.current, 'guest-invite-org')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'Old Corp' } });
      (getField(harness.current, 'guest-mail-preview-toggle')!.props!.onClick as () => void)();
      await harness.flush();

      assert.equal(getField(harness.current, 'guest-invite-email')!.props!.value, 'old@example.test');
      assert.ok(getField(harness.current, 'guest-mail-preview-panel'));

      harness.render({ canInvite: false });
      await harness.flush();
      assert.equal(getField(harness.current, 'guest-invite-form'), undefined);

      harness.render({ canInvite: true });
      await harness.flush();
      assert.equal(getField(harness.current, 'guest-invite-email')!.props!.value, '');
      assert.equal(getField(harness.current, 'guest-invite-display-name')!.props!.value, '');
      assert.equal(getField(harness.current, 'guest-invite-org')!.props!.value, '');
      assert.equal(getField(harness.current, 'guest-mail-preview-panel'), undefined);
      harness.unmount();
    } finally {
      mocks.react = prevReact;
    }
  }

  // R20-02 Test A: Partial role shrinkage (allowGuestElevatedRoles true -> false -> true)
  // clears draft, preview, and resets selected Editor role (no resurrection on re-grant).
  {
    const runtime = createMockReact();
    const prevReact = mocks.react;
    mocks.react = { ...runtime.react, Fragment: 'Fragment' };
    try {
      const m = {
        exports: {} as typeof import('../src/components/permissions/GuestCollaborationSection'),
      };
      fn(
        (id: string) => {
          if (Object.prototype.hasOwnProperty.call(mocks, id)) return mocks[id];
          throw new Error(`Unexpected require in GuestCollaborationSection test: ${id}`);
        },
        m,
        m.exports
      );
      const harness = mountHook(
        (props: { allowGuestElevatedRoles: boolean }) =>
          m.exports.GuestCollaborationSection(
            makeProps({
              canInvite: true,
              allowGuestElevatedRoles: props.allowGuestElevatedRoles,
            })
          ),
        { allowGuestElevatedRoles: true },
        runtime
      );
      await harness.flush();

      (getField(harness.current, 'guest-invite-email')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'old@example.test' } });
      (getField(harness.current, 'guest-invite-role')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'editor' } });
      (getField(harness.current, 'guest-mail-preview-toggle')!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(getField(harness.current, 'guest-invite-role')!.props!.value, 'editor');
      assert.ok(getField(harness.current, 'guest-mail-preview-panel'));

      // Revoke only Editor (Viewer remains)
      harness.render({ allowGuestElevatedRoles: false });
      await harness.flush();
      assert.equal(getField(harness.current, 'guest-invite-email')!.props!.value, '');
      assert.equal(getField(harness.current, 'guest-invite-role')!.props!.value, 'viewer');
      assert.equal(getField(harness.current, 'guest-mail-preview-panel'), undefined);

      // Re-grant Editor -> old email & Editor role MUST NOT resurrect
      harness.render({ allowGuestElevatedRoles: true });
      await harness.flush();
      assert.equal(getField(harness.current, 'guest-invite-email')!.props!.value, '');
      assert.equal(getField(harness.current, 'guest-invite-role')!.props!.value, 'viewer');
      assert.equal(getField(harness.current, 'guest-mail-preview-panel'), undefined);
      harness.unmount();
    } finally {
      mocks.react = prevReact;
    }
  }

  // R20-02 Test B: In-flight Editor submit during partial role shrinkage MUST NOT reload,
  // clear new input, or show stale success notice when it eventually resolves.
  {
    const runtime = createMockReact();
    const prevReact = mocks.react;
    mocks.react = { ...runtime.react, Fragment: 'Fragment' };
    let resolveSubmit!: (res: { notice?: string }) => void;
    let reloadCount = 0;
    createGuestInvitationSpy = () =>
      new Promise<{ notice?: string }>((resolve) => {
        resolveSubmit = resolve;
      });
    try {
      const m = {
        exports: {} as typeof import('../src/components/permissions/GuestCollaborationSection'),
      };
      fn(
        (id: string) => {
          if (Object.prototype.hasOwnProperty.call(mocks, id)) return mocks[id];
          throw new Error(`Unexpected require in GuestCollaborationSection test: ${id}`);
        },
        m,
        m.exports
      );
      const harness = mountHook(
        (props: { allowGuestElevatedRoles: boolean }) =>
          m.exports.GuestCollaborationSection(
            makeProps({
              canInvite: true,
              allowGuestElevatedRoles: props.allowGuestElevatedRoles,
              onReload: async () => {
                reloadCount += 1;
              },
            })
          ),
        { allowGuestElevatedRoles: true },
        runtime
      );
      await harness.flush();

      (getField(harness.current, 'guest-invite-email')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'old@example.test' } });
      (getField(harness.current, 'guest-invite-role')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'editor' } });
      await harness.flush();

      const submitPromise = (
        getField(harness.current, 'guest-invite-form')!.props!.onSubmit as (
          e: unknown
        ) => Promise<void>
      )({ preventDefault: () => undefined });
      await harness.flush();

      // Shrink Editor -> re-grant Editor -> type new email
      harness.render({ allowGuestElevatedRoles: false });
      await harness.flush();
      harness.render({ allowGuestElevatedRoles: true });
      await harness.flush();
      (getField(harness.current, 'guest-invite-email')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'new@example.test' } });
      await harness.flush();

      // Old pending submit resolves late
      resolveSubmit({ notice: 'old submit ok' });
      await submitPromise;
      await harness.flush();

      assert.equal(reloadCount, 0);
      assert.equal(getField(harness.current, 'guest-invite-email')!.props!.value, 'new@example.test');
      assert.equal(getField(harness.current, 'guest-collaboration-notice'), undefined);
      harness.unmount();
    } finally {
      mocks.react = prevReact;
    }
  }

  // R21-04: Stale submit handler re-invocation after role shrink/re-grant MUST be blocked,
  // and synchronous double-invoke before re-render MUST only POST once.
  {
    const runtime = createMockReact();
    const prevReact = mocks.react;
    mocks.react = { ...runtime.react, Fragment: 'Fragment' };
    let postCalls = 0;
    let reloadCount = 0;
    const resolvers: Array<(res: { notice?: string }) => void> = [];
    createGuestInvitationSpy = () => {
      postCalls += 1;
      return new Promise<{ notice?: string }>((resolve) => {
        resolvers.push(resolve);
      });
    };
    try {
      const m = {
        exports: {} as typeof import('../src/components/permissions/GuestCollaborationSection'),
      };
      fn(
        (id: string) => {
          if (Object.prototype.hasOwnProperty.call(mocks, id)) return mocks[id];
          throw new Error(`Unexpected require in GuestCollaborationSection test: ${id}`);
        },
        m,
        m.exports
      );
      const harness = mountHook(
        (props: { allowGuestElevatedRoles: boolean }) =>
          m.exports.GuestCollaborationSection(
            makeProps({
              canInvite: true,
              allowGuestElevatedRoles: props.allowGuestElevatedRoles,
              onReload: async () => {
                reloadCount += 1;
              },
            })
          ),
        { allowGuestElevatedRoles: true },
        runtime
      );
      await harness.flush();

      (getField(harness.current, 'guest-invite-email')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'old@example.test' } });
      (getField(harness.current, 'guest-invite-role')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'editor' } });
      await harness.flush();

      // Capture submit handler BEFORE Editor is revoked
      const staleSubmit = getField(harness.current, 'guest-invite-form')!.props!
        .onSubmit as (e: unknown) => Promise<void>;

      // Revoke Editor -> re-grant Editor -> type new email
      harness.render({ allowGuestElevatedRoles: false });
      await harness.flush();
      harness.render({ allowGuestElevatedRoles: true });
      await harness.flush();
      (getField(harness.current, 'guest-invite-email')!.props!.onChange as (
        e: unknown
      ) => void)({ target: { value: 'new@example.test' } });
      await harness.flush();

      // Re-invoking stale handler MUST be a no-op (0 POST, 0 reload, new input preserved)
      await staleSubmit({ preventDefault: () => undefined });
      await harness.flush();
      assert.equal(postCalls, 0);
      assert.equal(reloadCount, 0);
      assert.equal(
        getField(harness.current, 'guest-invite-email')!.props!.value,
        'new@example.test'
      );

      // Synchronous double-invoke of the CURRENT submit handler MUST only POST once
      const freshSubmit = getField(harness.current, 'guest-invite-form')!.props!
        .onSubmit as (e: unknown) => Promise<void>;
      const fakeEvent = { preventDefault: () => undefined };
      const p1 = freshSubmit(fakeEvent);
      const p2 = freshSubmit(fakeEvent);
      await p2;
      assert.equal(postCalls, 1);

      resolvers[0]!({ notice: 'ok' });
      await p1;
      await harness.flush();
      assert.equal(reloadCount, 1);
      harness.unmount();
    } finally {
      mocks.react = prevReact;
    }
  }
});

test('R21-01: access_revoked (403) invalidates in-flight grant/revoke mutations across recovery', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const prevWindowDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    writable: true,
    value: {
      setTimeout: globalThis.setTimeout.bind(globalThis),
      clearTimeout: globalThis.clearTimeout.bind(globalThis),
    },
  });
  const principalA = {
    type: 'user' as const,
    id: 'u-A',
    name: 'Alice',
    email: 'alice@example.com',
  };
  const principalB = {
    type: 'user' as const,
    id: 'u-B',
    name: 'Bob',
    email: 'bob@example.com',
  };
  const makeEntry = (id: string) => ({
    id,
    targetType: 'folder' as const,
    targetId: 'fld-R21-01',
    granteeType: 'user' as const,
    granteeId: `u-${id}`,
    granteeName: `User ${id}`,
    granteeEmail: null,
    role: 'editor' as const,
    inherited: false,
    sourceName: null,
    grantedBy: 'owner-1',
    version: 1,
    createdAt: '2026-12-28T00:00:00.000Z',
    updatedAt: '2026-12-28T00:00:00.000Z',
  });
  const ownerPayload = (perms: ReturnType<typeof makeEntry>[]) => ({
    targetType: 'folder' as const,
    targetId: 'fld-R21-01',
    effectiveRole: 'owner' as const,
    capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
    advancedRolesEnabled: false,
    permissionInheritanceMode: 'additive' as const,
    invitePolicy: null,
    grantableRoles: ['viewer', 'editor', 'owner'],
    guestInvitations: [],
    guestPolicy: null,
    permissions: perms,
    effectiveBreakdown: [],
    canInvite: true,
  });

  try {
    // Test A: Late grant success after 403 access_revoked + recovery MUST NOT wipe Bob or fire extra GET
    {
      const reactRuntime = createMockReact();
      let listCalls = 0;
      let resolveOldGrant!: () => void;
      const perm1 = makeEntry('perm-1');

      await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
        {
          react: reactRuntime.react,
          '@/lib/files-api': {
            ApiClientError,
            registerAuthPurgeHook: () => () => undefined,
            listPermissions: async () => {
              listCalls += 1;
              // 1: initial owner, 2: 403 access_revoked, 3: recovered owner
              if (listCalls === 2) {
                throw new ApiClientError(403, 'forbidden', 'FORBIDDEN');
              }
              return ownerPayload([perm1]);
            },
            grantPermission: () =>
              new Promise<{ ok: true }>((resolve) => {
                resolveOldGrant = () => resolve({ ok: true });
              }),
            revokePermission: async () => ({ ok: true }),
            updateFolderInvitePolicy: async () => ({ ok: true }),
            searchPrincipals: async () => ({ principals: [principalB] }),
          },
        },
        path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
        async (mod) => {
          const harness = mountHook(
            () =>
              mod.usePermissionsModal({
                targetType: 'folder',
                targetId: 'fld-R21-01',
                effectiveRole: 'owner',
              }),
            undefined,
            reactRuntime
          );
          await harness.flush();
          assert.equal(listCalls, 1);

          // 1. Start Alice grant (stays pending)
          harness.current.setSelectedPrincipal(principalA);
          harness.render(undefined);
          const grantPromise = harness.current.handleGrant({
            preventDefault: () => undefined,
          } as unknown as React.FormEvent);
          await harness.flush();

          // 2. Revoke triggers GET #2 -> 403 access_revoked
          await harness.current.handleRevoke(perm1);
          await harness.flush();
          assert.equal(listCalls, 2);
          assert.equal(harness.current.accessRevoked, true);
          assert.equal(harness.current.loading, false);

          // 3. Re-grant permission and manually reload (GET #3)
          assert.equal(await harness.current.reloadPermissions(), true);
          await harness.flush();
          assert.equal(listCalls, 3);
          assert.equal(harness.current.accessRevoked, false);

          // 4. Enter Bob
          harness.current.setQuery('bob');
          harness.current.setSelectedPrincipal(principalB);
          harness.render(undefined);
          assert.equal(harness.current.query, 'bob');
          assert.equal(harness.current.selectedPrincipal?.id, 'u-B');

          // 5. Old Alice grant resolves -> MUST NOT clear Bob or fire GET #4
          resolveOldGrant();
          await grantPromise;
          await harness.flush();
          assert.equal(listCalls, 3);
          assert.equal(harness.current.query, 'bob');
          assert.equal(harness.current.selectedPrincipal?.id, 'u-B');
          harness.unmount();
        }
      );
    }

    // Test B: Late 409 revoke after 403 access_revoked + recovery MUST NOT fire extra GET or show stale conflict notice
    {
      const reactRuntime = createMockReact();
      let listCalls = 0;
      let rejectOldRevoke!: (err: unknown) => void;
      const perm1 = makeEntry('perm-1');
      const perm2 = makeEntry('perm-2');

      await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
        {
          react: reactRuntime.react,
          '@/lib/files-api': {
            ApiClientError,
            registerAuthPurgeHook: () => () => undefined,
            listPermissions: async () => {
              listCalls += 1;
              if (listCalls === 2) {
                throw new ApiClientError(403, 'forbidden', 'FORBIDDEN');
              }
              return ownerPayload([perm1, perm2]);
            },
            grantPermission: async () => ({ ok: true }),
            revokePermission: (id: string) => {
              if (id === 'perm-1') {
                return new Promise<never>((_res, rej) => {
                  rejectOldRevoke = rej;
                });
              }
              return Promise.resolve({ ok: true });
            },
            updateFolderInvitePolicy: async () => ({ ok: true }),
            searchPrincipals: async () => ({ principals: [] }),
          },
        },
        path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
        async (mod) => {
          const harness = mountHook(
            () =>
              mod.usePermissionsModal({
                targetType: 'folder',
                targetId: 'fld-R21-01',
                effectiveRole: 'owner',
              }),
            undefined,
            reactRuntime
          );
          await harness.flush();

          // Start perm-1 revoke (pending)
          const oldRevoke = harness.current.handleRevoke(perm1);
          await harness.flush();

          // perm-2 revoke triggers GET #2 -> 403 access_revoked
          await harness.current.handleRevoke(perm2);
          await harness.flush();
          assert.equal(listCalls, 2);
          assert.equal(harness.current.accessRevoked, true);

          // Recover via manual reload (GET #3)
          assert.equal(await harness.current.reloadPermissions(), true);
          await harness.flush();
          assert.equal(listCalls, 3);

          // Old perm-1 revoke fails with 409 -> MUST NOT fire GET #4 or show conflictNotice
          rejectOldRevoke(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
          await oldRevoke;
          await harness.flush();
          assert.equal(listCalls, 3);
          assert.equal(harness.current.conflictNotice, null);
          harness.unmount();
        }
      );
    }
  } finally {
    if (prevWindowDescriptor) {
      Object.defineProperty(globalThis, 'window', prevWindowDescriptor);
    } else {
      delete (globalThis as { window?: unknown }).window;
    }
  }
});

test('R21-02: real PermissionsModal + usePermissionsModal + FolderInvitePolicyForm drops unsaved policy draft on canEditFolderPolicy revoke/re-grant', async () => {
  const ts = await import('typescript');
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const prevWindowDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    writable: true,
    value: {
      setTimeout: globalThis.setTimeout.bind(globalThis),
      clearTimeout: globalThis.clearTimeout.bind(globalThis),
    },
  });

  type VNode = { type?: unknown; props?: Record<string, unknown> };
  const findVNodes = (
    node: unknown,
    predicate: (v: VNode) => boolean,
    out: VNode[] = []
  ): VNode[] => {
    if (!node || typeof node !== 'object') return out;
    if (Array.isArray(node)) {
      for (const child of node) findVNodes(child, predicate, out);
      return out;
    }
    const v = node as VNode;
    if (predicate(v)) out.push(v);
    if (v.props?.children !== undefined) {
      findVNodes(v.props.children, predicate, out);
    }
    return out;
  };
  const transpile = (filePath: string) =>
    ts.transpileModule(fs.readFileSync(filePath, 'utf8'), {
      fileName: filePath,
      compilerOptions: {
        module: ts.ModuleKind.CommonJS,
        target: ts.ScriptTarget.ES2022,
        jsx: ts.JsxEmit.ReactJSX,
        esModuleInterop: true,
      },
    }).outputText;

  const reactRuntime = createMockReact();
  const noopIcon = () => null;
  const jsxFactory = (type: unknown, props: Record<string, unknown> | null) => ({
    type,
    props: props ?? {},
  });
  const invitePolicyMod = await import('@/lib/invite-policy');
  const capabilitiesMod = await import('@/lib/capabilities');
  const permEntry = {
    id: 'perm-policy-1',
    targetType: 'folder' as const,
    targetId: 'fld-policy-1',
    granteeType: 'user' as const,
    granteeId: 'u-1',
    granteeName: 'User 1',
    role: 'editor' as const,
    inherited: false,
    version: 1,
    createdAt: '2026-12-28T00:00:00.000Z',
    updatedAt: '2026-12-28T00:00:00.000Z',
  };

  let listCalls = 0;
  let updatePolicyCalls = 0;
  const makeListPayload = (canEditFolderPolicy: boolean) => ({
    targetType: 'folder' as const,
    targetId: 'fld-policy-1',
    effectiveRole: 'owner' as const,
    capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
    advancedRolesEnabled: false,
    permissionInheritanceMode: 'additive' as const,
    invitePolicy: {
      tenantPolicy: 'editors' as const,
      inheritedFloor: 'editors' as const,
      folderOwnPolicy: null,
      effectivePolicy: 'editors' as const,
      canEditFolderPolicy,
    },
    grantableRoles: ['viewer', 'editor', 'owner'],
    guestInvitations: [],
    guestPolicy: null,
    permissions: [permEntry],
    effectiveBreakdown: [],
    canInvite: true,
  });

  try {
    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => {
            listCalls += 1;
            // 1: editable, 2: edit revoked (same folderOwnPolicy=null), 3: edit re-granted
            return makeListPayload(listCalls !== 2);
          },
          grantPermission: async () => ({ ok: true }),
          revokePermission: async () => {
            throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
          },
          updateFolderInvitePolicy: async () => {
            updatePolicyCalls += 1;
            return { ok: true };
          },
          searchPrincipals: async () => ({ principals: [] }),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (hookMod) => {
        const formPath = path.join(
          process.cwd(),
          'src/components/permissions/FolderInvitePolicyForm.tsx'
        );
        const modalPath = path.join(
          process.cwd(),
          'src/components/PermissionsModal.tsx'
        );
        const sharedMocks: Record<string, unknown> = {
          react: { ...reactRuntime.react, Fragment: 'Fragment' },
          'react/jsx-runtime': {
            jsx: jsxFactory,
            jsxs: jsxFactory,
            Fragment: 'Fragment',
          },
          'lucide-react': new Proxy({}, { get: () => noopIcon }),
          '@/lib/invite-policy': invitePolicyMod,
          '@/lib/capabilities': capabilitiesMod,
        };
        const formMod = {
          exports: {} as typeof import('../src/components/permissions/FolderInvitePolicyForm'),
        };
        new Function('require', 'module', 'exports', transpile(formPath))(
          (id: string) => {
            if (Object.prototype.hasOwnProperty.call(sharedMocks, id)) {
              return sharedMocks[id];
            }
            throw new Error(`Unexpected require in FolderInvitePolicyForm: ${id}`);
          },
          formMod,
          formMod.exports
        );

        const guestCollabMod = await import('@/lib/guest-collaboration');
        const modalMocks: Record<string, unknown> = {
          ...sharedMocks,
          '@/components/ModalShell': {
            ModalShell: (p: Record<string, unknown>) => ({ type: 'ModalShell', props: p }),
          },
          '@/components/ui/ModalError': {
            ModalError: (p: Record<string, unknown>) => ({ type: 'ModalError', props: p }),
          },
          '@/components/ui/ModalHeader': {
            ModalHeader: () => null,
          },
          '@/components/permissions/FolderInvitePolicyForm': formMod.exports,
          '@/components/permissions/GuestCollaborationSection': {
            GuestCollaborationSection: () => null,
          },
          '@/components/permissions/GuestSummaryCard': {
            GuestSummaryCard: () => null,
          },
          '@/components/permissions/InvitePolicyBanner': {
            InvitePolicyBanner: () => null,
          },
          '@/components/permissions/PermissionBreakdownSection': {
            PermissionBreakdownSection: () => null,
          },
          '@/components/permissions/PermissionGrantForm': {
            PermissionGrantForm: () => null,
          },
          '@/components/permissions/PermissionsList': {
            PermissionsList: (p: Record<string, unknown>) => ({
              type: 'PermissionsList',
              props: p,
            }),
          },
          '@/lib/guest-collaboration': guestCollabMod,
          '@/lib/use-permissions-modal': hookMod,
        };
        const modalMod = {
          exports: {} as typeof import('../src/components/PermissionsModal'),
        };
        new Function('require', 'module', 'exports', transpile(modalPath))(
          (id: string) => {
            if (Object.prototype.hasOwnProperty.call(modalMocks, id)) {
              return modalMocks[id];
            }
            throw new Error(`Unexpected require in PermissionsModal: ${id}`);
          },
          modalMod,
          modalMod.exports
        );

        const renderExpanded = (root: unknown): unknown => {
          if (!root || typeof root !== 'object') return root;
          if (Array.isArray(root)) return root.map(renderExpanded);
          const v = root as VNode;
          if (typeof v.type === 'function') {
            return renderExpanded(
              (v.type as (p: Record<string, unknown>) => unknown)(v.props ?? {})
            );
          }
          if (v.props?.children !== undefined) {
            return {
              ...v,
              props: { ...v.props, children: renderExpanded(v.props.children) },
            };
          }
          return v;
        };

        const harness = mountHook(
          () =>
            modalMod.exports.PermissionsModal({
              targetType: 'folder',
              targetId: 'fld-policy-1',
              targetName: 'Policy Folder',
              effectiveRole: 'owner',
              onClose: () => undefined,
            }),
          undefined,
          reactRuntime
        );
        await harness.flush();

        // 1. Select 'admins' (unsaved)
        const tree1 = renderExpanded(harness.current);
        const adminsLabel = findVNodes(
          tree1,
          (n) => n.props?.['data-testid'] === 'folder-invite-policy-option-admins'
        )[0]!;
        const adminsRadio = findVNodes(adminsLabel, (n) => n.type === 'input')[0]!;
        (adminsRadio.props!.onChange as () => void)();
        await harness.flush();

        const tree1Dirty = renderExpanded(harness.current);
        const adminsChecked1 = findVNodes(
          findVNodes(
            tree1Dirty,
            (n) => n.props?.['data-testid'] === 'folder-invite-policy-option-admins'
          )[0],
          (n) => n.type === 'input'
        )[0]!;
        assert.equal(adminsChecked1.props?.checked, true);

        // 2. Revoke hits 409 -> reload #2 returns canEditFolderPolicy=false (form hidden)
        const listNode = findVNodes(
          tree1Dirty,
          (n) => n.type === 'PermissionsList'
        )[0]!;
        await (listNode.props!.onRevoke as (e: unknown) => Promise<void>)(permEntry);
        await harness.flush();
        assert.equal(
          findVNodes(
            renderExpanded(harness.current),
            (n) => n.props?.['data-testid'] === 'folder-invite-policy-section'
          ).length,
          0
        );

        // 3. Re-grant via conflict reload button -> GET #3 returns canEditFolderPolicy=true, folderOwnPolicy=null
        const reloadBtn = findVNodes(
          harness.current,
          (n) => n.props?.['data-testid'] === 'permissions-conflict-reload-button'
        )[0]!;
        (reloadBtn.props!.onClick as () => void)();
        await harness.flush();

        const tree3 = renderExpanded(harness.current);
        const inheritRadio3 = findVNodes(
          findVNodes(
            tree3,
            (n) => n.props?.['data-testid'] === 'folder-invite-policy-option-inherit'
          )[0],
          (n) => n.type === 'input'
        )[0]!;
        const adminsRadio3 = findVNodes(
          findVNodes(
            tree3,
            (n) => n.props?.['data-testid'] === 'folder-invite-policy-option-admins'
          )[0],
          (n) => n.type === 'input'
        )[0]!;
        const form3 = findVNodes(
          tree3,
          (n) => n.props?.['data-testid'] === 'folder-invite-policy-section'
        )[0]!;
        const submitBtn3 = findVNodes(
          form3,
          (n) => n.type === 'button' && n.props?.type === 'submit'
        )[0]!;

        assert.equal(inheritRadio3.props?.checked, true);
        assert.equal(adminsRadio3.props?.checked, false);
        assert.equal(submitBtn3.props?.disabled, true);

        (form3.props!.onSubmit as (e: unknown) => void)({
          preventDefault: () => undefined,
        });
        await harness.flush();
        assert.equal(updatePolicyCalls, 0);
        harness.unmount();
      }
    );
  } finally {
    if (prevWindowDescriptor) {
      Object.defineProperty(globalThis, 'window', prevWindowDescriptor);
    } else {
      delete (globalThis as { window?: unknown }).window;
    }
  }
});

test('R22-01: HTTP 200 downgrade (canView=true, canInvite=false, canManage=false) invalidates in-flight grant/revoke across re-promotion', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const prevWindowDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    writable: true,
    value: {
      setTimeout: globalThis.setTimeout.bind(globalThis),
      clearTimeout: globalThis.clearTimeout.bind(globalThis),
    },
  });
  const principalA = {
    type: 'user' as const,
    id: 'u-A',
    name: 'Alice',
    email: 'alice@example.com',
  };
  const principalB = {
    type: 'user' as const,
    id: 'u-B',
    name: 'Bob',
    email: 'bob@example.com',
  };
  const makeEntry = (id: string) => ({
    id,
    targetType: 'folder' as const,
    targetId: 'fld-R22-01',
    granteeType: 'user' as const,
    granteeId: `u-${id}`,
    granteeName: `User ${id}`,
    granteeEmail: null,
    role: 'editor' as const,
    inherited: false,
    sourceName: null,
    grantedBy: 'owner-1',
    version: 1,
    createdAt: '2026-12-28T00:00:00.000Z',
    updatedAt: '2026-12-28T00:00:00.000Z',
  });
  const ownerPayload = (perms: ReturnType<typeof makeEntry>[]) => ({
    targetType: 'folder' as const,
    targetId: 'fld-R22-01',
    effectiveRole: 'owner' as const,
    capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
    advancedRolesEnabled: false,
    permissionInheritanceMode: 'additive' as const,
    invitePolicy: null,
    grantableRoles: ['viewer', 'editor', 'owner'],
    guestInvitations: [],
    guestPolicy: null,
    permissions: perms,
    effectiveBreakdown: [],
    canInvite: true,
  });
  const viewerPayload = (perms: ReturnType<typeof makeEntry>[]) => ({
    targetType: 'folder' as const,
    targetId: 'fld-R22-01',
    effectiveRole: 'viewer' as const,
    capabilities: ['permission.view'],
    advancedRolesEnabled: false,
    permissionInheritanceMode: 'additive' as const,
    invitePolicy: null,
    grantableRoles: [],
    guestInvitations: [],
    guestPolicy: null,
    permissions: perms,
    effectiveBreakdown: [],
    canInvite: false,
  });

  try {
    // Test A: Late grant success after HTTP 200 downgrade to Viewer -> re-promote to Owner
    {
      const reactRuntime = createMockReact();
      let listCalls = 0;
      let resolveOldGrant!: () => void;
      const perm1 = makeEntry('perm-1');

      await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
        {
          react: reactRuntime.react,
          '@/lib/files-api': {
            ApiClientError,
            registerAuthPurgeHook: () => () => undefined,
            listPermissions: async () => {
              listCalls += 1;
              return listCalls === 2
                ? viewerPayload([perm1])
                : ownerPayload([perm1]);
            },
            grantPermission: () =>
              new Promise<{ ok: true }>((resolve) => {
                resolveOldGrant = () => resolve({ ok: true });
              }),
            revokePermission: async () => {
              throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
            },
            updateFolderInvitePolicy: async () => ({ ok: true }),
            searchPrincipals: async () => ({ principals: [principalB] }),
          },
        },
        path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
        async (mod) => {
          const harness = mountHook(
            () =>
              mod.usePermissionsModal({
                targetType: 'folder',
                targetId: 'fld-R22-01',
                effectiveRole: 'owner',
              }),
            undefined,
            reactRuntime
          );
          await harness.flush();

          harness.current.setSelectedPrincipal(principalA);
          harness.render(undefined);
          const oldGrant = harness.current.handleGrant({
            preventDefault: () => undefined,
          } as unknown as React.FormEvent);
          await harness.flush();

          // Revoke 409 -> GET #2 returns HTTP 200 Viewer (canView=true, canInvite=false, canManage=false)
          await harness.current.handleRevoke(perm1);
          await harness.flush();
          assert.equal(listCalls, 2);
          assert.equal(harness.current.canViewPermissions, true);
          assert.equal(harness.current.canInvite, false);
          assert.equal(harness.current.canManage, false);
          assert.equal(harness.current.submitting, false);

          // Re-promote to Owner via reload (GET #3)
          assert.equal(
            await harness.current.reloadPermissions({ clearPendingConflict: true }),
            true
          );
          await harness.flush();
          assert.equal(listCalls, 3);
          assert.equal(harness.current.canInvite, true);

          // Enter Bob
          harness.current.setQuery('bob');
          harness.current.setSelectedPrincipal(principalB);
          harness.render(undefined);

          // Late Alice grant resolves -> MUST NOT clear Bob or fire GET #4
          resolveOldGrant();
          await oldGrant;
          await harness.flush();
          assert.equal(listCalls, 3);
          assert.equal(harness.current.query, 'bob');
          assert.equal(harness.current.selectedPrincipal?.id, 'u-B');
          harness.unmount();
        }
      );
    }

    // Test B: Late revoke 409 after HTTP 200 downgrade to Viewer -> re-promote to Owner
    {
      const reactRuntime = createMockReact();
      let listCalls = 0;
      let rejectOldRevoke!: (err: unknown) => void;
      const perm1 = makeEntry('perm-1');
      const perm2 = makeEntry('perm-2');

      await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
        {
          react: reactRuntime.react,
          '@/lib/files-api': {
            ApiClientError,
            registerAuthPurgeHook: () => () => undefined,
            listPermissions: async () => {
              listCalls += 1;
              return listCalls === 2
                ? viewerPayload([perm1, perm2])
                : ownerPayload([perm1, perm2]);
            },
            grantPermission: async () => ({ ok: true }),
            revokePermission: (id: string) => {
              if (id === 'perm-1') {
                return new Promise<never>((_res, rej) => {
                  rejectOldRevoke = rej;
                });
              }
              return Promise.reject(
                new ApiClientError(409, 'conflict', 'VERSION_CONFLICT')
              );
            },
            updateFolderInvitePolicy: async () => ({ ok: true }),
            searchPrincipals: async () => ({ principals: [] }),
          },
        },
        path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
        async (mod) => {
          const harness = mountHook(
            () =>
              mod.usePermissionsModal({
                targetType: 'folder',
                targetId: 'fld-R22-01',
                effectiveRole: 'owner',
              }),
            undefined,
            reactRuntime
          );
          await harness.flush();

          const oldRevoke = harness.current.handleRevoke(perm1);
          await harness.flush();

          // perm-2 revoke 409 -> GET #2 returns HTTP 200 Viewer
          await harness.current.handleRevoke(perm2);
          await harness.flush();
          assert.equal(listCalls, 2);
          assert.equal(harness.current.canManage, false);
          assert.equal(harness.current.revokingIds.size, 0);

          // Re-promote via reload (GET #3) clearing conflictNotice
          assert.equal(
            await harness.current.reloadPermissions({ clearPendingConflict: true }),
            true
          );
          await harness.flush();
          assert.equal(listCalls, 3);
          assert.equal(harness.current.conflictNotice, null);

          // Late perm-1 revoke 409 -> MUST NOT fire GET #4 or resurrect conflictNotice
          rejectOldRevoke(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
          await oldRevoke;
          await harness.flush();
          assert.equal(listCalls, 3);
          assert.equal(harness.current.conflictNotice, null);
          harness.unmount();
        }
      );
    }
  } finally {
    if (prevWindowDescriptor) {
      Object.defineProperty(globalThis, 'window', prevWindowDescriptor);
    } else {
      delete (globalThis as { window?: unknown }).window;
    }
  }
});

test('Issue #46 R3: usePermissionsModal handles 403 busy reset + kept error, 403->500 full wipe, 503 stale GET fencing, and GUEST_ROLE_RESTRICTED message', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );

  const { buildPresetLocalDateTime } = await import('@/lib/external-share-expiry');
  const validExpiry7d = buildPresetLocalDateTime(7);

  const guestPerm = {
    id: 'perm-guest-1',
    targetType: 'folder' as const,
    targetId: 'fld-R3',
    granteeType: 'user' as const,
    granteeId: 'usr-guest',
    granteeName: 'Guest User',
    granteeEmail: 'guest@partner.example',
    granteeUserType: 'guest' as const,
    role: 'viewer' as const,
    inherited: false,
    sourceName: 'Folder R3',
    grantedBy: 'usr-owner',
    version: 1,
    expiresAt: '2030-05-01T00:00:00.000Z',
    createdAt: '2026-12-29T00:00:00.000Z',
  };

  const fullPayload = {
    targetType: 'folder' as const,
    targetId: 'fld-R3',
    effectiveRole: 'co_owner' as const,
    capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
    advancedRolesEnabled: false,
    permissionInheritanceMode: 'waterfall' as const,
    externalShareExpiryPolicy: { mode: 'required' as const, maxDays: 30 },
    invitePolicy: null,
    grantableRoles: ['viewer', 'editor'],
    guestInvitations: [
      {
        id: 'inv-1',
        email: 'invited@partner.example',
        role: 'viewer',
        status: 'pending',
        expiresAt: '2030-05-01T00:00:00.000Z',
      },
    ],
    guestPolicy: { enabled: true, allowGuestElevatedRoles: false },
    permissions: [guestPerm],
    effectiveBreakdown: [],
  };

  // (a) 403 FORBIDDEN -> reload 200 clears updatingIds (retryable) and keeps error (R3-P3-02)
  // (b) 403 MANAGE_PERMISSION_REQUIRED -> reload 500 wipes list, guests, effectiveRole, inheritance (R3-P3-01)
  {
    const reactRuntime = createMockReact();
    let listCalls = 0;
    let updateCalls = 0;
    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => {
            listCalls += 1;
            if (listCalls === 3) {
              throw new ApiClientError(500, 'temp down', 'INTERNAL_ERROR');
            }
            return fullPayload;
          },
          grantPermission: async () => {
            throw new ApiClientError(403, 'restricted', 'GUEST_ROLE_RESTRICTED');
          },
          revokePermission: async () => ({ ok: true }),
          updatePermission: async () => {
            updateCalls += 1;
            if (updateCalls === 1) {
              throw new ApiClientError(403, 'cannot edit owner', 'FORBIDDEN');
            }
            throw new ApiClientError(403, 'manage required', 'MANAGE_PERMISSION_REQUIRED');
          },
          updateFolderInvitePolicy: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-R3',
              effectiveRole: 'co_owner',
            }),
          undefined,
          reactRuntime
        );
        await harness.flush();
        assert.equal(harness.current.canManage, true);

        // (a) First 403 FORBIDDEN -> GET #2 returns 200
        harness.current.beginEditExpiry(guestPerm);
        await harness.flush();
        await harness.current.handleUpdateExpiry(guestPerm, validExpiry7d);
        await harness.flush();
        assert.equal(harness.current.updatingIds.size, 0);
        assert.ok(harness.current.error);

        // (b) Second 403 MANAGE_PERMISSION_REQUIRED -> GET #3 fails 500
        harness.current.beginEditExpiry(guestPerm);
        await harness.flush();
        await harness.current.handleUpdateExpiry(guestPerm, validExpiry7d);
        await harness.flush();
        assert.equal(harness.current.requireReauthAfterAuthorityLoss, true);
        assert.equal(harness.current.canViewPermissions, false);
        assert.equal(harness.current.canManage, false);
        assert.equal(harness.current.effectiveRole, null);
        assert.equal(harness.current.permissionInheritanceMode, null);
        assert.equal(harness.current.permissions.length, 0);
        assert.equal(harness.current.guestInvitations.length, 0);
        assert.equal(harness.current.loading, false);
        assert.equal(updateCalls, 2);
        harness.unmount();
      }
    );
  }

  // (c) 503 EXTERNAL_SHARE_POLICY_UNAVAILABLE fences earlier pending GET 200 & clears loading
  {
    const reactRuntime = createMockReact();
    let listCalls = 0;
    let resolveStaleGet!: (val: typeof fullPayload) => void;
    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: () => {
            listCalls += 1;
            if (listCalls === 1) return Promise.resolve(fullPayload);
            return new Promise<typeof fullPayload>((res) => {
              resolveStaleGet = res;
            });
          },
          grantPermission: async () => ({ ok: true }),
          revokePermission: async () => ({ ok: true }),
          updatePermission: async () => {
            throw new ApiClientError(503, 'policy missing', 'EXTERNAL_SHARE_POLICY_UNAVAILABLE');
          },
          updateFolderInvitePolicy: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-R3',
              effectiveRole: 'co_owner',
            }),
          undefined,
          reactRuntime
        );
        await harness.flush();

        // Start a pending reload GET (#2)
        const pendingGet = harness.current.reloadPermissions();
        await harness.flush();
        assert.equal(listCalls, 2);

        // 503 hits while GET #2 is still in flight
        harness.current.beginEditExpiry(guestPerm);
        await harness.flush();
        await harness.current.handleUpdateExpiry(guestPerm, validExpiry7d);
        await harness.flush();
        assert.equal(harness.current.externalShareExpiryPolicyState, 'unavailable');
        assert.equal(harness.current.loading, false);

        // Earlier GET #2 resolves with old loaded policy -> MUST NOT override unavailable
        resolveStaleGet(fullPayload);
        await pendingGet;
        await harness.flush();
        assert.equal(harness.current.externalShareExpiryPolicyState, 'unavailable');
        assert.equal(harness.current.loading, false);
        harness.unmount();
      }
    );
  }

  // (d) GUEST_ROLE_RESTRICTED produces dedicated Japanese error message
  {
    const reactRuntime = createMockReact();
    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => fullPayload,
          grantPermission: async () => {
            throw new ApiClientError(403, 'raw-code', 'GUEST_ROLE_RESTRICTED');
          },
          revokePermission: async () => ({ ok: true }),
          updatePermission: async () => ({ ok: true }),
          updateFolderInvitePolicy: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-R3',
              effectiveRole: 'co_owner',
            }),
          undefined,
          reactRuntime
        );
        await harness.flush();
        harness.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-new-guest',
          name: 'New Guest',
          email: 'ng@partner.example',
          userType: 'guest',
        });
        harness.current.setGrantExpiresAtLocal(validExpiry7d);
        await harness.flush();
        await harness.current.handleGrant({
          preventDefault: () => {},
        } as unknown as React.FormEvent);
        await harness.flush();
        assert.match(harness.current.error ?? '', /テナントポリシーで制限/);
        harness.unmount();
      }
    );
  }

  // (e) R4-P2-03: editing expiry A (v1) while deleting B reloads A (v2) -> closes stale editor, sets conflictNotice, 0 PATCH sent
  {
    const reactRuntime = createMockReact();
    let patchCalls = 0;
    let revB = false;
    const permA1 = { ...guestPerm, id: 'perm-A', version: 1, expiresAt: buildPresetLocalDateTime(14) };
    const permA2 = { ...guestPerm, id: 'perm-A', version: 2, expiresAt: buildPresetLocalDateTime(1) };
    const permB = { ...guestPerm, id: 'perm-B', granteeId: 'usr-other', version: 1 };
    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            ...fullPayload,
            permissions: revB ? [permA2] : [permA1, permB],
          }),
          grantPermission: async () => ({ ok: true }),
          revokePermission: async () => {
            revB = true;
            return { ok: true };
          },
          updatePermission: async () => {
            patchCalls += 1;
            return { ok: true };
          },
          updateFolderInvitePolicy: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-R4',
              effectiveRole: 'co_owner',
            }),
          undefined,
          reactRuntime
        );
        await harness.flush();

        harness.current.beginEditExpiry(permA1);
        await harness.flush();
        assert.equal(harness.current.editingExpiryId, 'perm-A');
        const staleSaveA1 = harness.current.handleUpdateExpiry;

        // Delete B -> reload fetches permA v2 (version changed from baseVersion 1)
        await harness.current.handleRevoke(permB);
        await harness.flush();
        assert.equal(harness.current.editingExpiryId, null);
        assert.match(harness.current.conflictNotice ?? '', /有効期限が別の操作で更新/);
        assert.equal(patchCalls, 0);

        // R5-P2-03: calling stale submit closure captured BEFORE conflict MUST send 0 PATCH
        const staleResClosed = await staleSaveA1(permA1, validExpiry7d);
        await harness.flush();
        assert.equal(staleResClosed, false);
        assert.equal(patchCalls, 0);

        // Re-opening editor on v2 and calling stale submit closure MUST send 0 PATCH AND keep v2 editor open
        harness.current.beginEditExpiry(permA2);
        await harness.flush();
        assert.equal(harness.current.editingExpiryId, 'perm-A');
        const staleResReopened = await staleSaveA1(permA1, validExpiry7d);
        await harness.flush();
        assert.equal(staleResReopened, false);
        assert.equal(patchCalls, 0);
        assert.equal(harness.current.editingExpiryId, 'perm-A');
        harness.unmount();
      }
    );
  }

  // (f) R4-P3-01: PermissionsModal unavailable banner includes a reload button
  {
    const modalSrc = fs.readFileSync(
      path.join(process.cwd(), 'src/components/PermissionsModal.tsx'),
      'utf8'
    );
    assert.match(modalSrc, /data-testid="permissions-policy-unavailable-reload-button"/);
  }
});
