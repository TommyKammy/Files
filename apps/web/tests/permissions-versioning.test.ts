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

test('grantPermission sends expectedVersion and Idempotency-Key; revokePermission appends expectedVersion query param and Idempotency-Key', async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string; body: string | null; idempotencyKey: string | null }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    calls.push({
      url: String(input),
      method: init?.method ?? 'GET',
      body: typeof init?.body === 'string' ? init.body : null,
      idempotencyKey: headers.get('Idempotency-Key'),
    });
    return new Response(JSON.stringify({ ok: true, version: 2 }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    await grantPermission(
      {
        targetType: 'folder',
        targetId: 'fld-1',
        granteeType: 'user',
        granteeId: 'usr-1',
        role: 'editor',
        expectedPermissionId: 'perm-1',
        expectedVersion: 1,
      },
      { idempotencyKey: 'key-grant-1' }
    );
    await revokePermission('perm-1', { expectedVersion: 2, idempotencyKey: 'key-revoke-1' });
    await revokePermission('perm-2');
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(calls.length, 3);
  assert.equal(calls[0]!.method, 'POST');
  assert.equal(calls[0]!.url, '/api/permissions');
  assert.equal(calls[0]!.idempotencyKey, 'key-grant-1');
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
  assert.equal(calls[1]!.idempotencyKey, 'key-revoke-1');
  assert.equal(calls[2]!.method, 'DELETE');
  assert.equal(calls[2]!.url, '/api/permissions/perm-2');
  assert.match(calls[2]!.idempotencyKey ?? '', /^[\x21-\x7e]{1,128}$/);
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

test('C-07b: usePermissionsModal reuses Idempotency-Key across retryable 5xx failure and mints fresh key after success, 409, or input change', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const reactRuntime = createMockReact();
  let keyCounter = 0;
  const grantKeys: string[] = [];
  const revokeKeys: string[] = [];
  const updateKeys: string[] = [];
  let grantAttempt = 0;
  let revokeAttempt = 0;
  let updateAttempt = 0;
  const futureIso = new Date(Date.now() + 10 * 86_400_000).toISOString().slice(0, 16);

  const permEntry = {
    id: 'perm-idem-1',
    targetType: 'folder' as const,
    targetId: 'fld-idem',
    granteeType: 'user' as const,
    granteeId: 'usr-member',
    granteeName: 'Member',
    granteeEmail: 'member@example.com',
    granteeUserType: 'member' as const,
    role: 'viewer' as const,
    version: 1,
    expiresAt: null,
    inherited: false,
    sourceName: null,
    grantedBy: 'usr-owner',
    createdAt: '2026-12-01T00:00:00.000Z',
  };

  await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
    {
      react: reactRuntime.react,
      '@/lib/files-api': {
        ApiClientError,
        createIdempotencyKey: () => `idem-key-${++keyCounter}`,
        registerAuthPurgeHook: () => () => undefined,
        listPermissions: async () => ({
          targetType: 'folder',
          targetId: 'fld-idem',
          effectiveRole: 'owner',
          capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
          advancedRolesEnabled: false,
          externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
          canManage: true,
          canInvite: true,
          grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
          effectiveBreakdown: [],
          permissions: [permEntry],
        }),
        grantPermission: async (_payload: unknown, options?: { idempotencyKey?: string }) => {
          grantKeys.push(options?.idempotencyKey ?? '');
          grantAttempt += 1;
          if (grantAttempt === 1) {
            throw new ApiClientError(503, 'transient outage', 'AUDIT_CAPACITY_HALT');
          }
          if (grantAttempt === 4) {
            throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
          }
          return { ok: true, version: 1 };
        },
        revokePermission: async (_id: string, options?: { idempotencyKey?: string }) => {
          revokeKeys.push(options?.idempotencyKey ?? '');
          revokeAttempt += 1;
          if (revokeAttempt === 1) {
            throw new ApiClientError(502, 'gateway timeout', 'BAD_GATEWAY');
          }
          return { ok: true };
        },
        updatePermission: async (
          _id: string,
          _payload: unknown,
          options?: { idempotencyKey?: string }
        ) => {
          updateKeys.push(options?.idempotencyKey ?? '');
          updateAttempt += 1;
          if (updateAttempt === 1) {
            throw new TypeError('network reset');
          }
          return { ok: true, id: 'perm-idem-1', version: 2 };
        },
        searchPrincipals: async () => ({ principals: [] }),
        updateFolderInvitePolicy: async () => ({}),
      },
    },
    path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
    async (mod) => {
      const harness = mountHook(
        () =>
          mod.usePermissionsModal({
            targetType: 'folder',
            targetId: 'fld-idem',
            effectiveRole: 'owner',
          }),
        undefined,
        reactRuntime
      );
      await harness.flush();

      const fakeEvent = { preventDefault: () => undefined } as React.FormEvent;
      harness.current.setSelectedPrincipal({
        type: 'user',
        id: 'usr-new',
        name: 'New User',
        email: 'new@example.com',
        userType: 'member',
      });
      harness.current.setRole('viewer');
      await harness.flush();

      // 1) Transient 503 followed by retry with identical input -> SAME Idempotency-Key
      await harness.current.handleGrant(fakeEvent);
      await harness.flush();
      await harness.current.handleGrant(fakeEvent);
      await harness.flush();
      assert.equal(grantKeys[0], grantKeys[1]);

      // 2) After success, a brand-new grant uses a FRESH Idempotency-Key
      harness.current.setSelectedPrincipal({
        type: 'user',
        id: 'usr-new',
        name: 'New User',
        email: 'new@example.com',
        userType: 'member',
      });
      harness.current.setRole('editor');
      await harness.flush();
      await harness.current.handleGrant(fakeEvent);
      await harness.flush();
      assert.notEqual(grantKeys[2], grantKeys[1]);

      // 3) After 409 conflict, next grant attempt uses a FRESH Idempotency-Key
      harness.current.setSelectedPrincipal({
        type: 'user',
        id: 'usr-new',
        name: 'New User',
        email: 'new@example.com',
        userType: 'member',
      });
      harness.current.setRole('editor');
      await harness.flush();
      await harness.current.handleGrant(fakeEvent);
      await harness.flush();
      await harness.current.handleGrant(fakeEvent);
      await harness.flush();
      assert.notEqual(grantKeys[4], grantKeys[3]);

      // 4) Revoke transient 502 retry reuses SAME key
      await harness.current.handleRevoke(permEntry);
      await harness.flush();
      await harness.current.handleRevoke(permEntry);
      await harness.flush();
      assert.equal(revokeKeys[0], revokeKeys[1]);

      // 5) Update expiry network retry reuses SAME key
      harness.current.beginEditExpiry(permEntry);
      await harness.flush();
      await harness.current.handleUpdateExpiry(permEntry, futureIso);
      await harness.flush();
      await harness.current.handleUpdateExpiry(permEntry, futureIso);
      await harness.flush();
      assert.equal(updateKeys[0], updateKeys[1]);

      harness.unmount();
    }
  );
});

test('P1-02 (C-07b): lost grant response retains retry key across unrelated revoke reload and prevents resurrection, while grant->revoke->re-share mints fresh key', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const reactRuntime = createMockReact();
  let keyCounter = 0;
  const grantKeys: string[] = [];
  const serverIdem = new Map<string, { permId: string }>();
  const activePerms = new Map<string, {
    id: string;
    targetType: 'folder';
    targetId: string;
    granteeType: 'user';
    granteeId: string;
    granteeName: string;
    granteeEmail: string;
    granteeUserType: 'member';
    role: 'viewer';
    version: number;
    expiresAt: null;
    inherited: false;
    sourceName: null;
    grantedBy: string;
    createdAt: string;
  }>([
    [
      'perm-b',
      {
        id: 'perm-b',
        targetType: 'folder',
        targetId: 'fld-p102',
        granteeType: 'user',
        granteeId: 'usr-b',
        granteeName: 'User B',
        granteeEmail: 'b@example.com',
        granteeUserType: 'member',
        role: 'viewer',
        version: 1,
        expiresAt: null,
        inherited: false,
        sourceName: null,
        grantedBy: 'usr-owner',
        createdAt: '2026-12-01T00:00:00.000Z',
      },
    ],
  ]);
  let loseNextGrantResponse = true;
  let permSeq = 0;

  await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
    {
      react: reactRuntime.react,
      '@/lib/files-api': {
        ApiClientError,
        createIdempotencyKey: () => `p102-k-${++keyCounter}`,
        registerAuthPurgeHook: () => () => undefined,
        listPermissions: async () => ({
          targetType: 'folder',
          targetId: 'fld-p102',
          effectiveRole: 'owner',
          capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
          advancedRolesEnabled: false,
          externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
          canManage: true,
          canInvite: true,
          grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
          effectiveBreakdown: [],
          permissions: [...activePerms.values()],
        }),
        grantPermission: async (
          payload: { granteeId: string; role: 'viewer' },
          options?: { idempotencyKey?: string }
        ) => {
          const key = options?.idempotencyKey ?? '';
          grantKeys.push(key);
          const replay = serverIdem.get(key);
          if (replay) {
            // Replay after third-party revoke MUST NOT resurrect permission.
            return { ok: true, id: replay.permId, version: null, permission: null };
          }
          const permId = `perm-a-${++permSeq}`;
          activePerms.set(permId, {
            id: permId,
            targetType: 'folder',
            targetId: 'fld-p102',
            granteeType: 'user',
            granteeId: payload.granteeId,
            granteeName: payload.granteeId,
            granteeEmail: `${payload.granteeId}@example.com`,
            granteeUserType: 'member',
            role: payload.role,
            version: 1,
            expiresAt: null,
            inherited: false,
            sourceName: null,
            grantedBy: 'usr-owner',
            createdAt: '2026-12-01T00:00:00.000Z',
          });
          serverIdem.set(key, { permId });
          if (loseNextGrantResponse) {
            loseNextGrantResponse = false;
            throw new TypeError('connection dropped after commit');
          }
          return { ok: true, id: permId, version: 1 };
        },
        revokePermission: async (id: string) => {
          activePerms.delete(id);
          return { ok: true };
        },
        updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
        searchPrincipals: async () => ({ principals: [] }),
        updateFolderInvitePolicy: async () => ({}),
      },
    },
    path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
    async (mod) => {
      const harness = mountHook(
        () =>
          mod.usePermissionsModal({
            targetType: 'folder',
            targetId: 'fld-p102',
            effectiveRole: 'owner',
          }),
        undefined,
        reactRuntime
      );
      await harness.flush();
      const fakeEvent = { preventDefault: () => undefined } as React.FormEvent;

      // Step 1-2: Grant A with K1 commits server-side, response lost client-side.
      harness.current.setSelectedPrincipal({
        type: 'user',
        id: 'usr-a',
        name: 'User A',
        email: 'a@example.com',
        userType: 'member',
      });
      harness.current.setRole('viewer');
      await harness.flush();
      await harness.current.handleGrant(fakeEvent);
      await harness.flush();
      assert.equal(grantKeys[0], 'p102-k-1');

      // Step 3: Third party revokes A.
      for (const [pid, entry] of [...activePerms.entries()]) {
        if (entry.granteeId === 'usr-a') activePerms.delete(pid);
      }

      // Step 4-5: Unrelated revoke B succeeds and auto-reloads permission list.
      const permB = harness.current.permissions.find((p) => p.id === 'perm-b')!;
      await harness.current.handleRevoke(permB);
      await harness.flush();

      // Step 6: Retry grant A -> MUST reuse K1 and NOT resurrect A!
      await harness.current.handleGrant(fakeEvent);
      await harness.flush();
      assert.equal(grantKeys[1], 'p102-k-1');
      assert.equal(
        [...activePerms.values()].filter((p) => p.granteeId === 'usr-a').length,
        0
      );

      // Now test genuine grant -> revoke -> re-share with identical input mints FRESH key.
      harness.current.setSelectedPrincipal({
        type: 'user',
        id: 'usr-c',
        name: 'User C',
        email: 'c@example.com',
        userType: 'member',
      });
      harness.current.setRole('viewer');
      await harness.flush();
      await harness.current.handleGrant(fakeEvent);
      await harness.flush();
      const firstCKey = grantKeys[2];
      const permC = harness.current.permissions.find((p) => p.granteeId === 'usr-c')!;
      assert.ok(permC);

      await harness.current.handleRevoke(permC);
      await harness.flush();

      harness.current.setSelectedPrincipal({
        type: 'user',
        id: 'usr-c',
        name: 'User C',
        email: 'c@example.com',
        userType: 'member',
      });
      harness.current.setRole('viewer');
      await harness.flush();
      await harness.current.handleGrant(fakeEvent);
      await harness.flush();
      const secondCKey = grantKeys[3];
      assert.notEqual(secondCKey, firstCKey);
      assert.equal(
        [...activePerms.values()].filter((p) => p.granteeId === 'usr-c').length,
        1
      );

      harness.unmount();
    }
  );
});

test('R2 P1-01 & P2-01 (C-07b): pins initial payload+key across reloads for update/create retries, clears pending grant intents on explicit revoke, and surfaces deleted replay notices', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const futureIso = new Date(Date.now() + 10 * 86_400_000).toISOString().slice(0, 16);

  // (a) R2 P1-01: Existing permission update (PA, v1) loses response -> third-party revokes PA ->
  //     unrelated B revoke triggers reload -> retry A MUST reuse K1 + original payload (PA, v1),
  //     NOT K3 + expectedVersion: 0; deleted replay surfaces conflictNotice without auto-regranting.
  {
    const reactRuntime = createMockReact();
    let keyCounter = 0;
    const sentGrants: Array<{ key: string; payload: Record<string, unknown> }> = [];
    const serverIdem = new Map<string, string>();
    const activePerms = new Map<string, Record<string, unknown>>([
      [
        'perm-a',
        {
          id: 'perm-a',
          targetType: 'folder',
          targetId: 'fld-r2p101',
          granteeType: 'user',
          granteeId: 'usr-a',
          granteeName: 'User A',
          granteeEmail: 'a@example.com',
          granteeUserType: 'member',
          role: 'viewer',
          version: 1,
          expiresAt: null,
          inherited: false,
          sourceName: null,
          grantedBy: 'usr-owner',
          createdAt: '2026-12-01T00:00:00.000Z',
        },
      ],
      [
        'perm-b',
        {
          id: 'perm-b',
          targetType: 'folder',
          targetId: 'fld-r2p101',
          granteeType: 'user',
          granteeId: 'usr-b',
          granteeName: 'User B',
          granteeEmail: 'b@example.com',
          granteeUserType: 'member',
          role: 'viewer',
          version: 1,
          expiresAt: null,
          inherited: false,
          sourceName: null,
          grantedBy: 'usr-owner',
          createdAt: '2026-12-01T00:00:00.000Z',
        },
      ],
    ]);
    let loseNext = true;

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r2-upd-k-${++keyCounter}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r2p101',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [...activePerms.values()],
          }),
          grantPermission: async (
            payload: Record<string, unknown>,
            options?: { idempotencyKey?: string }
          ) => {
            const key = options?.idempotencyKey ?? '';
            sentGrants.push({ key, payload: { ...payload } });
            const existingId = serverIdem.get(key);
            if (existingId) {
              if (!activePerms.has(existingId)) {
                return {
                  ok: true,
                  replayed: true,
                  currentState: 'deleted',
                  id: existingId,
                  version: null,
                  permission: null,
                };
              }
              return {
                ok: true,
                replayed: true,
                currentState: 'active',
                id: existingId,
                version: 2,
                permission: activePerms.get(existingId),
              };
            }
            const id = String(payload.expectedPermissionId ?? 'perm-new');
            activePerms.set(id, {
              id,
              targetType: 'folder',
              targetId: 'fld-r2p101',
              granteeType: 'user',
              granteeId: payload.granteeId,
              granteeName: String(payload.granteeId),
              granteeEmail: `${String(payload.granteeId)}@example.com`,
              granteeUserType: 'member',
              role: payload.role,
              version: 2,
              expiresAt: null,
              inherited: false,
              sourceName: null,
              grantedBy: 'usr-owner',
              createdAt: '2026-12-01T00:00:00.000Z',
            });
            serverIdem.set(key, id);
            if (loseNext) {
              loseNext = false;
              throw new TypeError('connection dropped');
            }
            return { ok: true, id, version: 2 };
          },
          revokePermission: async (id: string) => {
            activePerms.delete(id);
            return { ok: true };
          },
          updatePermission: async () => ({
            ok: true,
            replayed: true,
            currentState: 'deleted',
            id: 'perm-a',
            version: null,
            permission: null,
          }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r2p101',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await harness.flush();
        const fakeEvent = { preventDefault: () => undefined } as React.FormEvent;

        harness.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        harness.current.setRole('editor');
        await harness.flush();

        // First call updates perm-a v1 -> v2 with r2-upd-k-1, response lost.
        await harness.current.handleGrant(fakeEvent);
        await harness.flush();
        assert.equal(sentGrants[0]?.key, 'r2-upd-k-1');
        assert.equal(sentGrants[0]?.payload.expectedPermissionId, 'perm-a');
        assert.equal(sentGrants[0]?.payload.expectedVersion, 1);

        // Third party revokes perm-a; unrelated perm-b revoke auto-reloads list.
        activePerms.delete('perm-a');
        const permB = harness.current.permissions.find((p) => p.id === 'perm-b')!;
        await harness.current.handleRevoke(permB);
        await harness.flush();

        // Retry A with same inputs -> MUST reuse r2-upd-k-1 AND original (perm-a, v1)!
        await harness.current.handleGrant(fakeEvent);
        await harness.flush();
        assert.equal(sentGrants[1]?.key, 'r2-upd-k-1');
        assert.equal(sentGrants[1]?.payload.expectedPermissionId, 'perm-a');
        assert.equal(sentGrants[1]?.payload.expectedVersion, 1);
        assert.equal(activePerms.has('perm-a'), false);
        assert.equal(activePerms.has('perm-new'), false);
        assert.match(harness.current.conflictNotice ?? '', /取り消されています/);

        harness.unmount();
      }
    );
  }

  // (b) R2 P1-01 (create -> lost response -> reload shows PA v1 -> retry A keeps K1 + expectedVersion: 0)
  //     AND R2 P2-01 (explicit revoke PA -> re-share A mints FRESH key + handleUpdateExpiry deleted replay notice).
  {
    const reactRuntime = createMockReact();
    let keyCounter = 0;
    const sentGrants: Array<{ key: string; payload: Record<string, unknown> }> = [];
    const serverIdem = new Map<string, string>();
    const activePerms = new Map<string, Record<string, unknown>>();
    let loseNext = true;
    let seq = 0;

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r2-crt-k-${++keyCounter}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r2p201',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [...activePerms.values()],
          }),
          grantPermission: async (
            payload: Record<string, unknown>,
            options?: { idempotencyKey?: string }
          ) => {
            const key = options?.idempotencyKey ?? '';
            sentGrants.push({ key, payload: { ...payload } });
            const existingId = serverIdem.get(key);
            if (existingId) {
              if (!activePerms.has(existingId)) {
                return {
                  ok: true,
                  replayed: true,
                  currentState: 'deleted',
                  id: existingId,
                  version: null,
                  permission: null,
                };
              }
              return {
                ok: true,
                replayed: true,
                currentState: 'active',
                id: existingId,
                version: 1,
                permission: activePerms.get(existingId),
              };
            }
            const id = `perm-crt-${++seq}`;
            activePerms.set(id, {
              id,
              targetType: 'folder',
              targetId: 'fld-r2p201',
              granteeType: 'user',
              granteeId: payload.granteeId,
              granteeName: String(payload.granteeId),
              granteeEmail: `${String(payload.granteeId)}@example.com`,
              granteeUserType: 'member',
              role: payload.role,
              version: 1,
              expiresAt: null,
              inherited: false,
              sourceName: null,
              grantedBy: 'usr-owner',
              createdAt: '2026-12-01T00:00:00.000Z',
            });
            serverIdem.set(key, id);
            if (loseNext) {
              loseNext = false;
              throw new TypeError('connection dropped');
            }
            return { ok: true, id, version: 1 };
          },
          revokePermission: async (id: string) => {
            activePerms.delete(id);
            return { ok: true };
          },
          updatePermission: async () => ({
            ok: true,
            replayed: true,
            currentState: 'deleted',
            id: 'perm-crt-1',
            version: null,
            permission: null,
          }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r2p201',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await harness.flush();
        const fakeEvent = { preventDefault: () => undefined } as React.FormEvent;

        harness.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        harness.current.setRole('viewer');
        await harness.flush();

        // 1) Initial create loses response, but server committed perm-crt-1 (v1).
        await harness.current.handleGrant(fakeEvent);
        await harness.flush();
        assert.equal(sentGrants[0]?.key, 'r2-crt-k-1');
        assert.equal(sentGrants[0]?.payload.expectedVersion, 0);

        // 2) Reload reveals perm-crt-1 (v1).
        await harness.current.reloadPermissions();
        await harness.flush();

        // 3) Retry A -> MUST keep r2-crt-k-1 AND expectedVersion: 0 (no version 1->2 bump!).
        await harness.current.handleGrant(fakeEvent);
        await harness.flush();
        assert.equal(sentGrants[1]?.key, 'r2-crt-k-1');
        assert.equal(sentGrants[1]?.payload.expectedVersion, 0);
        assert.equal(sentGrants[1]?.payload.expectedPermissionId, undefined);
        assert.equal((activePerms.get('perm-crt-1') as { version?: number } | undefined)?.version, 1);

        // 4) R2 P2-01 & R7 P2-01: Simulate a lost create followed by reload + explicit revoke
        //    -> stale pre-revoke handleGrant MUST be blocked; explicit re-share mints fresh key.
        loseNext = true;
        harness.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-d',
          name: 'User D',
          email: 'd@example.com',
          userType: 'member',
        });
        harness.current.setRole('viewer');
        await harness.flush();
        const staleHandleGrantForD = harness.current.handleGrant;
        await harness.current.handleGrant(fakeEvent);
        await harness.flush();
        const lostKeyForD = sentGrants[2]?.key;

        await harness.current.reloadPermissions();
        await harness.flush();
        const permD = harness.current.permissions.find((p) => p.granteeId === 'usr-d')!;
        assert.ok(permD);
        await harness.current.handleRevoke(permD);
        await harness.flush();
        assert.equal(harness.current.selectedPrincipal, null);
        assert.equal(
          [...activePerms.values()].filter((p) => p.granteeId === 'usr-d').length,
          0
        );

        // Stale pre-revoke handleGrant MUST make 0 additional calls and MUST NOT recreate share!
        await staleHandleGrantForD(fakeEvent);
        await harness.flush();
        assert.equal(sentGrants.length, 3);
        assert.equal(
          [...activePerms.values()].filter((p) => p.granteeId === 'usr-d').length,
          0
        );

        // Re-share usr-d with same role -> MUST mint FRESH key (!== lostKeyForD) and succeed!
        harness.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-d',
          name: 'User D',
          email: 'd@example.com',
          userType: 'member',
        });
        harness.current.setRole('viewer');
        await harness.flush();
        await harness.current.handleGrant(fakeEvent);
        await harness.flush();
        assert.notEqual(sentGrants[3]?.key, lostKeyForD);
        assert.equal(
          [...activePerms.values()].filter((p) => p.granteeId === 'usr-d').length,
          1
        );

        // 5) R2 P2-01: handleUpdateExpiry deleted replay surfaces conflictNotice.
        const permA = harness.current.permissions.find((p) => p.id === 'perm-crt-1')!;
        harness.current.beginEditExpiry(permA);
        await harness.flush();
        await harness.current.handleUpdateExpiry(permA, futureIso);
        await harness.flush();
        assert.match(harness.current.conflictNotice ?? '', /取り消されています/);

        harness.unmount();
      }
    );
  }
});

test('R3 P1-01, P1-02, P2-01, P2-02 (C-07b): snapshots revoke cleanup, preserves expiry across generic 503, clears pending keys on HTTP 200 downgrade, notifies diverged active replay, and keeps deleted replay notice across transient reload failures', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const { localDateTimeInputToIso } = await import('@/lib/external-share-expiry');
  const futureLocal = new Date(Date.now() + 10 * 86_400_000).toISOString().slice(0, 16);
  const expectedIso = localDateTimeInputToIso(futureLocal);
  assert.ok(expectedIso);

  const makeEntry = (
    id: string,
    granteeId: string,
    role: 'viewer' | 'editor',
    version: number,
    expiresAt: string | null = null
  ) => ({
    id,
    targetType: 'folder' as const,
    targetId: 'fld-r3',
    granteeType: 'user' as const,
    granteeId,
    granteeName: granteeId,
    granteeEmail: `${granteeId}@example.com`,
    granteeUserType: 'member' as const,
    role,
    version,
    expiresAt,
    inherited: false,
    sourceName: null,
    grantedBy: 'usr-owner',
    createdAt: '2026-12-01T00:00:00.000Z',
  });

  // (a) R3 P1-01: delayed revoke P1 success MUST NOT clear grant K3 created after revoke started
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    const sentGrants: Array<{ key: string; payload: Record<string, unknown> }> = [];
    let rows = [makeEntry('P1', 'usr-a', 'viewer', 1)];
    let resolveRevokeP1!: () => void;
    let loseNextGrant = true;

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r3-p101-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r3',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [...rows],
          }),
          revokePermission: async () =>
            new Promise<{ ok: boolean }>((res) => {
              resolveRevokeP1 = () => res({ ok: true });
            }),
          grantPermission: async (
            payload: Record<string, unknown>,
            options?: { idempotencyKey?: string }
          ) => {
            sentGrants.push({ key: options?.idempotencyKey ?? '', payload: { ...payload } });
            if (loseNextGrant) {
              loseNextGrant = false;
              throw new TypeError('lost response');
            }
            return {
              ok: true,
              replayed: true,
              currentState: 'deleted',
              id: 'P2',
              version: null,
              permission: null,
            };
          },
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r3',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        // Start revoke P1 (hangs in flight).
        const revokePromise = h.current.handleRevoke(h.current.permissions[0]!);
        await h.flush();

        // List reload shows P1 removed.
        rows = [];
        await h.current.reloadPermissions();
        await h.flush();

        // User grants usr-a again (new share P2 with key K2), response lost.
        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        await h.flush();
        await h.current.handleGrant(ev);
        await h.flush();
        const newGrantKey = sentGrants[0]?.key;
        assert.ok(newGrantKey);

        // Delayed revoke P1 finishes now -> MUST NOT wipe newGrantKey!
        resolveRevokeP1();
        await revokePromise;
        await h.flush();

        // Retry grant usr-a -> MUST reuse newGrantKey with expectedVersion: 0!
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(sentGrants[1]?.key, newGrantKey);
        assert.equal(sentGrants[1]?.payload.expectedVersion, 0);
        h.unmount();
      }
    );
  }

  // (b) R3 P1-02: Generic 503 preserves grantExpiresAtLocal, blocks retry while unavailable,
  //     and after reload reuses original K1 + (P1, v1, expiresAt) even if P1 was revoked.
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    const sentGrants: Array<{ key: string; payload: Record<string, unknown> }> = [];
    let rows = [makeEntry('P1', 'usr-a', 'viewer', 1)];
    let first503 = true;

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r3-p102-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r3',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [...rows],
          }),
          grantPermission: async (
            payload: Record<string, unknown>,
            options?: { idempotencyKey?: string }
          ) => {
            sentGrants.push({ key: options?.idempotencyKey ?? '', payload: { ...payload } });
            if (first503) {
              first503 = false;
              throw new ApiClientError(503, 'temp unavailable', 'UNAVAILABLE');
            }
            return {
              ok: true,
              replayed: true,
              currentState: 'deleted',
              id: 'P1',
              version: null,
              permission: null,
            };
          },
          revokePermission: async () => ({ ok: true }),
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r3',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('editor');
        h.current.setGrantExpiresAtLocal(futureLocal);
        await h.flush();

        // 1) Generic 503 -> policyState becomes unavailable, expiry draft MUST be preserved.
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(h.current.externalShareExpiryPolicyState, 'unavailable');
        assert.equal(h.current.grantExpiresAtLocal, futureLocal);
        assert.equal(sentGrants.length, 1);

        // 2) Retry while unavailable with non-empty expiry draft is blocked locally.
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(sentGrants.length, 1);

        // 3) Third party revokes P1; reload restores policy.
        rows = [];
        await h.current.reloadPermissions();
        await h.flush();
        assert.equal(h.current.grantExpiresAtLocal, futureLocal);

        // 4) Retry without retyping -> MUST reuse K1 + (P1, v1, expiresAt)!
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(sentGrants.length, 2);
        assert.equal(sentGrants[1]?.key, sentGrants[0]?.key);
        assert.equal(sentGrants[1]?.payload.expectedPermissionId, 'P1');
        assert.equal(sentGrants[1]?.payload.expectedVersion, 1);
        assert.equal(sentGrants[1]?.payload.expiresAt, expectedIso);
        h.unmount();
      }
    );
  }

  // (c) R3 P2-01: HTTP 200 role downgrade clears pending grant intents; diverged active replay notifies.
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    const sentGrants: Array<{ key: string; payload: Record<string, unknown> }> = [];
    let callerDowngraded = false;
    let grantMode: 'lose' | 'diverged' = 'lose';

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r3-p201-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r3',
            effectiveRole: callerDowngraded ? 'viewer' : 'owner',
            capabilities: callerDowngraded
              ? ['permission.view']
              : ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: !callerDowngraded,
            canInvite: !callerDowngraded,
            grantableRoles: callerDowngraded
              ? []
              : ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [],
          }),
          grantPermission: async (
            payload: Record<string, unknown>,
            options?: { idempotencyKey?: string }
          ) => {
            sentGrants.push({ key: options?.idempotencyKey ?? '', payload: { ...payload } });
            if (grantMode === 'lose') {
              throw new TypeError('lost response');
            }
            return {
              ok: true,
              replayed: true,
              currentState: 'active',
              id: 'P-div',
              version: 2,
              permission: makeEntry('P-div', 'usr-a', 'viewer', 2),
            };
          },
          revokePermission: async () => ({ ok: true }),
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r3',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('editor');
        await h.flush();
        await h.current.handleGrant(ev);
        await h.flush();
        const firstKey = sentGrants[0]?.key;

        // HTTP 200 downgrade to viewer -> clears pending grant intents.
        callerDowngraded = true;
        await h.current.reloadPermissions();
        await h.flush();

        // Re-promoted to owner -> new grant MUST mint fresh key (!== firstKey).
        callerDowngraded = false;
        grantMode = 'diverged';
        await h.current.reloadPermissions();
        await h.flush();
        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('editor');
        await h.flush();
        await h.current.handleGrant(ev);
        await h.flush();
        assert.notEqual(sentGrants[1]?.key, firstKey);
        assert.match(h.current.conflictNotice ?? '', /変更されています/);
        h.unmount();
      }
    );
  }

  // (d) R3 P2-02: deleted replay notice survives transient reload 500 AND error-recovery reload
  {
    const reactRuntime = createMockReact();
    let failNextList = false;

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => 'r3-p202-k-1',
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => {
            if (failNextList) {
              failNextList = false;
              throw new ApiClientError(500, 'transient list failure', 'INTERNAL_ERROR');
            }
            return {
              targetType: 'folder',
              targetId: 'fld-r3',
              effectiveRole: 'owner',
              capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
              advancedRolesEnabled: false,
              externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
              canManage: true,
              canInvite: true,
              grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
              effectiveBreakdown: [],
              permissions: [],
            };
          },
          grantPermission: async () => {
            failNextList = true;
            return {
              ok: true,
              replayed: true,
              currentState: 'deleted',
              id: 'P-del',
              version: null,
              permission: null,
            };
          },
          revokePermission: async () => ({ ok: true }),
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r3',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        await h.flush();
        await h.current.handleGrant(ev);
        await h.flush();

        // Transient 500 occurred right after deleted replay -> notice MUST remain visible!
        assert.ok(h.current.error);
        assert.match(h.current.conflictNotice ?? '', /取り消されています/);

        // User clicks error-recovery reload button (clearPendingConflict: true) -> notice MUST survive!
        await h.current.reloadPermissions({ clearPendingConflict: true });
        await h.flush();
        assert.equal(h.current.error, null);
        assert.match(h.current.conflictNotice ?? '', /取り消されています/);

        // Next reload after user has seen the notice clears it cleanly.
        await h.current.reloadPermissions({ clearPendingConflict: true });
        await h.flush();
        assert.equal(h.current.conflictNotice, null);
        h.unmount();
      }
    );
  }
});

test('R4 P2-01, P2-02, P3-01, P3-02 (C-07b): merges concurrent conflict/disabled/replay notices, preserves replay notice on 409 reload failure, clears grantExpiryError on recovery, blocks stale handleGrant closures, and resets revoke/expiry keys on canManage downgrade', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const futureLocal = new Date(Date.now() + 10 * 86_400_000).toISOString().slice(0, 16);
  const futureLocal2 = new Date(Date.now() + 12 * 86_400_000).toISOString().slice(0, 16);

  const makeEntry = (
    id: string,
    granteeId: string,
    role: 'viewer' | 'editor',
    version: number,
    expiresAt: string | null = null
  ) => ({
    id,
    targetType: 'folder' as const,
    targetId: 'fld-r4',
    granteeType: 'user' as const,
    granteeId,
    granteeName: granteeId,
    granteeEmail: `${granteeId}@example.com`,
    granteeUserType: 'member' as const,
    role,
    version,
    expiresAt,
    inherited: false,
    sourceName: null,
    grantedBy: 'usr-owner',
    createdAt: '2026-12-01T00:00:00.000Z',
  });

  // (a) Delayed handleRevoke success preserves newer update-expiry key created after revoke started
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    const updateKeys: string[] = [];
    const entryA = makeEntry('perm-a', 'usr-a', 'viewer', 1);
    let resolveRevoke!: () => void;
    let firstUpdateFails = true;

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r4-snap-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r4',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [entryA],
          }),
          revokePermission: async () =>
            new Promise<{ ok: boolean }>((res) => {
              resolveRevoke = () => res({ ok: true });
            }),
          updatePermission: async (
            _id: string,
            _payload: unknown,
            options?: { idempotencyKey?: string }
          ) => {
            updateKeys.push(options?.idempotencyKey ?? '');
            if (firstUpdateFails) {
              firstUpdateFails = false;
              throw new TypeError('lost response');
            }
            return { ok: true, id: 'perm-a', version: 2 };
          },
          grantPermission: async () => ({ ok: true, version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r4',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();

        // Start revoke perm-a (hangs in flight, snapshots empty update-expiry map).
        const revokePromise = h.current.handleRevoke(entryA);
        await h.flush();

        // Start update-expiry on perm-a AFTER revoke began (lost response).
        h.current.beginEditExpiry(entryA);
        await h.flush();
        await h.current.handleUpdateExpiry(entryA, futureLocal);
        await h.flush();
        assert.equal(updateKeys.length, 1);

        // Delayed revoke finishes -> MUST NOT wipe update-expiry key minted after revoke started!
        resolveRevoke();
        await revokePromise;
        await h.flush();

        await h.current.handleUpdateExpiry(entryA, futureLocal);
        await h.flush();
        assert.equal(updateKeys[1], updateKeys[0]);
        h.unmount();
      }
    );
  }

  // (b) R4 P2-02: 409 VERSION_CONFLICT auto-reload where policy flips to disabled preserves BOTH notices
  {
    const reactRuntime = createMockReact();
    let policyMode: 'optional' | 'disabled' = 'optional';

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => 'r4-p202-k-1',
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r4',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: policyMode, maxDays: policyMode === 'disabled' ? null : 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [],
          }),
          grantPermission: async () => {
            policyMode = 'disabled';
            throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
          },
          revokePermission: async () => ({ ok: true }),
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r4',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        h.current.setGrantExpiresAtLocal(futureLocal);
        await h.flush();

        await h.current.handleGrant(ev);
        await h.flush();

        assert.equal(h.current.grantExpiresAtLocal, '');
        const notice = h.current.conflictNotice ?? '';
        const countOccurrences = (text: string, sub: string) =>
          text.split(sub).length - 1;
        assert.equal(countOccurrences(notice, '有効期限機能が無効化'), 1);
        assert.equal(countOccurrences(notice, '他のユーザーによって権限が変更'), 1);
        h.unmount();
      }
    );
  }

  // (c) R4 P2-01 & R5 P2-02 & R5 P3-02:
  //     (c1) replay notice survives concurrent edit-conflict on recovery AND truly-delayed revoke 409 reload 500
  //     (c2) concurrent grant deleted replay + update-expiry diverged active replay (each followed by list 500)
  //          BOTH survive and remain visible after clearPendingConflict recovery reload
  {
    const reactRuntime = createMockReact();
    let permBVersion = 1;
    let listShouldFail = false;
    let listCalls = 0;
    let revokeCalls = 0;
    let rejectRevoke!: (err: unknown) => void;

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => 'r4-p201-k-1',
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => {
            listCalls += 1;
            if (listShouldFail) {
              listShouldFail = false;
              throw new ApiClientError(500, 'list down', 'INTERNAL_ERROR');
            }
            return {
              targetType: 'folder',
              targetId: 'fld-r4',
              effectiveRole: 'owner',
              capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
              advancedRolesEnabled: false,
              externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
              canManage: true,
              canInvite: true,
              grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
              effectiveBreakdown: [],
              permissions: [makeEntry('perm-b', 'usr-b', 'viewer', permBVersion)],
            };
          },
          grantPermission: async () => {
            listShouldFail = true;
            return {
              ok: true,
              replayed: true,
              currentState: 'deleted',
              id: 'perm-a',
              version: null,
              permission: null,
            };
          },
          revokePermission: async () => {
            revokeCalls += 1;
            return new Promise<{ ok: boolean }>((_res, rej) => {
              rejectRevoke = rej;
            });
          },
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r4',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        const permB = h.current.permissions[0]!;
        h.current.beginEditExpiry(permB);
        await h.flush();

        // Start revoke BEFORE list 500 so it truly hits the API and stays pending in flight.
        const revokePromise = h.current.handleRevoke(permB);
        await h.flush();
        assert.equal(revokeCalls, 1);

        // Deleted replay + follow-up list 500 -> replay notice visible.
        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        await h.flush();
        await h.current.handleGrant(ev);
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /取り消されています/);

        // Now delayed revoke rejects 409 VERSION_CONFLICT and its reload fails 500 -> replay notice MUST survive!
        listShouldFail = true;
        rejectRevoke(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
        await revokePromise;
        await h.flush();
        assert.equal(revokeCalls, 1);
        assert.equal(listCalls, 3);
        assert.match(h.current.conflictNotice ?? '', /取り消されています/);

        // Recovery reload sees perm-b bumped to v2 -> BOTH replay notice AND edit conflict notice shown!
        permBVersion = 2;
        await h.current.reloadPermissions({ clearPendingConflict: true });
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /取り消されています/);
        assert.match(h.current.conflictNotice ?? '', /編集中の権限の有効期限が別の操作で更新/);
        h.unmount();
      }
    );

    // (c2) R5 P2-02 & R6 P2-02: concurrent grant deleted replay + update-expiry diverged active replay
    //      across ALL 4 combinations of follow-up list status (500/500, 500/200, 200/500, 200/200)
    const listModes: Array<['500' | '200', '500' | '200']> = [
      ['500', '500'],
      ['500', '200'],
      ['200', '500'],
      ['200', '200'],
    ];
    for (const [grantListMode, updateListMode] of listModes) {
      const reactRuntime2 = createMockReact();
      let seq2 = 0;
      let nextListStatus: '200' | '500' = '200';
      let resolveUpdateReplay!: (v: unknown) => void;
      const permB = makeEntry('perm-b', 'usr-b', 'viewer', 1);

      await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
        {
          react: reactRuntime2.react,
          '@/lib/files-api': {
            ApiClientError,
            createIdempotencyKey: () => `r5-p202-${grantListMode}-${updateListMode}-k-${++seq2}`,
            registerAuthPurgeHook: () => () => undefined,
            listPermissions: async () => {
              const status = nextListStatus;
              nextListStatus = '200';
              if (status === '500') {
                throw new ApiClientError(500, 'list down', 'INTERNAL_ERROR');
              }
              return {
                targetType: 'folder',
                targetId: 'fld-r5',
                effectiveRole: 'owner',
                capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
                advancedRolesEnabled: false,
                externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
                canManage: true,
                canInvite: true,
                grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
                effectiveBreakdown: [],
                permissions: [permB],
              };
            },
            grantPermission: async () => {
              nextListStatus = grantListMode;
              return {
                ok: true,
                replayed: true,
                currentState: 'deleted',
                id: 'perm-a',
                version: null,
                permission: null,
              };
            },
            updatePermission: async () =>
              new Promise((res) => {
                resolveUpdateReplay = res;
              }),
            revokePermission: async () => ({ ok: true }),
            searchPrincipals: async () => ({ principals: [] }),
            updateFolderInvitePolicy: async () => ({}),
          },
        },
        path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
        async (mod) => {
          const h = mountHook(
            () =>
              mod.usePermissionsModal({
                targetType: 'folder',
                targetId: 'fld-r5',
                effectiveRole: 'owner',
              }),
            undefined,
            reactRuntime2
          );
          await h.flush();
          const ev = { preventDefault: () => undefined } as React.FormEvent;

          // Start update-expiry first (stays pending in flight).
          h.current.beginEditExpiry(permB);
          await h.flush();
          const updatePromise = h.current.handleUpdateExpiry(permB, futureLocal);
          await h.flush();

          // Grant completes with deleted replay + grantListMode follow-up list.
          h.current.setSelectedPrincipal({
            type: 'user',
            id: 'usr-a',
            name: 'User A',
            email: 'a@example.com',
            userType: 'member',
          });
          h.current.setRole('viewer');
          await h.flush();
          await h.current.handleGrant(ev);
          await h.flush();
          assert.match(
            h.current.conflictNotice ?? '',
            /この共有操作はすでに実行済みでしたが/,
            `grant notice missing after grant (${grantListMode}/${updateListMode})`
          );

          // Now update-expiry completes with diverged active replay + updateListMode follow-up list.
          nextListStatus = updateListMode;
          resolveUpdateReplay({
            ok: true,
            replayed: true,
            currentState: 'active',
            id: 'perm-b',
            version: 2,
            permission: makeEntry('perm-b', 'usr-b', 'viewer', 2, '2030-01-01T00:00:00.000Z'),
          });
          await updatePromise;
          await h.flush();
          assert.match(
            h.current.conflictNotice ?? '',
            /この共有操作はすでに実行済みでしたが/,
            `grant notice lost after update (${grantListMode}/${updateListMode})`
          );
          assert.match(
            h.current.conflictNotice ?? '',
            /有効期限の更新操作はすでに実行済みで/,
            `update notice missing after update (${grantListMode}/${updateListMode})`
          );

          // Recovery reload (only when the latest list reload failed with 500) keeps BOTH notices visible.
          if (updateListMode === '500') {
            assert.notEqual(h.current.error, null);
            await h.current.reloadPermissions({ clearPendingConflict: true });
            await h.flush();
            assert.equal(h.current.error, null);
            assert.match(
              h.current.conflictNotice ?? '',
              /この共有操作はすでに実行済みでしたが/,
              `grant notice lost after recovery (${grantListMode}/${updateListMode})`
            );
            assert.match(
              h.current.conflictNotice ?? '',
              /有効期限の更新操作はすでに実行済みで/,
              `update notice lost after recovery (${grantListMode}/${updateListMode})`
            );
          } else {
            assert.equal(h.current.error, null);
          }

          // Subsequent manual clearPendingConflict reload clears BOTH shown notices cleanly.
          await h.current.reloadPermissions({ clearPendingConflict: true });
          await h.flush();
          assert.equal(
            h.current.conflictNotice,
            null,
            `notices did not clear on manual reload (${grantListMode}/${updateListMode})`
          );
          h.unmount();
        }
      );
    }
  }

  // (d) R4 P3-01, P3-02, R5 P2-01 & R6 P3-01: policy recovery clears grantExpiryError,
  //     stale pre-503 / pre-disabled handleGrant closures are blocked, and submitting unlocks cleanly
  {
    const reactRuntime = createMockReact();
    let grantCalls = 0;
    let grantKeySeq = 0;
    let policyMode: 'optional' | 'disabled' = 'optional';
    let nextGrantError: ApiClientError | null = new ApiClientError(503, 'temp down', 'UNAVAILABLE');

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r4-p3-k-${++grantKeySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r4',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: {
              mode: policyMode,
              maxDays: policyMode === 'disabled' ? null : 90,
            },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [],
          }),
          grantPermission: async () => {
            grantCalls += 1;
            if (nextGrantError) {
              throw nextGrantError;
            }
            return { ok: true, id: 'perm-new', version: 1 };
          },
          revokePermission: async () => ({ ok: true }),
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r4',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        h.current.setGrantExpiresAtLocal(futureLocal);
        await h.flush();

        // Capture pre-503 handleGrant closure before triggering 503.
        const stalePre503HandleGrant = h.current.handleGrant;
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(grantCalls, 1);

        // Invoking stale pre-503 closure MUST be blocked locally via live policy ref (R4 P3-02).
        await stalePre503HandleGrant(ev);
        await h.flush();
        assert.equal(grantCalls, 1);
        assert.ok(h.current.grantExpiryError);

        // Policy recovery via reload MUST clear stale grantExpiryError (R4 P3-01).
        await h.current.reloadPermissions();
        await h.flush();
        assert.equal(h.current.externalShareExpiryPolicyState, 'loaded');
        assert.equal(h.current.grantExpiryError, null);

        // R5 P2-01 & R6 P3-01: capture pre-disabled handleGrant closure, trigger 409 -> disabled reset,
        // invoke stale closure -> 0 extra calls, AND confirm submitting unlocked so a new grant sends!
        const stalePreDisabledHandleGrant = h.current.handleGrant;
        policyMode = 'disabled';
        nextGrantError = new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(grantCalls, 2);
        assert.equal(h.current.submitting, false);
        assert.equal(h.current.selectedPrincipal, null);
        assert.equal(h.current.grantExpiresAtLocal, '');

        await stalePreDisabledHandleGrant(ev);
        await h.flush();
        assert.equal(grantCalls, 2);

        // Selecting another user and submitting MUST work (submitting lock was released).
        nextGrantError = null;
        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-b',
          name: 'User B',
          email: 'b@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        await h.flush();
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(grantCalls, 3);
        assert.equal(h.current.submitting, false);
        h.unmount();
      }
    );
  }

  // (d2) R6 P2-01: deleted replay advances inviteDraftGenRef so stale handleGrant closure cannot re-create share
  {
    const reactRuntime = createMockReact();
    let grantKeySeq = 0;
    const grantCalls: Array<{ key: string; expectedVersion?: number }> = [];
    let grantPhase: 'lost' | 'deleted_replay' | 'recreate' = 'lost';

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r6-p201-k-${++grantKeySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r6',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [],
          }),
          grantPermission: async (
            payload: { expectedVersion?: number },
            options?: { idempotencyKey?: string }
          ) => {
            grantCalls.push({
              key: options?.idempotencyKey ?? '',
              expectedVersion: payload.expectedVersion,
            });
            if (grantPhase === 'lost') {
              grantPhase = 'deleted_replay';
              throw new TypeError('lost response');
            }
            if (grantPhase === 'deleted_replay') {
              grantPhase = 'recreate';
              return {
                ok: true,
                replayed: true,
                currentState: 'deleted',
                id: 'perm-a',
                version: null,
                permission: null,
              };
            }
            return { ok: true, id: 'perm-a-new', version: 1 };
          },
          revokePermission: async () => ({ ok: true }),
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r6',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        await h.flush();

        // 1. Initial grant fails with lost response (K1, expectedVersion: 0).
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(grantCalls.length, 1);
        const k1 = grantCalls[0]!.key;
        assert.equal(grantCalls[0]!.expectedVersion, 0);

        // 2. Capture handleGrant closure, retry -> deleted replay clears draft & advances inviteDraftGenRef.
        const staleHandleGrant = h.current.handleGrant;
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(grantCalls.length, 2);
        assert.equal(grantCalls[1]!.key, k1);
        assert.equal(h.current.selectedPrincipal, null);
        assert.equal(h.current.submitting, false);
        assert.match(h.current.conflictNotice ?? '', /取り消されています/);

        // 3. Invoking stale pre-deleted-replay handleGrant MUST make 0 additional API calls.
        await staleHandleGrant(ev);
        await h.flush();
        assert.equal(grantCalls.length, 2);

        // 4. Explicit re-selection and fresh submit MUST mint a new key (!== K1) and succeed.
        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        await h.flush();
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(grantCalls.length, 3);
        assert.notEqual(grantCalls[2]!.key, k1);
        assert.equal(grantCalls[2]!.expectedVersion, 0);
        assert.equal(h.current.submitting, false);
        h.unmount();
      }
    );
  }

  // (e) canManage loss & restore via HTTP 200 reload mints fresh keys for revoke and update-expiry
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    const revokeKeys: string[] = [];
    const updateKeys: string[] = [];
    let canManageNow = true;
    const entryA = makeEntry('perm-mgr', 'usr-a', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r4-mgr-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r4',
            effectiveRole: canManageNow ? 'owner' : 'viewer',
            capabilities: canManageNow
              ? ['permission.view', 'permission.invite', 'permission.manage']
              : ['permission.view'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: canManageNow,
            canInvite: canManageNow,
            grantableRoles: canManageNow
              ? ['owner', 'co_owner', 'editor', 'viewer', 'previewer']
              : [],
            effectiveBreakdown: [],
            permissions: [entryA],
          }),
          revokePermission: async (_id: string, options?: { idempotencyKey?: string }) => {
            revokeKeys.push(options?.idempotencyKey ?? '');
            throw new TypeError('lost response');
          },
          updatePermission: async (
            _id: string,
            _payload: unknown,
            options?: { idempotencyKey?: string }
          ) => {
            updateKeys.push(options?.idempotencyKey ?? '');
            throw new TypeError('lost response');
          },
          grantPermission: async () => ({ ok: true, version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r4',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();

        // Fail revoke & update-expiry transiently to keep keys pending.
        await h.current.handleRevoke(entryA);
        await h.flush();
        h.current.beginEditExpiry(entryA);
        await h.flush();
        await h.current.handleUpdateExpiry(entryA, futureLocal2);
        await h.flush();
        assert.equal(revokeKeys.length, 1);
        assert.equal(updateKeys.length, 1);

        // Lose canManage via HTTP 200 reload -> clears revoke & update-expiry pending maps.
        canManageNow = false;
        await h.current.reloadPermissions();
        await h.flush();

        // Restore canManage via HTTP 200 reload -> both MUST mint fresh keys!
        canManageNow = true;
        await h.current.reloadPermissions();
        await h.flush();
        await h.current.handleRevoke(entryA);
        await h.flush();
        h.current.beginEditExpiry(entryA);
        await h.flush();
        await h.current.handleUpdateExpiry(entryA, futureLocal2);
        await h.flush();

        assert.equal(revokeKeys.length, 2);
        assert.equal(updateKeys.length, 2);
        assert.ok(revokeKeys[0] && revokeKeys[1]);
        assert.ok(updateKeys[0] && updateKeys[1]);
        assert.notEqual(revokeKeys[1], revokeKeys[0]);
        assert.notEqual(updateKeys[1], updateKeys[0]);
        h.unmount();
      }
    );
  }
});

test('R8 (R7 P2-01, P2-02, P3-01, P3-02): revoke draft isolation, unified 409+replay notices, stale target reload guard, and HTTP 200 downgrade notice pruning', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const futureLocal = new Date(Date.now() + 10 * 86_400_000).toISOString().slice(0, 16);

  const makeEntry = (
    id: string,
    granteeId: string,
    role: 'viewer' | 'editor',
    version: number,
    expiresAt: string | null = null
  ) => ({
    id,
    targetType: 'folder' as const,
    targetId: 'fld-r8',
    granteeType: 'user' as const,
    granteeId,
    granteeName: granteeId,
    granteeEmail: `${granteeId}@example.com`,
    granteeUserType: 'member' as const,
    role,
    version,
    expiresAt,
    inherited: false,
    sourceName: null,
    grantedBy: 'usr-owner',
    createdAt: '2026-12-01T00:00:00.000Z',
  });

  // (a) R7 P2-01 non-interference:
  //     (i) revoking usr-d does NOT clear a draft for another user usr-e
  //     (ii) selecting usr-d anew while revoke(perm-d) is in flight preserves the new draft while blocking pre-revoke handleGrant
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    let grantCalls = 0;
    let resolveRevoke!: () => void;
    const permD = makeEntry('perm-d', 'usr-d', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r8-p201-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r8a',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [permD],
          }),
          grantPermission: async () => {
            grantCalls += 1;
            return { ok: true, id: 'perm-new', version: 1 };
          },
          revokePermission: async () =>
            new Promise<{ ok: boolean }>((res) => {
              resolveRevoke = () => res({ ok: true });
            }),
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r8a',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        // (i) Other user usr-e draft survives revoke(perm-d).
        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-e',
          name: 'User E',
          email: 'e@example.com',
          userType: 'member',
        });
        await h.flush();
        const revokePromise1 = h.current.handleRevoke(permD);
        await h.flush();
        resolveRevoke();
        await revokePromise1;
        await h.flush();
        assert.equal(h.current.selectedPrincipal?.id, 'usr-e');

        // (ii) Pre-revoke stale handleGrant for usr-d is blocked, while a fresh usr-d draft selected
        //      during in-flight revoke survives revoke completion.
        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-d',
          name: 'User D',
          email: 'd@example.com',
          userType: 'member',
        });
        await h.flush();
        const preRevokeHandleGrant = h.current.handleGrant;
        const revokePromise2 = h.current.handleRevoke(permD);
        await h.flush();

        // User explicitly creates a new draft for usr-d while revoke is in flight.
        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-d',
          name: 'User D',
          email: 'd@example.com',
          userType: 'member',
        });
        await h.flush();

        resolveRevoke();
        await revokePromise2;
        await h.flush();

        assert.equal(h.current.selectedPrincipal?.id, 'usr-d');
        await preRevokeHandleGrant(ev);
        await h.flush();
        assert.equal(grantCalls, 0);

        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(grantCalls, 1);
        h.unmount();
      }
    );
  }

  // (b) R7 P2-02: concurrent update-expiry 409 (GET 200 bumps perm-b v1->v2) followed by grant deleted replay (GET 200)
  //     MUST preserve ALL 3 notices (409 conflict, edit version-bump, grant deleted replay) until manual clear.
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    let permBVersion = 1;
    let resolveGrantReplay!: (v: unknown) => void;
    let rejectUpdate409!: (err: unknown) => void;
    const permB1 = makeEntry('perm-b', 'usr-b', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r8-p202-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r8b',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [makeEntry('perm-b', 'usr-b', 'viewer', permBVersion)],
          }),
          grantPermission: async () =>
            new Promise((res) => {
              resolveGrantReplay = res;
            }),
          updatePermission: async () =>
            new Promise((_res, rej) => {
              rejectUpdate409 = rej;
            }),
          revokePermission: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r8b',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        h.current.beginEditExpiry(permB1);
        await h.flush();

        // Start grant and update-expiry concurrently.
        const grantPromise = h.current.handleGrant(ev);
        const updatePromise = h.current.handleUpdateExpiry(permB1, futureLocal);
        await h.flush();

        // update-expiry fails 409 -> GET 200 sees perm-b bumped v1 -> v2.
        permBVersion = 2;
        rejectUpdate409(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
        await updatePromise;
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /他のユーザーによって権限が変更/);
        assert.match(h.current.conflictNotice ?? '', /編集中の権限の有効期限が別の操作で更新/);

        // grant completes with deleted replay -> GET 200 MUST keep ALL 3 notices!
        resolveGrantReplay({
          ok: true,
          replayed: true,
          currentState: 'deleted',
          id: 'perm-a',
          version: null,
          permission: null,
        });
        await grantPromise;
        await h.flush();
        const notice = h.current.conflictNotice ?? '';
        assert.match(notice, /他のユーザーによって権限が変更/);
        assert.match(notice, /編集中の権限の有効期限が別の操作で更新/);
        assert.match(notice, /この共有操作はすでに実行済みでしたが/);

        // Manual clearPendingConflict clears all 3 cleanly.
        await h.current.reloadPermissions({ clearPendingConflict: true });
        await h.flush();
        assert.equal(h.current.conflictNotice, null);
        h.unmount();
      }
    );
  }

  // (c) R7 P3-01: stale target-A reloadPermissions({ clearPendingConflict: true }) MUST return false
  //     and MUST NOT prune target-B's shown replay notice before target-B's concurrent replay finishes.
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    let resolveUpdateReplay!: (v: unknown) => void;
    const permB = makeEntry('perm-b', 'usr-b', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r8-p301-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async (_type: string, targetId: string) => ({
            targetType: 'folder',
            targetId,
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: targetId === 'fld-B' ? [permB] : [],
          }),
          grantPermission: async () => ({
            ok: true,
            replayed: true,
            currentState: 'deleted',
            id: 'perm-a',
            version: null,
            permission: null,
          }),
          updatePermission: async () =>
            new Promise((res) => {
              resolveUpdateReplay = res;
            }),
          revokePermission: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          (props: { targetId: string }) =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: props.targetId,
              effectiveRole: 'owner',
            }),
          { targetId: 'fld-A' },
          reactRuntime
        );
        await h.flush();
        const staleReloadTargetA = h.current.reloadPermissions;

        // Switch to target B.
        h.render({ targetId: 'fld-B' });
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.beginEditExpiry(permB);
        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        await h.flush();

        const updatePromise = h.current.handleUpdateExpiry(permB, futureLocal);
        await h.flush();
        await h.current.handleGrant(ev);
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);

        // Call stale target-A reloadPermissions({ clearPendingConflict: true }) -> MUST return false and NOT prune target B!
        assert.equal(await staleReloadTargetA({ clearPendingConflict: true }), false);
        await h.flush();

        // Complete target B's concurrent update-expiry replay -> BOTH notices MUST remain visible!
        resolveUpdateReplay({
          ok: true,
          replayed: true,
          currentState: 'active',
          id: 'perm-b',
          version: 2,
          permission: makeEntry('perm-b', 'usr-b', 'viewer', 2, '2030-01-01T00:00:00.000Z'),
        });
        await updatePromise;
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);
        assert.match(h.current.conflictNotice ?? '', /有効期限の更新操作はすでに実行済みで/);
        h.unmount();
      }
    );
  }

  // (d) R7 P3-02 & R8 P3-02: HTTP 200 downgrade selectively prunes grant vs manage notices
  //     and does not resurrect them on re-promotion
  {
    const reactRuntime = createMockReact();
    let canInviteNow = true;
    let canManageNow = true;
    let keySeq = 0;
    let resolveUpdateReplay!: (v: unknown) => void;
    const permB = makeEntry('perm-b', 'usr-b', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r8-p302-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r8d',
            effectiveRole: canManageNow ? 'owner' : 'viewer',
            capabilities: canManageNow
              ? ['permission.view', 'permission.invite', 'permission.manage']
              : canInviteNow
                ? ['permission.view', 'permission.invite']
                : ['permission.view'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: canManageNow,
            canInvite: canInviteNow,
            grantableRoles: canInviteNow
              ? ['owner', 'co_owner', 'editor', 'viewer', 'previewer']
              : [],
            effectiveBreakdown: [],
            permissions: [permB],
          }),
          grantPermission: async () => ({
            ok: true,
            replayed: true,
            currentState: 'deleted',
            id: 'perm-a',
            version: null,
            permission: null,
          }),
          updatePermission: async () =>
            new Promise((res) => {
              resolveUpdateReplay = res;
            }),
          revokePermission: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r8d',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        const createBothNotices = async () => {
          h.current.setSelectedPrincipal({
            type: 'user',
            id: 'usr-a',
            name: 'User A',
            email: 'a@example.com',
            userType: 'member',
          });
          h.current.setRole('viewer');
          h.current.beginEditExpiry(permB);
          await h.flush();
          // Start concurrently so neither mutation's start prunes the other's confirmed notice.
          const updatePromise = h.current.handleUpdateExpiry(permB, futureLocal);
          await h.flush();
          await h.current.handleGrant(ev);
          await h.flush();
          resolveUpdateReplay({
            ok: true,
            replayed: true,
            currentState: 'active',
            id: 'perm-b',
            version: 2,
            permission: makeEntry('perm-b', 'usr-b', 'viewer', 2, '2030-01-01T00:00:00.000Z'),
          });
          await updatePromise;
          await h.flush();
          assert.match(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);
          assert.match(h.current.conflictNotice ?? '', /有効期限の更新操作はすでに実行済みで/);
        };

        // 1) Lose canInvite only -> grant notice removed, manage notice kept.
        await createBothNotices();
        canInviteNow = false;
        canManageNow = true;
        await h.current.reloadPermissions();
        await h.flush();
        assert.doesNotMatch(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);
        assert.match(h.current.conflictNotice ?? '', /有効期限の更新操作はすでに実行済みで/);

        // 2) Restore both, re-create both notices, lose canManage only -> manage notice removed, grant notice kept.
        canInviteNow = true;
        canManageNow = true;
        await h.current.reloadPermissions();
        await h.flush();
        await createBothNotices();
        canInviteNow = true;
        canManageNow = false;
        await h.current.reloadPermissions();
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);
        assert.doesNotMatch(h.current.conflictNotice ?? '', /有効期限の更新操作はすでに実行済みで/);

        // 3) Lose both -> conflictNotice === null; re-promote -> stays null.
        canInviteNow = false;
        canManageNow = false;
        await h.current.reloadPermissions();
        await h.flush();
        assert.equal(h.current.conflictNotice, null);

        canInviteNow = true;
        canManageNow = true;
        await h.current.reloadPermissions();
        await h.flush();
        assert.equal(h.current.conflictNotice, null);
        h.unmount();
      }
    );
  }
});

test('R9 (R8 P2-01, P2-02, P3-01): draft edits to expiry/role advance generation during revoke, idempotent transient reload failure preserves confirmed conflicts across 500s and identical 409s, and unconfirmed conflicts stay hidden before GET succeeds', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const futureLocal = new Date(Date.now() + 10 * 86_400_000).toISOString().slice(0, 16);
  const makeEntry = (
    id: string,
    granteeId: string,
    role: 'viewer' | 'editor',
    version: number,
    expiresAt: string | null = null
  ) => ({
    id,
    targetType: 'folder' as const,
    targetId: 'fld-r9',
    granteeType: 'user' as const,
    granteeId,
    granteeName: granteeId,
    granteeEmail: `${granteeId}@example.com`,
    granteeUserType: 'member' as const,
    role,
    version,
    expiresAt,
    inherited: false,
    sourceName: null,
    grantedBy: 'usr-owner',
    createdAt: '2026-12-01T00:00:00.000Z',
  });

  // (a) R8 P2-01: expiry-only edit, role-only edit, and lost-response retry during in-flight revoke(perm-d)
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    const grantKeys: string[] = [];
    let loseNextGrant = false;
    let resolveRevoke!: () => void;
    const permD = makeEntry('perm-d', 'usr-d', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r9-p201-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => ({
            targetType: 'folder',
            targetId: 'fld-r9a',
            effectiveRole: 'owner',
            capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
            advancedRolesEnabled: false,
            externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
            canManage: true,
            canInvite: true,
            grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
            effectiveBreakdown: [],
            permissions: [permD],
          }),
          grantPermission: async (_payload: unknown, opts?: { idempotencyKey?: string }) => {
            grantKeys.push(opts?.idempotencyKey ?? '');
            if (loseNextGrant) {
              loseNextGrant = false;
              throw new TypeError('lost response');
            }
            return { ok: true, id: 'perm-new', version: 1 };
          },
          revokePermission: async () =>
            new Promise<{ ok: boolean }>((res) => {
              resolveRevoke = () => res({ ok: true });
            }),
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r9a',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        const usrD = {
          type: 'user' as const,
          id: 'usr-d',
          name: 'User D',
          email: 'd@example.com',
          userType: 'member' as const,
        };

        // (i) Expiry-only change during revoke preserves draft while blocking stale handleGrant.
        h.current.setSelectedPrincipal(usrD);
        h.current.setRole('viewer');
        await h.flush();
        const stale1 = h.current.handleGrant;
        const rev1 = h.current.handleRevoke(permD);
        await h.flush();
        h.current.setGrantExpiresAtLocal(futureLocal);
        await h.flush();
        resolveRevoke();
        await rev1;
        await h.flush();
        assert.equal(h.current.selectedPrincipal?.id, 'usr-d');
        assert.equal(h.current.grantExpiresAtLocal, futureLocal);
        await stale1(ev);
        await h.flush();
        assert.equal(grantKeys.length, 0);

        // (ii) Role-only change during revoke preserves draft while blocking stale handleGrant.
        h.current.setGrantExpiresAtLocal('');
        await h.flush();
        const stale2 = h.current.handleGrant;
        const rev2 = h.current.handleRevoke(permD);
        await h.flush();
        h.current.setRole('editor');
        await h.flush();
        resolveRevoke();
        await rev2;
        await h.flush();
        assert.equal(h.current.selectedPrincipal?.id, 'usr-d');
        assert.equal(h.current.role, 'editor');
        await stale2(ev);
        await h.flush();
        assert.equal(grantKeys.length, 0);

        // (iii) Expiry edit + lost-response new grant while delayed revoke finishes preserves retry input & key.
        const rev3 = h.current.handleRevoke(permD);
        await h.flush();
        h.current.setGrantExpiresAtLocal(futureLocal);
        await h.flush();
        loseNextGrant = true;
        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(grantKeys.length, 1);
        const retryKey = grantKeys[0];

        resolveRevoke();
        await rev3;
        await h.flush();
        assert.equal(h.current.selectedPrincipal?.id, 'usr-d');
        assert.equal(h.current.grantExpiresAtLocal, futureLocal);

        await h.current.handleGrant(ev);
        await h.flush();
        assert.equal(grantKeys.length, 2);
        assert.equal(grantKeys[1], retryKey);
        h.unmount();
      }
    );
  }

  // (b) R8 P2-02: idempotent transient reload failure preserves confirmed conflicts across
  //     (i) concurrent 409 -> GET 500, (ii) consecutive GET 500s, (iii) identical-text consecutive revoke 409s
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    let permBVersion = 1;
    let failNextListCount = 0;
    let rejectGrant409!: (err: unknown) => void;
    const permB1 = makeEntry('perm-b', 'usr-b', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r9-p202i-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => {
            if (failNextListCount > 0) {
              failNextListCount -= 1;
              throw new ApiClientError(500, 'list down', 'INTERNAL_ERROR');
            }
            return {
              targetType: 'folder',
              targetId: 'fld-r9b1',
              effectiveRole: 'owner',
              capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
              advancedRolesEnabled: false,
              externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
              canManage: true,
              canInvite: true,
              grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
              effectiveBreakdown: [],
              permissions: [makeEntry('perm-b', 'usr-b', 'viewer', permBVersion)],
            };
          },
          grantPermission: async () =>
            new Promise((_res, rej) => {
              rejectGrant409 = rej;
            }),
          updatePermission: async () => {
            permBVersion = 2;
            throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
          },
          revokePermission: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r9b1',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        h.current.beginEditExpiry(permB1);
        await h.flush();

        const grantPromise = h.current.handleGrant(ev);
        await h.flush();
        await h.current.handleUpdateExpiry(permB1, futureLocal);
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /他のユーザーによって権限が変更/);
        assert.match(h.current.conflictNotice ?? '', /編集中の権限の有効期限が別の操作で更新/);

        // Delayed grant 409 whose reload fails 500 MUST NOT wipe confirmed update-expiry conflicts!
        failNextListCount = 1;
        rejectGrant409(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
        await grantPromise;
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /他のユーザーによって権限が変更/);
        assert.match(h.current.conflictNotice ?? '', /編集中の権限の有効期限が別の操作で更新/);

        // Recovery GET 200 keeps them; manual clear removes them.
        await h.current.reloadPermissions({ clearPendingConflict: true });
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /他のユーザーによって権限が変更/);
        assert.match(h.current.conflictNotice ?? '', /編集中の権限の有効期限が別の操作で更新/);
        await h.current.reloadPermissions({ clearPendingConflict: true });
        await h.flush();
        assert.equal(h.current.conflictNotice, null);
        h.unmount();
      }
    );

    // (ii) Consecutive 500s after replay keep all 3 notices alive until recovery 200 + manual clear.
    const reactRuntime2 = createMockReact();
    let seq2 = 0;
    let permBVer2 = 1;
    let failCount2 = 0;
    let resolveGrantReplay2!: (v: unknown) => void;
    const permB2 = makeEntry('perm-b', 'usr-b', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime2.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r9-p202ii-k-${++seq2}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => {
            if (failCount2 > 0) {
              failCount2 -= 1;
              throw new ApiClientError(500, 'list down', 'INTERNAL_ERROR');
            }
            return {
              targetType: 'folder',
              targetId: 'fld-r9b2',
              effectiveRole: 'owner',
              capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
              advancedRolesEnabled: false,
              externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
              canManage: true,
              canInvite: true,
              grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
              effectiveBreakdown: [],
              permissions: [makeEntry('perm-b', 'usr-b', 'viewer', permBVer2)],
            };
          },
          grantPermission: async () =>
            new Promise((res) => {
              resolveGrantReplay2 = res;
            }),
          updatePermission: async () => {
            permBVer2 = 2;
            throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
          },
          revokePermission: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r9b2',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime2
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        h.current.beginEditExpiry(permB2);
        await h.flush();

        // Start grant concurrently so update-expiry's confirmed conflicts aren't pruned on grant start.
        const grantPromise2 = h.current.handleGrant(ev);
        await h.flush();
        await h.current.handleUpdateExpiry(permB2, futureLocal);
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /他のユーザーによって権限が変更/);
        assert.match(h.current.conflictNotice ?? '', /編集中の権限の有効期限が別の操作で更新/);

        failCount2 = 2; // Both follow-up GET and first recovery GET fail 500!
        resolveGrantReplay2({
          ok: true,
          replayed: true,
          currentState: 'deleted',
          id: 'perm-a',
          version: null,
          permission: null,
        });
        await grantPromise2;
        await h.flush();
        // First 500: all 3 notices stay visible.
        assert.match(h.current.conflictNotice ?? '', /他のユーザーによって権限が変更/);
        assert.match(h.current.conflictNotice ?? '', /編集中の権限の有効期限が別の操作で更新/);
        assert.match(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);

        // Second consecutive 500 on recovery click: all 3 notices STILL stay visible!
        await h.current.reloadPermissions({ clearPendingConflict: true });
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /他のユーザーによって権限が変更/);
        assert.match(h.current.conflictNotice ?? '', /編集中の権限の有効期限が別の操作で更新/);
        assert.match(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);

        // Recovery 200 succeeds -> all 3 remain visible -> manual clear clears all 3.
        await h.current.reloadPermissions({ clearPendingConflict: true });
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /他のユーザーによって権限が変更/);
        assert.match(h.current.conflictNotice ?? '', /編集中の権限の有効期限が別の操作で更新/);
        assert.match(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);
        await h.current.reloadPermissions({ clearPendingConflict: true });
        await h.flush();
        assert.equal(h.current.conflictNotice, null);
        h.unmount();
      }
    );

    // (iii) Identical-text consecutive revoke 409: confirmed revoke #1 409 + concurrent revoke #2 409 -> GET 500
    const reactRuntime3 = createMockReact();
    let seq3 = 0;
    let failCount3 = 0;
    let rejectRev2!: (err: unknown) => void;
    const p1 = makeEntry('perm-1', 'usr-1', 'viewer', 1);
    const p2 = makeEntry('perm-2', 'usr-2', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime3.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r9-p202iii-k-${++seq3}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => {
            if (failCount3 > 0) {
              failCount3 -= 1;
              throw new ApiClientError(500, 'list down', 'INTERNAL_ERROR');
            }
            return {
              targetType: 'folder',
              targetId: 'fld-r9b3',
              effectiveRole: 'owner',
              capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
              advancedRolesEnabled: false,
              externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
              canManage: true,
              canInvite: true,
              grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
              effectiveBreakdown: [],
              permissions: [p1, p2],
            };
          },
          grantPermission: async () => ({ ok: true, id: 'x', version: 1 }),
          updatePermission: async () => ({ ok: true, id: 'x', version: 1 }),
          revokePermission: async (id: string) => {
            if (id === 'perm-1') {
              throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
            }
            return new Promise((_res, rej) => {
              rejectRev2 = rej;
            });
          },
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r9b3',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime3
        );
        await h.flush();

        const rev2Promise = h.current.handleRevoke(p2);
        await h.flush();
        await h.current.handleRevoke(p1);
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /再度削除してください/);

        failCount3 = 1;
        rejectRev2(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
        await rev2Promise;
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /再度削除してください/);
        h.unmount();
      }
    );
  }

  // (c) R8 P3-01: unconfirmed conflict notice is NOT prematurely shown by a concurrent replay before any GET completes
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    let listCalls = 0;
    const rejectPendingLists: Array<(err: unknown) => void> = [];
    let rejectUpdate409!: (err: unknown) => void;
    let resolveGrantReplay!: (v: unknown) => void;
    const permB = makeEntry('perm-b', 'usr-b', 'viewer', 1);

    await withModuleMocks<typeof import('@/lib/use-permissions-modal')>(
      {
        react: reactRuntime.react,
        '@/lib/files-api': {
          ApiClientError,
          createIdempotencyKey: () => `r9-p301-k-${++keySeq}`,
          registerAuthPurgeHook: () => () => undefined,
          listPermissions: async () => {
            listCalls += 1;
            if (listCalls === 1) {
              return {
                targetType: 'folder',
                targetId: 'fld-r9c',
                effectiveRole: 'owner',
                capabilities: ['permission.view', 'permission.invite', 'permission.manage'],
                advancedRolesEnabled: false,
                externalShareExpiryPolicy: { mode: 'optional', maxDays: 90 },
                canManage: true,
                canInvite: true,
                grantableRoles: ['owner', 'co_owner', 'editor', 'viewer', 'previewer'],
                effectiveBreakdown: [],
                permissions: [permB],
              };
            }
            return new Promise((_res, rej) => {
              rejectPendingLists.push(rej);
            });
          },
          grantPermission: async () =>
            new Promise((res) => {
              resolveGrantReplay = res;
            }),
          updatePermission: async () =>
            new Promise((_res, rej) => {
              rejectUpdate409 = rej;
            }),
          revokePermission: async () => ({ ok: true }),
          searchPrincipals: async () => ({ principals: [] }),
          updateFolderInvitePolicy: async () => ({}),
        },
      },
      path.resolve(__dirname, '../src/lib/use-permissions-modal.js'),
      async (mod) => {
        const h = mountHook(
          () =>
            mod.usePermissionsModal({
              targetType: 'folder',
              targetId: 'fld-r9c',
              effectiveRole: 'owner',
            }),
          undefined,
          reactRuntime
        );
        await h.flush();
        const ev = { preventDefault: () => undefined } as React.FormEvent;

        h.current.setSelectedPrincipal({
          type: 'user',
          id: 'usr-a',
          name: 'User A',
          email: 'a@example.com',
          userType: 'member',
        });
        h.current.setRole('viewer');
        h.current.beginEditExpiry(permB);
        await h.flush();

        const grantPromise = h.current.handleGrant(ev);
        const updatePromise = h.current.handleUpdateExpiry(permB, futureLocal);
        await h.flush();

        // Update rejects 409 (its follow-up GET stays pending).
        rejectUpdate409(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
        await h.flush();
        // Grant completes with deleted replay (its follow-up GET also stays pending).
        resolveGrantReplay({
          ok: true,
          replayed: true,
          currentState: 'deleted',
          id: 'perm-a',
          version: null,
          permission: null,
        });
        await h.flush();

        // Replay shows immediately; unconfirmed 409 reload claim MUST NOT show yet!
        assert.match(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);
        assert.doesNotMatch(h.current.conflictNotice ?? '', /再読み込みしました/);

        // Fail both pending GETs -> still ONLY replay notice.
        for (const rej of rejectPendingLists) {
          rej(new ApiClientError(500, 'list down', 'INTERNAL_ERROR'));
        }
        await Promise.all([grantPromise, updatePromise]);
        await h.flush();
        assert.match(h.current.conflictNotice ?? '', /この共有操作はすでに実行済みでしたが/);
        assert.doesNotMatch(h.current.conflictNotice ?? '', /再読み込みしました/);
        h.unmount();
      }
    );
  }
});
