import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildPresetLocalDateTime,
  computeRequiresPolicyChangeReason,
  formatExternalShareExpiryError,
  isExternalPermission,
  isExternalPrincipal,
  isExternalSharePolicyConflictError,
  isExternalSharePolicyUnavailableError,
  isPermissionAuthorityLossError,
  isoToLocalDateTimeInput,
  localDateTimeInputToIso,
  parseMaxExpiryDaysInput,
  resolveExternalShareExpiryPolicyState,
  validateShareExpiryInput,
} from '@/lib/external-share-expiry';
import { ApiClientError } from '@/lib/files-api/core';
import {
  getExternalShareExpiryPolicy,
  listActiveExternalShareGrants,
  previewExternalShareExpiryPolicy,
  updateExternalShareExpiryPolicy,
} from '@/lib/files-api/governance';
import {
  grantPermission,
  revokeExternalShareGrant,
  searchPrincipals,
  updatePermission,
} from '@/lib/files-api/sharing';

test('localDateTimeInputToIso converts valid local datetime to timezone-qualified UTC ISO', () => {
  const iso = localDateTimeInputToIso('2030-05-15T14:30');
  assert.ok(iso);
  assert.match(iso, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00\.000Z$/);
  const roundTrip = isoToLocalDateTimeInput(iso);
  assert.equal(roundTrip, '2030-05-15T14:30');
});

test('localDateTimeInputToIso rejects invalid calendar dates and missing values', () => {
  assert.equal(localDateTimeInputToIso(''), null);
  assert.equal(localDateTimeInputToIso('2030-02-30T10:00'), null);
  assert.equal(localDateTimeInputToIso('not-a-date'), null);
  assert.equal(localDateTimeInputToIso('2030-13-01T00:00'), null);
  assert.equal(isoToLocalDateTimeInput('invalid'), '');
});

test('buildPresetLocalDateTime builds a valid future datetime-local string', () => {
  const baseMs = Date.UTC(2030, 0, 1, 0, 0, 0);
  const preset = buildPresetLocalDateTime(7, baseMs);
  const iso = localDateTimeInputToIso(preset);
  assert.ok(iso);
  assert.equal(Date.parse(iso), baseMs + 7 * 86_400_000);
});

test('parseMaxExpiryDaysInput accepts empty or integers in 1..3650 and rejects others', () => {
  assert.deepEqual(parseMaxExpiryDaysInput(''), { ok: true, value: null });
  assert.deepEqual(parseMaxExpiryDaysInput('  '), { ok: true, value: null });
  assert.deepEqual(parseMaxExpiryDaysInput('1'), { ok: true, value: 1 });
  assert.deepEqual(parseMaxExpiryDaysInput('3650'), { ok: true, value: 3650 });
  assert.equal(parseMaxExpiryDaysInput('0').ok, false);
  assert.equal(parseMaxExpiryDaysInput('3651').ok, false);
  assert.equal(parseMaxExpiryDaysInput('-5').ok, false);
  assert.equal(parseMaxExpiryDaysInput('30.5').ok, false);
  assert.equal(parseMaxExpiryDaysInput('abc').ok, false);
});

test('computeRequiresPolicyChangeReason mirrors backend relaxation rules', () => {
  assert.equal(
    computeRequiresPolicyChangeReason(
      { mode: 'required', maxDays: 30 },
      { mode: 'optional', maxDays: 30 }
    ),
    true
  );
  assert.equal(
    computeRequiresPolicyChangeReason(
      { mode: 'required', maxDays: 30 },
      { mode: 'disabled', maxDays: null }
    ),
    true
  );
  assert.equal(
    computeRequiresPolicyChangeReason(
      { mode: 'required', maxDays: 30 },
      { mode: 'required', maxDays: 60 }
    ),
    true
  );
  assert.equal(
    computeRequiresPolicyChangeReason(
      { mode: 'required', maxDays: 30 },
      { mode: 'required', maxDays: null }
    ),
    true
  );
  assert.equal(
    computeRequiresPolicyChangeReason(
      { mode: 'required', maxDays: 30 },
      { mode: 'required', maxDays: 14 }
    ),
    false
  );
  assert.equal(
    computeRequiresPolicyChangeReason(
      { mode: 'optional', maxDays: null },
      { mode: 'disabled', maxDays: null }
    ),
    false
  );
  assert.equal(
    computeRequiresPolicyChangeReason(
      { mode: 'disabled', maxDays: null },
      { mode: 'required', maxDays: 30 }
    ),
    false
  );
});

test('resolveExternalShareExpiryPolicyState separates legacy undefined, unavailable null, and loaded object', () => {
  assert.deepEqual(resolveExternalShareExpiryPolicyState({}), {
    state: 'legacy',
    policy: null,
  });
  assert.deepEqual(
    resolveExternalShareExpiryPolicyState({ externalShareExpiryPolicy: null }),
    { state: 'unavailable', policy: null }
  );
  assert.deepEqual(
    resolveExternalShareExpiryPolicyState({
      externalShareExpiryPolicy: { mode: 'required', maxDays: 30 },
    }),
    { state: 'loaded', policy: { mode: 'required', maxDays: 30 } }
  );
});

test('isExternalPrincipal and isExternalPermission detect guests and groups containing guests', () => {
  assert.equal(isExternalPrincipal({ type: 'user', userType: 'guest' }), true);
  assert.equal(isExternalPrincipal({ type: 'user', userType: 'member' }), false);
  assert.equal(
    isExternalPrincipal({ type: 'group', containsExternalGuests: true }),
    true
  );
  assert.equal(
    isExternalPrincipal({ type: 'group', containsExternalGuests: false }),
    false
  );
  assert.equal(
    isExternalPermission({ granteeType: 'user', granteeUserType: 'guest' }),
    true
  );
  assert.equal(
    isExternalPermission({ granteeType: 'group', containsExternalGuests: true }),
    true
  );
  assert.equal(
    isExternalPermission({ granteeType: 'group', containsExternalGuests: false }),
    false
  );
});

test('validateShareExpiryInput enforces fail-closed unavailable, disabled, optional, required, and maxDays', () => {
  const nowMs = Date.UTC(2030, 0, 1, 0, 0, 0);
  const plus10Days = buildPresetLocalDateTime(10, nowMs);
  const plus40Days = buildPresetLocalDateTime(40, nowMs);
  const minus1Day = buildPresetLocalDateTime(-1, nowMs);

  // Legacy Edge omits field
  assert.deepEqual(
    validateShareExpiryInput({
      policyState: 'legacy',
      policy: null,
      isExternal: true,
      localValue: plus10Days,
      nowMs,
    }),
    { ok: true, iso: null, omitField: true }
  );

  // Unavailable fails closed for external shares and non-empty expiry edits
  assert.equal(
    validateShareExpiryInput({
      policyState: 'unavailable',
      policy: null,
      isExternal: true,
      localValue: plus10Days,
      nowMs,
    }).ok,
    false
  );
  assert.deepEqual(
    validateShareExpiryInput({
      policyState: 'unavailable',
      policy: null,
      isExternal: false,
      localValue: plus10Days,
      nowMs,
      allowClearingExisting: false,
    }),
    { ok: true, iso: null, omitField: true }
  );
  assert.equal(
    validateShareExpiryInput({
      policyState: 'unavailable',
      policy: null,
      isExternal: false,
      localValue: plus10Days,
      nowMs,
      allowClearingExisting: true,
    }).ok,
    false
  );
  assert.deepEqual(
    validateShareExpiryInput({
      policyState: 'unavailable',
      policy: null,
      isExternal: false,
      localValue: '',
      nowMs,
    }),
    { ok: true, iso: null, omitField: true }
  );

  // Disabled rejects new expiry, allows clearing existing
  assert.equal(
    validateShareExpiryInput({
      policyState: 'loaded',
      policy: { mode: 'disabled', maxDays: null },
      isExternal: true,
      localValue: plus10Days,
      nowMs,
    }).ok,
    false
  );
  assert.deepEqual(
    validateShareExpiryInput({
      policyState: 'loaded',
      policy: { mode: 'disabled', maxDays: null },
      isExternal: true,
      localValue: '',
      nowMs,
      allowClearingExisting: true,
    }),
    { ok: true, iso: null, omitField: false }
  );

  // Required rejects empty, past, and exceeding maxDays for external
  assert.equal(
    validateShareExpiryInput({
      policyState: 'loaded',
      policy: { mode: 'required', maxDays: 30 },
      isExternal: true,
      localValue: '',
      nowMs,
    }).ok,
    false
  );
  assert.equal(
    validateShareExpiryInput({
      policyState: 'loaded',
      policy: { mode: 'required', maxDays: 30 },
      isExternal: true,
      localValue: minus1Day,
      nowMs,
    }).ok,
    false
  );
  assert.equal(
    validateShareExpiryInput({
      policyState: 'loaded',
      policy: { mode: 'required', maxDays: 30 },
      isExternal: true,
      localValue: plus40Days,
      nowMs,
    }).ok,
    false
  );
  const okReq = validateShareExpiryInput({
    policyState: 'loaded',
    policy: { mode: 'required', maxDays: 30 },
    isExternal: true,
    localValue: plus10Days,
    nowMs,
  });
  assert.equal(okReq.ok, true);
  if (okReq.ok) {
    assert.equal(okReq.omitField, false);
    assert.ok(okReq.iso?.endsWith('Z'));
  }

  // Internal member under required mode can omit expiry
  assert.deepEqual(
    validateShareExpiryInput({
      policyState: 'loaded',
      policy: { mode: 'required', maxDays: 30 },
      isExternal: false,
      localValue: '',
      nowMs,
    }),
    { ok: true, iso: null, omitField: true }
  );

  // Optional enforces maxDays only when set
  assert.equal(
    validateShareExpiryInput({
      policyState: 'loaded',
      policy: { mode: 'optional', maxDays: 30 },
      isExternal: true,
      localValue: '',
      nowMs,
    }).ok,
    true
  );
  assert.equal(
    validateShareExpiryInput({
      policyState: 'loaded',
      policy: { mode: 'optional', maxDays: 30 },
      isExternal: true,
      localValue: plus40Days,
      nowMs,
    }).ok,
    false
  );
});

test('isExternalSharePolicyConflictError and formatExternalShareExpiryError handle backend codes', () => {
  assert.equal(
    isExternalSharePolicyConflictError(
      new ApiClientError(409, 'conflict', 'VERSION_CONFLICT')
    ),
    true
  );
  assert.equal(
    isExternalSharePolicyConflictError(
      new ApiClientError(409, 'changed', 'IMPACT_CHANGED')
    ),
    true
  );
  assert.equal(
    isExternalSharePolicyConflictError(
      new ApiClientError(400, 'digest', 'IMPACT_DIGEST_REQUIRED')
    ),
    true
  );
  assert.equal(
    isExternalSharePolicyConflictError(
      new ApiClientError(403, 'forbidden', 'FORBIDDEN')
    ),
    false
  );
  assert.match(
    formatExternalShareExpiryError(
      new ApiClientError(400, 'err', 'POLICY_CHANGE_REASON_REQUIRED'),
      'fallback'
    ),
    /変更理由/
  );
  assert.match(
    formatExternalShareExpiryError(
      new ApiClientError(409, 'err', 'LAST_OWNER_LOCKOUT'),
      'fallback'
    ),
    /永続 Owner/
  );
});

test('API client functions hit expected external share expiry endpoints and preserve containsExternalGuests', async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string; body: unknown }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    calls.push({ url, method: init?.method ?? 'GET', body });
    if (url.startsWith('/api/principals/search')) {
      return new Response(
        JSON.stringify({
          principals: [
            {
              type: 'group',
              id: 'grp-ext',
              displayName: 'Partners',
              email: null,
              containsExternalGuests: true,
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    await getExternalShareExpiryPolicy();
    await previewExternalShareExpiryPolicy({ mode: 'required', maxDays: 30, limit: 50 });
    await updateExternalShareExpiryPolicy({
      mode: 'optional',
      maxDays: 60,
      reason: 'temporary partner review',
      expectedVersion: '2',
      expectedImpactDigest: 'a'.repeat(64),
    });
    await grantPermission({
      targetType: 'folder',
      targetId: 'fld-1',
      granteeType: 'user',
      granteeId: 'guest-1',
      role: 'viewer',
      expiresAt: '2030-01-10T00:00:00.000Z',
      expectedVersion: 0,
    });
    await updatePermission('perm-1', {
      expiresAt: null,
      expectedVersion: 3,
    });
    await revokeExternalShareGrant('grant-1');
    const searchRes = await searchPrincipals('part', 'all');
    assert.equal(searchRes.principals[0]?.containsExternalGuests, true);
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(calls[0]!.url, '/api/admin/external-share-expiry');
  assert.equal(calls[0]!.method, 'GET');
  assert.equal(calls[1]!.url, '/api/admin/external-share-expiry/preview');
  assert.equal(calls[1]!.method, 'POST');
  assert.deepEqual(calls[1]!.body, { mode: 'required', maxDays: 30, limit: 50 });
  assert.equal(calls[2]!.url, '/api/admin/external-share-expiry');
  assert.equal(calls[2]!.method, 'PATCH');
  assert.deepEqual(calls[2]!.body, {
    mode: 'optional',
    maxDays: 60,
    reason: 'temporary partner review',
    expectedVersion: '2',
    expectedImpactDigest: 'a'.repeat(64),
  });
  assert.equal(calls[3]!.url, '/api/permissions');
  assert.equal(calls[3]!.method, 'POST');
  assert.equal(
    (calls[3]!.body as Record<string, unknown>).expiresAt,
    '2030-01-10T00:00:00.000Z'
  );
  assert.equal(calls[4]!.url, '/api/permissions/perm-1');
  assert.equal(calls[4]!.method, 'PATCH');
  assert.deepEqual(calls[4]!.body, { expiresAt: null, expectedVersion: 3 });
  assert.equal(calls[5]!.url, '/api/share-grants/grant-1/revoke');
  assert.equal(calls[5]!.method, 'POST');
});

test('listActiveExternalShareGrants hits GET /api/admin/external-share-grants with query params', async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), method: init?.method ?? 'GET' });
    return new Response(
      JSON.stringify({ totalCount: 0, items: [], hasMore: false, nextCursor: null }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  }) as typeof fetch;

  try {
    await listActiveExternalShareGrants({ limit: 25, cursor: 'abc123' });
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.deepEqual(calls, [
    { url: '/api/admin/external-share-grants?limit=25&cursor=abc123', method: 'GET' },
  ]);
});

test('isPermissionAuthorityLossError and isExternalSharePolicyUnavailableError classify accurately', () => {
  assert.equal(
    isPermissionAuthorityLossError(new ApiClientError(403, 'denied', 'MANAGE_PERMISSION_REQUIRED')),
    true
  );
  assert.equal(
    isPermissionAuthorityLossError(new ApiClientError(403, 'denied', 'FORBIDDEN')),
    true
  );
  assert.equal(
    isPermissionAuthorityLossError(new ApiClientError(403, 'guest role', 'GUEST_ROLE_FORBIDDEN')),
    false
  );
  assert.equal(
    isPermissionAuthorityLossError(new ApiClientError(403, 'guest restricted', 'GUEST_ROLE_RESTRICTED')),
    false
  );
  assert.equal(
    isPermissionAuthorityLossError(new ApiClientError(403, 'invite', 'INVITE_POLICY_RESTRICTED')),
    false
  );
  assert.equal(
    isPermissionAuthorityLossError(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT')),
    false
  );

  assert.equal(
    isExternalSharePolicyUnavailableError(
      new ApiClientError(503, 'missing', 'EXTERNAL_SHARE_POLICY_UNAVAILABLE')
    ),
    true
  );
  assert.equal(
    isExternalSharePolicyUnavailableError(new ApiClientError(503, 'down', 'UNAVAILABLE')),
    true
  );
  assert.equal(
    isExternalSharePolicyUnavailableError(new ApiClientError(503, 'halt', 'AUDIT_CAPACITY_HALT')),
    false
  );
});

test('Issue #46 R3: AdminExternalShareExpirySection locks down draft sync, conflict re-preview, STALE_ACCESS_EPOCH, revoke preview clearing, and accessible labels', async () => {
  const fs = await import('node:fs');
  const path = await import('node:path');
  const ts = (await import('typescript')).default;
  const { createMockReact, mountHook } = await import(
    './helpers/react-hook-harness'
  );
  const externalShareExpiryLib = await import('@/lib/external-share-expiry');
  const formattersLib = await import('@/lib/formatters');

  const componentSrcPath = path.resolve(
    process.cwd(),
    'src/components/admin/AdminExternalShareExpirySection.tsx'
  );
  const transpiled = ts.transpileModule(fs.readFileSync(componentSrcPath, 'utf8'), {
    fileName: componentSrcPath,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      moduleResolution: ts.ModuleResolutionKind.Node10,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
      allowSyntheticDefaultImports: true,
      strict: true,
      skipLibCheck: true,
    },
  }).outputText;

  interface VNode {
    type: unknown;
    props?: Record<string, unknown> & { children?: unknown };
  }

  const jsxFactory = (type: unknown, props: Record<string, unknown> | null) => ({
    type,
    props: props ?? {},
  });
  const iconStub = () => null;

  function loadSection(
    mockReact: Record<string, unknown>,
    filesApiMock: Record<string, unknown>
  ): {
    AdminExternalShareExpirySection: (props: { user: typeof adminUser }) => VNode;
  } {
    const modExports: Record<string, unknown> = {};
    const modObj = { exports: modExports };
    const localRequire = (spec: string): unknown => {
      if (spec === 'react') return mockReact;
      if (spec === 'react/jsx-runtime') {
        return { jsx: jsxFactory, jsxs: jsxFactory, Fragment: 'Fragment' };
      }
      if (spec === 'lucide-react') return new Proxy({}, { get: () => iconStub });
      if (spec === '@/lib/files-api') {
        let keySeq = 0;
        return {
          createIdempotencyKey: () => `test-idem-key-${++keySeq}`,
          ...filesApiMock,
        };
      }
      if (spec === '@/lib/external-share-expiry') return externalShareExpiryLib;
      if (spec === '@/lib/formatters') return formattersLib;
      throw new Error(`Unexpected require in AdminExternalShareExpirySection test: ${spec}`);
    };
    const fn = new Function('require', 'module', 'exports', transpiled);
    fn(localRequire, modObj, modExports);
    return modObj.exports as {
      AdminExternalShareExpirySection: (props: { user: typeof adminUser }) => VNode;
    };
  }

  function findByTestId(node: unknown, testId: string): VNode | null {
    if (!node || typeof node !== 'object') return null;
    if (Array.isArray(node)) {
      for (const child of node) {
        const hit = findByTestId(child, testId);
        if (hit) return hit;
      }
      return null;
    }
    const v = node as VNode;
    if (v.props?.['data-testid'] === testId) return v;
    return findByTestId(v.props?.children, testId);
  }

  const adminUser = {
    id: 'adm-1',
    tenantId: 't-1',
    email: 'admin@t.test',
    displayName: 'Admin',
    role: 'sys_admin' as const,
    userType: 'member' as const,
  };

  const makePolicy = (
    mode: 'required' | 'optional' | 'disabled',
    maxDays: number | null,
    version: string
  ) => ({
    mode,
    maxDays,
    version,
    updatedAt: '2026-12-29T00:00:00.000Z',
    recentHistory: [],
  });

  const makePreview = (
    mode: 'required' | 'optional' | 'disabled',
    maxDays: number | null,
    currentVersion: string,
    grantId?: string,
    impactDigest = 'a'.repeat(64)
  ) => ({
    currentVersion,
    proposedPolicy: { mode, maxDays },
    cutoffExpiresAt: null,
    needsBackfill: false,
    impactDigest,
    totalNoExpiryCount: grantId ? 1 : 0,
    totalAffectedCount: grantId ? 1 : 0,
    affectedNoExpiryPermissionsCount: 0,
    affectedNoExpiryShareGrantsCount: grantId ? 1 : 0,
    affectedExceedingPermissionsCount: 0,
    affectedExceedingShareGrantsCount: 0,
    hasMore: false,
    nextCursor: null,
    existingNoExpiryShares: grantId
      ? [
          {
            shareType: 'share_grant' as const,
            id: grantId,
            targetName: 'dup-report.pdf',
            granteeLabel: 'External Link',
            role: 'viewer',
          },
        ]
      : [],
  });

  // (a) R3-P2-01: unedited reload syncs draft (v1 -> v2 maxDays 14); dirty reload keeps draft & blocks save until re-preview
  {
    const reactRuntime = createMockReact();
    let policyStep = 0;
    const mod = loadSection(
      { ...reactRuntime.react, useId: () => 'ext-r3a' },
      {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        getExternalShareExpiryPolicy: async () => {
          policyStep += 1;
          if (policyStep === 1) return makePolicy('optional', null, '1');
          if (policyStep === 2) return makePolicy('optional', 14, '2');
          return makePolicy('optional', 30, '3');
        },
        listActiveExternalShareGrants: async () => ({
          totalCount: 0,
          items: [],
          hasMore: false,
          nextCursor: null,
        }),
        previewExternalShareExpiryPolicy: async (req: {
          mode: 'required' | 'optional' | 'disabled';
          maxDays: number | null;
        }) => makePreview(req.mode, req.maxDays, String(policyStep)),
        updateExternalShareExpiryPolicy: async () => ({
          changed: true,
          mode: 'optional',
          maxDays: 14,
          version: '4',
          affectedShareCount: 0,
        }),
        revokeExternalShareGrant: async () => ({ ok: true }),
      }
    );
    const harness = mountHook(
      () => mod.AdminExternalShareExpirySection({ user: adminUser }),
      undefined,
      reactRuntime
    );
    await harness.flush();

    // Unedited reload v1 -> v2 syncs draft maxDays input to '14'
    (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
    await harness.flush();
    const maxInput = findByTestId(harness.current, 'external-share-expiry-max-days-input');
    assert.equal(maxInput?.props?.value, '14');

    // Dirty edit -> reload sees v3 -> preserves '60', blocks save until re-preview
    (maxInput!.props!.onChange as (e: { target: { value: string } }) => void)({
      target: { value: '60' },
    });
    await harness.flush();
    (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
    await harness.flush();
    assert.equal(
      findByTestId(harness.current, 'external-share-expiry-max-days-input')?.props?.value,
      '60'
    );
    assert.equal(
      findByTestId(harness.current, 'external-share-expiry-save-btn')?.props?.disabled,
      true
    );
    assert.ok(findByTestId(harness.current, 'external-share-expiry-conflict-notice'));
    harness.unmount();
  }

  // (b) R3-P2-02: 409 -> 503 -> GET keeps save disabled; 409 -> re-preview -> mode change keeps save disabled
  {
    const reactRuntime = createMockReact();
    let previewShould503 = false;
    const mod = loadSection(
      { ...reactRuntime.react, useId: () => 'ext-r3b' },
      {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        getExternalShareExpiryPolicy: async () => makePolicy('optional', null, '2'),
        listActiveExternalShareGrants: async () => ({
          totalCount: 0,
          items: [],
          hasMore: false,
          nextCursor: null,
        }),
        previewExternalShareExpiryPolicy: async (req: {
          mode: 'required' | 'optional' | 'disabled';
          maxDays: number | null;
        }) => {
          if (previewShould503) {
            throw new ApiClientError(503, 'unavailable', 'EXTERNAL_SHARE_POLICY_UNAVAILABLE');
          }
          return makePreview(req.mode, req.maxDays, '2');
        },
        updateExternalShareExpiryPolicy: async () => {
          throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
        },
        revokeExternalShareGrant: async () => ({ ok: true }),
      }
    );
    const harness = mountHook(
      () => mod.AdminExternalShareExpirySection({ user: adminUser }),
      undefined,
      reactRuntime
    );
    await harness.flush();

    const findForm = (node: unknown): VNode | null => {
      if (!node || typeof node !== 'object') return null;
      if (Array.isArray(node)) {
        for (const c of node) {
          const hit = findForm(c);
          if (hit) return hit;
        }
        return null;
      }
      const v = node as VNode;
      if (v.type === 'form') return v;
      return findForm(v.props?.children);
    };
    await (findForm(harness.current)!.props!.onSubmit as (e: { preventDefault: () => void }) => Promise<void>)({
      preventDefault: () => {},
    });
    await harness.flush();
    assert.equal(
      findByTestId(harness.current, 'external-share-expiry-save-btn')?.props?.disabled,
      true
    );

    // Re-preview 503 -> policy reload GET -> save MUST stay disabled
    previewShould503 = true;
    (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
    await harness.flush();
    (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
    await harness.flush();
    assert.equal(
      findByTestId(harness.current, 'external-share-expiry-save-btn')?.props?.disabled,
      true
    );

    // Valid re-preview enables save -> changing mode MUST immediately re-disable save
    previewShould503 = false;
    (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
    await harness.flush();
    assert.equal(
      findByTestId(harness.current, 'external-share-expiry-save-btn')?.props?.disabled,
      false
    );
    (findByTestId(harness.current, 'external-share-expiry-mode-disabled')!.props!.onChange as () => void)();
    await harness.flush();
    assert.equal(
      findByTestId(harness.current, 'external-share-expiry-save-btn')?.props?.disabled,
      true
    );
    harness.unmount();
  }

  // (c) R3-P2-03 & R3-P2-04 & R3-P3-04: STALE_ACCESS_EPOCH wipes list+cursor; revoke clears preview on 500; aria-label includes short ID
  {
    const reactRuntime = createMockReact();
    let previewRefreshFail = false;
    const grant1 = '11111111-aaaa-bbbb-cccc-000000000001';
    const grant2 = '22222222-aaaa-bbbb-cccc-000000000002';
    const mod = loadSection(
      { ...reactRuntime.react, useId: () => 'ext-r3c' },
      {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        getExternalShareExpiryPolicy: async () => makePolicy('disabled', null, '1'),
        listActiveExternalShareGrants: async (opts: { limit?: number; cursor?: string }) => {
          if (opts.cursor) {
            throw new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH');
          }
          return {
            totalCount: 2,
            items: [
              {
                id: grant1,
                fileId: 'f1',
                fileName: 'dup-report.pdf',
                scope: 'external_partner',
                granteeLabel: 'External Link',
                grantedBy: 'u1',
                grantedByName: 'Owner',
                expiresAt: null,
                createdAt: '2026-12-29T00:00:00.000Z',
              },
            ],
            hasMore: true,
            nextCursor: 'cursor-page-2',
          };
        },
        previewExternalShareExpiryPolicy: async () => {
          if (previewRefreshFail) {
            throw new ApiClientError(500, 'preview fail', 'INTERNAL_ERROR');
          }
          return {
            ...makePreview('disabled', null, '1', grant1),
            existingNoExpiryShares: [
              {
                shareType: 'share_grant' as const,
                id: grant1,
                targetName: 'dup-report.pdf',
                granteeLabel: 'External Link',
                role: 'viewer',
              },
              {
                shareType: 'share_grant' as const,
                id: grant2,
                targetName: 'dup-report.pdf',
                granteeLabel: 'External Link',
                role: 'viewer',
              },
            ],
            totalNoExpiryCount: 2,
            totalAffectedCount: 2,
            affectedNoExpiryShareGrantsCount: 2,
          };
        },
        updateExternalShareExpiryPolicy: async () => ({}),
        revokeExternalShareGrant: async () => ({ ok: true }),
      }
    );
    const harness = mountHook(
      () => mod.AdminExternalShareExpirySection({ user: adminUser }),
      undefined,
      reactRuntime
    );
    await harness.flush();

    // Run preview and confirm duplicate-filename revoke buttons have distinct accessible names (R3-P3-04)
    (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
    await harness.flush();
    const rev1Label = findByTestId(harness.current, `external-share-revoke-grant-${grant1}`)?.props?.['aria-label'];
    const rev2Label = findByTestId(harness.current, `external-share-revoke-grant-${grant2}`)?.props?.['aria-label'];
    assert.notEqual(rev1Label, rev2Label);
    assert.match(String(rev1Label), /11111111/);
    assert.match(String(rev2Label), /22222222/);

    // Revoke grant1 while preview refresh fails 500 -> preview cleared (no stale row remains, R3-P2-04)
    previewRefreshFail = true;
    (findByTestId(harness.current, `external-share-revoke-grant-${grant1}`)!.props!.onClick as () => void)();
    await harness.flush();
    assert.equal(findByTestId(harness.current, `external-share-preview-row-share_grant-${grant1}`), null);
    assert.equal(findByTestId(harness.current, 'external-share-expiry-preview-result'), null);

    // Reload active grants, then loadMore hits 409 STALE_ACCESS_EPOCH -> clears list + cursor (R3-P2-03)
    (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
    await harness.flush();
    const findLoadMore = (node: unknown): VNode | null => {
      if (!node || typeof node !== 'object') return null;
      if (Array.isArray(node)) {
        for (const c of node) {
          const hit = findLoadMore(c);
          if (hit) return hit;
        }
        return null;
      }
      const v = node as VNode;
      if (
        v.type === 'button' &&
        String(v.props?.children ?? '').includes('グラントをさらに読み込む')
      ) {
        return v;
      }
      return findLoadMore(v.props?.children);
    };
    const loadMoreBtn = findLoadMore(harness.current);
    assert.ok(loadMoreBtn);
    (loadMoreBtn.props!.onClick as () => void)();
    await harness.flush();
    assert.equal(findByTestId(harness.current, 'active-external-share-grants-table'), null);
    assert.equal(findByTestId(harness.current, 'external-share-expiry-history-table'), null);
    assert.ok(findByTestId(harness.current, 'external-share-expiry-load-error'));
    assert.equal(
      findByTestId(harness.current, 'external-share-expiry-reload-btn')?.props?.disabled,
      false
    );
    harness.unmount();
  }

  // (d) R4-P2-01 (both async orders), R4-P2-02 (STALE_ACCESS_EPOCH while preview open), and R4-P3-03 (8-char prefix collision)
  {
    const grantA = '11111111-aaaa-0000-0000-000000000001';
    const grantB = '11111111-bbbb-0000-0000-000000000002';

    // Order A: initial preview pending -> revoke succeeds -> late initial preview resolves -> MUST NOT resurrect grantA
    {
      const reactRuntime = createMockReact();
      let previewCalls = 0;
      let resolveInitialPreview!: (v: unknown) => void;
      let resolveRefreshPreview!: (v: unknown) => void;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r4a' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: async () => makePolicy('disabled', null, '1'),
          listActiveExternalShareGrants: async () => ({
            totalCount: 2,
            items: [
              {
                id: grantA,
                fileId: 'f1',
                fileName: 'dup-report.pdf',
                scope: 'external_partner',
                granteeLabel: 'External Link',
                grantedBy: 'u1',
                grantedByName: 'Owner',
                expiresAt: null,
                createdAt: '2026-12-29T00:00:00.000Z',
              },
              {
                id: grantB,
                fileId: 'f2',
                fileName: 'dup-report.pdf',
                scope: 'external_partner',
                granteeLabel: 'External Link',
                grantedBy: 'u1',
                grantedByName: 'Owner',
                expiresAt: null,
                createdAt: '2026-12-29T00:00:00.000Z',
              },
            ],
            hasMore: false,
            nextCursor: null,
          }),
          previewExternalShareExpiryPolicy: () => {
            previewCalls += 1;
            if (previewCalls === 1) {
              return new Promise((res) => {
                resolveInitialPreview = res;
              });
            }
            return new Promise((res) => {
              resolveRefreshPreview = res;
            });
          },
          updateExternalShareExpiryPolicy: async () => ({}),
          revokeExternalShareGrant: async () => ({ ok: true }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();

      // R4-P3-03: colliding 8-char prefix ('11111111') MUST still have distinct aria-labels
      const activeLabelA = findByTestId(harness.current, `active-share-grant-revoke-${grantA}`)?.props?.['aria-label'];
      const activeLabelB = findByTestId(harness.current, `active-share-grant-revoke-${grantB}`)?.props?.['aria-label'];
      assert.notEqual(activeLabelA, activeLabelB);
      assert.match(String(activeLabelA), new RegExp(grantA));
      assert.match(String(activeLabelB), new RegExp(grantB));

      // Start initial preview (pending), then revoke grantA -> invalidates preview #1 and starts preview #2
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(previewCalls, 1);
      (findByTestId(harness.current, `active-share-grant-revoke-${grantA}`)!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(previewCalls, 2);

      // Late preview #1 resolves containing grantA -> MUST be discarded!
      resolveInitialPreview(makePreview('disabled', null, '1', grantA));
      await harness.flush();
      assert.equal(findByTestId(harness.current, `external-share-preview-row-share_grant-${grantA}`), null);

      // Preview #2 resolves cleanly with only grantB
      resolveRefreshPreview(makePreview('disabled', null, '1', grantB));
      await harness.flush();
      assert.equal(findByTestId(harness.current, `external-share-preview-row-share_grant-${grantA}`), null);
      assert.ok(findByTestId(harness.current, `external-share-preview-row-share_grant-${grantB}`));
      harness.unmount();
    }

    // Order B: initial preview resolves while revoke is in flight -> revoke finishes and invalidates preview #1
    {
      const reactRuntime = createMockReact();
      let previewCalls = 0;
      let resolveRevoke!: () => void;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r4b' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: async () => makePolicy('disabled', null, '1'),
          listActiveExternalShareGrants: async (opts: { cursor?: string }) => {
            if (opts.cursor) {
              throw new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH');
            }
            return {
              totalCount: 2,
              items: [
                {
                  id: grantA,
                  fileId: 'f1',
                  fileName: 'dup-report.pdf',
                  scope: 'external_partner',
                  granteeLabel: 'External Link',
                  grantedBy: 'u1',
                  grantedByName: 'Owner',
                  expiresAt: null,
                  createdAt: '2026-12-29T00:00:00.000Z',
                },
              ],
              hasMore: true,
              nextCursor: 'cursor-page-2',
            };
          },
          previewExternalShareExpiryPolicy: async () => {
            previewCalls += 1;
            if (previewCalls === 1) {
              return {
                ...makePreview('disabled', null, '1', grantA),
                existingNoExpiryShares: [
                  { shareType: 'share_grant' as const, id: grantA, targetName: 'dup-report.pdf', granteeLabel: 'External Link', role: 'viewer' },
                  { shareType: 'share_grant' as const, id: grantB, targetName: 'dup-report.pdf', granteeLabel: 'External Link', role: 'viewer' },
                ],
                totalNoExpiryCount: 2,
                totalAffectedCount: 2,
                affectedNoExpiryShareGrantsCount: 2,
              };
            }
            return makePreview('disabled', null, '1', grantB);
          },
          updateExternalShareExpiryPolicy: async () => ({}),
          revokeExternalShareGrant: () =>
            new Promise<void>((res) => {
              resolveRevoke = res;
            }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();

      // Kick off revoke (pending), run preview #1 which resolves with grantA + grantB while revoke is in flight
      (findByTestId(harness.current, `active-share-grant-revoke-${grantA}`)!.props!.onClick as () => void)();
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      // R4-P3-03 in preview table
      const prevLabelA = findByTestId(harness.current, `external-share-revoke-grant-${grantA}`)?.props?.['aria-label'];
      const prevLabelB = findByTestId(harness.current, `external-share-revoke-grant-${grantB}`)?.props?.['aria-label'];
      assert.notEqual(prevLabelA, prevLabelB);
      assert.match(String(prevLabelA), new RegExp(grantA));
      assert.match(String(prevLabelB), new RegExp(grantB));

      // Now revoke resolves -> invalidates preview #1 and refreshes preview #2 (only grantB)
      resolveRevoke();
      await harness.flush();
      assert.equal(previewCalls, 2);
      assert.equal(findByTestId(harness.current, `external-share-preview-row-share_grant-${grantA}`), null);
      assert.ok(findByTestId(harness.current, `external-share-preview-row-share_grant-${grantB}`));

      // R4-P2-02: WITH preview open, loadMore hits 409 STALE_ACCESS_EPOCH -> clears active grants, cursor, AND preview, and disables save
      const findLoadMore = (node: unknown): VNode | null => {
        if (!node || typeof node !== 'object') return null;
        if (Array.isArray(node)) {
          for (const c of node) {
            const hit = findLoadMore(c);
            if (hit) return hit;
          }
          return null;
        }
        const v = node as VNode;
        if (v.type === 'button' && String(v.props?.children ?? '').includes('グラントをさらに読み込む')) {
          return v;
        }
        return findLoadMore(v.props?.children);
      };
      (findLoadMore(harness.current)!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(findByTestId(harness.current, 'active-external-share-grants-table'), null);
      assert.equal(findByTestId(harness.current, 'external-share-expiry-preview-result'), null);
      assert.equal(findByTestId(harness.current, 'external-share-expiry-history-table'), null);
      assert.ok(findByTestId(harness.current, 'external-share-expiry-load-error'));
      harness.unmount();
    }
  }

  // (e) R5-P2-01 (loadPolicy 409 STALE_ACCESS_EPOCH), R5-P2-02 (in-flight save & stale onSubmit across 409), R5-P3-01 (draft edit during revoke)
  {
    const findForm = (node: unknown): VNode | null => {
      if (!node || typeof node !== 'object') return null;
      if (Array.isArray(node)) {
        for (const c of node) {
          const hit = findForm(c);
          if (hit) return hit;
        }
        return null;
      }
      const v = node as VNode;
      if (v.type === 'form') return v;
      return findForm(v.props?.children);
    };

    // R5-P2-01: policy GET 409 STALE_ACCESS_EPOCH while grants GET resolves with old rows -> recovery (policy 200, grants 500) MUST NOT show old rows
    {
      const reactRuntime = createMockReact();
      let policyStep = 0;
      let grantsStep = 0;
      let resolveOldGrants!: (v: unknown) => void;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r5a' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: async () => {
            policyStep += 1;
            if (policyStep === 2) {
              throw new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH');
            }
            return makePolicy('optional', null, '1');
          },
          listActiveExternalShareGrants: () => {
            grantsStep += 1;
            if (grantsStep === 1) {
              return Promise.resolve({
                totalCount: 1,
                items: [
                  {
                    id: 'old-grant-1',
                    fileId: 'f1',
                    fileName: 'old.pdf',
                    scope: 'external_partner',
                    granteeLabel: 'External Link',
                    grantedBy: 'u1',
                    grantedByName: 'Owner',
                    expiresAt: null,
                    createdAt: '2026-12-29T00:00:00.000Z',
                  },
                ],
                hasMore: false,
                nextCursor: null,
              });
            }
            if (grantsStep === 2) {
              return new Promise((res) => {
                resolveOldGrants = res;
              });
            }
            return Promise.reject(new ApiClientError(500, 'grants down', 'INTERNAL_ERROR'));
          },
          previewExternalShareExpiryPolicy: async () => makePreview('optional', null, '1', undefined, 'b'.repeat(64)),
          updateExternalShareExpiryPolicy: async () => ({}),
          revokeExternalShareGrant: async () => ({ ok: true }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();
      assert.ok(findByTestId(harness.current, 'active-external-share-grants-table'));

      // Reload: policy GET #2 returns 409 STALE_ACCESS_EPOCH while grants GET #2 is still in flight
      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();
      resolveOldGrants({
        totalCount: 1,
        items: [
          {
            id: 'old-grant-1',
            fileId: 'f1',
            fileName: 'old.pdf',
            scope: 'external_partner',
            granteeLabel: 'External Link',
            grantedBy: 'u1',
            grantedByName: 'Owner',
            expiresAt: null,
            createdAt: '2026-12-29T00:00:00.000Z',
          },
        ],
        hasMore: false,
        nextCursor: null,
      });
      await harness.flush();

      // Reload again: policy GET #3 succeeds (200), grants GET #3 fails (500) -> old grant MUST stay absent and save blocked
      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(findByTestId(harness.current, 'active-external-share-grants-table'), null);
      assert.equal(findByTestId(harness.current, 'external-share-expiry-save-btn')?.props?.disabled, true);
      harness.unmount();
    }

    // R5-P2-02: pre-409 in-flight save resolving { changed: false } MUST NOT clear requiresRepreviewAfterConflict; stale onSubmit sends 0 PATCH
    {
      const reactRuntime = createMockReact();
      let patchCalls = 0;
      let resolveSave!: (v: unknown) => void;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r5b' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: async () => makePolicy('optional', null, '1'),
          listActiveExternalShareGrants: async (opts: { cursor?: string }) => {
            if (opts.cursor) {
              throw new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH');
            }
            return {
              totalCount: 2,
              items: [
                {
                  id: 'g-r5b-1',
                  fileId: 'f1',
                  fileName: 'r5b.pdf',
                  scope: 'external_partner',
                  granteeLabel: 'External Link',
                  grantedBy: 'u1',
                  grantedByName: 'Owner',
                  expiresAt: null,
                  createdAt: '2026-12-29T00:00:00.000Z',
                },
              ],
              hasMore: true,
              nextCursor: 'cursor-r5b-2',
            };
          },
          previewExternalShareExpiryPolicy: async () => makePreview('optional', null, '1', undefined, 'c'.repeat(64)),
          updateExternalShareExpiryPolicy: () => {
            patchCalls += 1;
            return new Promise((res) => {
              resolveSave = res;
            });
          },
          revokeExternalShareGrant: async () => ({ ok: true }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();

      const staleSubmit = findForm(harness.current)!.props!.onSubmit as (e: { preventDefault: () => void }) => Promise<void>;
      const pendingSave = staleSubmit({ preventDefault: () => {} });
      await harness.flush();
      assert.equal(patchCalls, 1);

      // Force 409 STALE_ACCESS_EPOCH via grants loadMore while save is in flight
      const findLoadMore = (node: unknown): VNode | null => {
        if (!node || typeof node !== 'object') return null;
        if (Array.isArray(node)) {
          for (const c of node) {
            const hit = findLoadMore(c);
            if (hit) return hit;
          }
          return null;
        }
        const v = node as VNode;
        if (v.type === 'button' && String(v.props?.children ?? '').includes('グラントをさらに読み込む')) {
          return v;
        }
        return findLoadMore(v.props?.children);
      };
      const loadMoreWhileSaving = findLoadMore(harness.current);
      assert.ok(loadMoreWhileSaving);
      assert.equal(loadMoreWhileSaving.props?.disabled, true);
      (loadMoreWhileSaving.props!.onClick as () => void)();
      await harness.flush();

      // Late pre-409 save resolves { changed: false } -> MUST NOT clear conflict/re-preview block
      resolveSave({ changed: false, mode: 'optional', maxDays: null, version: '1', affectedShareCount: 0 });
      await pendingSave;
      await harness.flush();
      assert.equal(findByTestId(harness.current, 'external-share-expiry-save-btn'), null);

      // Reload policy 200 -> save button MUST remain disabled until re-preview
      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(findByTestId(harness.current, 'external-share-expiry-save-btn')?.props?.disabled, true);

      // Invoking captured pre-409 onSubmit MUST send 0 additional PATCH requests
      await staleSubmit({ preventDefault: () => {} });
      await harness.flush();
      assert.equal(patchCalls, 1);
      harness.unmount();
    }

    // R5-P3-01: changing draft while revoke is in flight suppresses stale auto re-preview
    {
      const reactRuntime = createMockReact();
      const previewReqs: Array<{ maxDays: number | null }> = [];
      let resolveRevoke!: () => void;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r5c' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: async () => makePolicy('optional', null, '1'),
          listActiveExternalShareGrants: async () => ({
            totalCount: 1,
            items: [
              {
                id: 'g-r5c-1',
                fileId: 'f1',
                fileName: 'r5c.pdf',
                scope: 'external_partner',
                granteeLabel: 'External Link',
                grantedBy: 'u1',
                grantedByName: 'Owner',
                expiresAt: null,
                createdAt: '2026-12-29T00:00:00.000Z',
              },
            ],
            hasMore: false,
            nextCursor: null,
          }),
          previewExternalShareExpiryPolicy: async (req: { maxDays: number | null }) => {
            previewReqs.push({ maxDays: req.maxDays });
            return makePreview('optional', req.maxDays, '1', 'g-r5c-1', req.maxDays === null ? 'd'.repeat(64) : 'e'.repeat(64));
          },
          updateExternalShareExpiryPolicy: async () => ({}),
          revokeExternalShareGrant: () =>
            new Promise<void>((res) => {
              resolveRevoke = res;
            }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(previewReqs.length, 1);

      // Start revoke (pending), edit maxDays to 7 while revoke is in flight
      (findByTestId(harness.current, 'active-share-grant-revoke-g-r5c-1')!.props!.onClick as () => void)();
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-max-days-input')!.props!.onChange as (e: { target: { value: string } }) => void)({
        target: { value: '7' },
      });
      await harness.flush();

      // Revoke resolves -> MUST NOT fire stale auto-preview with maxDays: null
      resolveRevoke();
      await harness.flush();
      assert.equal(previewReqs.length, 1);
      assert.equal(findByTestId(harness.current, 'external-share-expiry-preview-result'), null);
      harness.unmount();
    }
  }

  // (f) Round 6 regression tests: R6-P2-01, R6-P3-01, R6-P3-02
  {
    // R6-P2-01: grants GET 409 STALE_ACCESS_EPOCH while policy GET is pending -> delayed policy GET 200 with history MUST be discarded
    {
      const reactRuntime = createMockReact();
      let policyStep = 0;
      let grantsStep = 0;
      let resolveDelayedPolicy!: (v: unknown) => void;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r6a' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: () => {
            policyStep += 1;
            if (policyStep === 1) return Promise.resolve(makePolicy('optional', null, '1'));
            return new Promise((res) => {
              resolveDelayedPolicy = res;
            });
          },
          listActiveExternalShareGrants: async () => {
            grantsStep += 1;
            if (grantsStep === 2) {
              throw new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH');
            }
            return {
              totalCount: 1,
              items: [
                {
                  id: 'g-r6a-1',
                  fileId: 'f1',
                  fileName: 'r6a.pdf',
                  scope: 'external_partner',
                  granteeLabel: 'External Link',
                  grantedBy: 'u1',
                  grantedByName: 'Owner',
                  expiresAt: null,
                  createdAt: '2026-12-29T00:00:00.000Z',
                },
              ],
              hasMore: false,
              nextCursor: null,
            };
          },
          previewExternalShareExpiryPolicy: async () => makePreview('optional', null, '1'),
          updateExternalShareExpiryPolicy: async () => ({}),
          revokeExternalShareGrant: async () => ({ ok: true }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();

      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.ok(findByTestId(harness.current, 'external-share-expiry-load-error'));
      assert.equal(findByTestId(harness.current, 'external-share-expiry-reload-btn')?.props?.disabled, false);

      // Delayed pre-409 policy GET resolves with sensitive history & maxDays=7 -> MUST be discarded!
      resolveDelayedPolicy({
        mode: 'optional',
        maxDays: 7,
        version: '2',
        updatedAt: '2026-12-29T00:00:00.000Z',
        recentHistory: [
          {
            id: 'hist-stale-1',
            previousMode: 'required',
            previousMaxDays: 30,
            newMode: 'optional',
            newMaxDays: 7,
            affectedShareCount: 1,
            actorId: 'u-old',
            actorEmail: 'old-admin@t.test',
            reason: 'stale reason',
            createdAt: '2026-12-29T00:00:00.000Z',
          },
        ],
      });
      await harness.flush();
      assert.equal(findByTestId(harness.current, 'external-share-expiry-history-table'), null);
      assert.ok(findByTestId(harness.current, 'external-share-expiry-load-error'));
      assert.equal(findByTestId(harness.current, 'external-share-expiry-reload-btn')?.props?.disabled, false);
      harness.unmount();
    }

    // R6-P3-01: policy reload syncs unedited draft (null -> 7) while revoke is in flight -> MUST NOT auto re-preview with stale null
    {
      const reactRuntime = createMockReact();
      let policyStep = 0;
      const previewReqs: Array<{ maxDays: number | null }> = [];
      let resolveRevoke!: () => void;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r6b' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: async () => {
            policyStep += 1;
            return policyStep === 1 ? makePolicy('optional', null, '1') : makePolicy('optional', 7, '2');
          },
          listActiveExternalShareGrants: async () => ({
            totalCount: 1,
            items: [
              {
                id: 'g-r6b-1',
                fileId: 'f1',
                fileName: 'r6b.pdf',
                scope: 'external_partner',
                granteeLabel: 'External Link',
                grantedBy: 'u1',
                grantedByName: 'Owner',
                expiresAt: null,
                createdAt: '2026-12-29T00:00:00.000Z',
              },
            ],
            hasMore: false,
            nextCursor: null,
          }),
          previewExternalShareExpiryPolicy: async (req: { maxDays: number | null }) => {
            previewReqs.push({ maxDays: req.maxDays });
            return makePreview('optional', req.maxDays, String(policyStep), 'g-r6b-1', req.maxDays === null ? '1'.repeat(64) : '2'.repeat(64));
          },
          updateExternalShareExpiryPolicy: async () => ({}),
          revokeExternalShareGrant: () =>
            new Promise<void>((res) => {
              resolveRevoke = res;
            }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      (findByTestId(harness.current, 'active-share-grant-revoke-g-r6b-1')!.props!.onClick as () => void)();
      await harness.flush();

      // Policy reload syncs unedited draft to maxDays: 7, user previews for 7
      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(findByTestId(harness.current, 'external-share-expiry-max-days-input')?.props?.value, '7');
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(previewReqs.length, 2);

      // Delayed revoke resolves -> MUST NOT fire stale preview with maxDays: null
      resolveRevoke();
      await harness.flush();
      assert.deepEqual(previewReqs.map((r) => r.maxDays), [null, 7]);
      harness.unmount();
    }

    // R6-P3-02: delayed pre-epoch-change revoke success MUST NOT decrement new count, clear new preview, or show success notice
    {
      const reactRuntime = createMockReact();
      let grantsCalls = 0;
      let previewCalls = 0;
      let resolveOldRevoke!: () => void;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r6c' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: async () => makePolicy('optional', null, '1'),
          listActiveExternalShareGrants: async () => {
            grantsCalls += 1;
            if (grantsCalls === 2) {
              throw new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH');
            }
            return {
              totalCount: 1,
              items: [
                {
                  id: grantsCalls === 1 ? 'grant-A' : 'grant-B',
                  fileId: 'f1',
                  fileName: grantsCalls === 1 ? 'a.pdf' : 'b.pdf',
                  scope: 'external_partner',
                  granteeLabel: 'External Link',
                  grantedBy: 'u1',
                  grantedByName: 'Owner',
                  expiresAt: null,
                  createdAt: '2026-12-29T00:00:00.000Z',
                },
              ],
              hasMore: false,
              nextCursor: null,
            };
          },
          previewExternalShareExpiryPolicy: async () => {
            previewCalls += 1;
            return makePreview('optional', null, '1', 'grant-B', '3'.repeat(64));
          },
          updateExternalShareExpiryPolicy: async () => ({}),
          revokeExternalShareGrant: () =>
            new Promise<void>((res) => {
              resolveOldRevoke = res;
            }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();

      // Start revoke grant-A (pending)
      (findByTestId(harness.current, 'active-share-grant-revoke-grant-A')!.props!.onClick as () => void)();
      await harness.flush();

      // Trigger 409 STALE_ACCESS_EPOCH via reload (#2), then recover (#3) showing grant-B + fresh preview
      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.ok(findByTestId(harness.current, 'active-share-grant-row-grant-B'));
      assert.ok(findByTestId(harness.current, 'external-share-expiry-preview-result'));
      assert.equal(grantsCalls, 3);
      assert.equal(previewCalls, 1);

      // Delayed pre-epoch-change revoke grant-A resolves 200 -> MUST be ignored completely!
      resolveOldRevoke();
      await harness.flush();
      assert.ok(findByTestId(harness.current, 'active-share-grant-row-grant-B'));
      assert.ok(findByTestId(harness.current, 'external-share-expiry-preview-result'));
      assert.equal(findByTestId(harness.current, 'external-share-expiry-notice'), null);
      assert.equal(grantsCalls, 3);
      assert.equal(previewCalls, 1);
      harness.unmount();
    }
  }

  // (g) Round 7 regression tests: R7-P2-01, R7-P3-01, R7-P3-02
  {
    const findForm = (node: unknown): VNode | null => {
      if (!node || typeof node !== 'object') return null;
      if (Array.isArray(node)) {
        for (const c of node) {
          const hit = findForm(c);
          if (hit) return hit;
        }
        return null;
      }
      const v = node as VNode;
      if (v.type === 'form') return v;
      return findForm(v.props?.children);
    };

    // R7-P2-01: STALE_ACCESS_EPOCH clears draft/backfill/notice and re-syncs to server policy on recovery; normal VERSION_CONFLICT preserves draft
    {
      const reactRuntime = createMockReact();
      let grantsCalls = 0;
      let patchCalls = 0;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r7a' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: async () => makePolicy('optional', 30, '1'),
          listActiveExternalShareGrants: async () => {
            grantsCalls += 1;
            if (grantsCalls === 2) {
              throw new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH');
            }
            return { totalCount: 0, items: [], hasMore: false, nextCursor: null };
          },
          previewExternalShareExpiryPolicy: async (req: {
            mode: 'required' | 'optional' | 'disabled';
            maxDays: number | null;
          }) => ({
            ...makePreview(req.mode, req.maxDays, '1', 'g-a', '7'.repeat(64)),
            needsBackfill: true,
          }),
          updateExternalShareExpiryPolicy: async () => {
            patchCalls += 1;
            throw new ApiClientError(409, 'version conflict', 'VERSION_CONFLICT');
          },
          revokeExternalShareGrant: async () => ({ ok: true }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();

      // Edit draft to required / 15, preview target A (needsBackfill: true), fill backfill date
      (findByTestId(harness.current, 'external-share-expiry-mode-required')!.props!.onChange as () => void)();
      (findByTestId(harness.current, 'external-share-expiry-max-days-input')!.props!.onChange as (e: { target: { value: string } }) => void)({
        target: { value: '15' },
      });
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-backfill-input')!.props!.onChange as (e: { target: { value: string } }) => void)({
        target: { value: externalShareExpiryLib.buildPresetLocalDateTime(7) },
      });
      await harness.flush();

      // Trigger 409 STALE_ACCESS_EPOCH via reload (#2), then recover (#3)
      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();

      // Draft re-synced to server optional/30, backfill cleared, save stays blocked until re-preview
      assert.equal(findByTestId(harness.current, 'external-share-expiry-mode-optional')?.props?.checked, true);
      assert.equal(findByTestId(harness.current, 'external-share-expiry-max-days-input')?.props?.value, '30');
      assert.equal(findByTestId(harness.current, 'external-share-expiry-notice'), null);
      assert.equal(findByTestId(harness.current, 'external-share-expiry-save-btn')?.props?.disabled, true);
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(findByTestId(harness.current, 'external-share-expiry-backfill-input')?.props?.value, '');

      // Normal VERSION_CONFLICT keeps user's typed mode/maxDays while clearing stale backfill input
      (findByTestId(harness.current, 'external-share-expiry-mode-required')!.props!.onChange as () => void)();
      (findByTestId(harness.current, 'external-share-expiry-max-days-input')!.props!.onChange as (e: { target: { value: string } }) => void)({
        target: { value: '20' },
      });
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-backfill-input')!.props!.onChange as (e: { target: { value: string } }) => void)({
        target: { value: externalShareExpiryLib.buildPresetLocalDateTime(10) },
      });
      await harness.flush();
      await (findForm(harness.current)!.props!.onSubmit as (e: { preventDefault: () => void }) => Promise<void>)({
        preventDefault: () => {},
      });
      await harness.flush();
      assert.equal(patchCalls, 1);
      assert.equal(findByTestId(harness.current, 'external-share-expiry-mode-required')?.props?.checked, true);
      assert.equal(findByTestId(harness.current, 'external-share-expiry-max-days-input')?.props?.value, '20');
      harness.unmount();
    }

    // R7-P3-01: initial load 409 STALE_ACCESS_EPOCH stops loading spinner in both orders & allows clean reload
    for (const order of ['grants_first', 'policy_first'] as const) {
      const reactRuntime = createMockReact();
      let policyCalls = 0;
      let grantsCalls = 0;
      let resolveDelayed!: (v: unknown) => void;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => `ext-r7b-${order}` },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: () => {
            policyCalls += 1;
            if (policyCalls === 1 && order === 'policy_first') {
              return Promise.reject(new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH'));
            }
            if (policyCalls === 1 && order === 'grants_first') {
              return new Promise((res) => {
                resolveDelayed = res;
              });
            }
            return Promise.resolve(makePolicy('required', null, '1'));
          },
          listActiveExternalShareGrants: () => {
            grantsCalls += 1;
            if (grantsCalls === 1 && order === 'grants_first') {
              return Promise.reject(new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH'));
            }
            if (grantsCalls === 1 && order === 'policy_first') {
              return new Promise((res) => {
                resolveDelayed = res;
              });
            }
            return Promise.resolve({ totalCount: 0, items: [], hasMore: false, nextCursor: null });
          },
          previewExternalShareExpiryPolicy: async () => makePreview('required', null, '1'),
          updateExternalShareExpiryPolicy: async () => ({}),
          revokeExternalShareGrant: async () => ({ ok: true }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();
      assert.ok(findByTestId(harness.current, 'external-share-expiry-load-error'));
      assert.equal(findByTestId(harness.current, 'external-share-expiry-loading'), null);
      assert.equal(findByTestId(harness.current, 'external-share-expiry-reload-btn')?.props?.disabled, false);

      resolveDelayed(
        order === 'grants_first'
          ? makePolicy('required', null, '1')
          : { totalCount: 0, items: [], hasMore: false, nextCursor: null }
      );
      await harness.flush();
      assert.ok(findByTestId(harness.current, 'external-share-expiry-load-error'));
      assert.equal(findByTestId(harness.current, 'external-share-expiry-loading'), null);

      (findByTestId(harness.current, 'external-share-expiry-reload-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.ok(findByTestId(harness.current, 'external-share-expiry-current-summary'));
      assert.equal(findByTestId(harness.current, 'external-share-expiry-load-error'), null);
      harness.unmount();
    }

    // R7-P3-02: conflict-notice re-preview button is disabled & runPreview no-ops while visiblePolicy is null
    {
      const reactRuntime = createMockReact();
      let policyCalls = 0;
      let previewCalls = 0;
      const mod = loadSection(
        { ...reactRuntime.react, useId: () => 'ext-r7c' },
        {
          ApiClientError,
          registerAuthPurgeHook: () => () => undefined,
          getExternalShareExpiryPolicy: async () => {
            policyCalls += 1;
            if (policyCalls === 2) {
              throw new ApiClientError(500, 'policy down', 'INTERNAL_ERROR');
            }
            return makePolicy('required', null, '1');
          },
          listActiveExternalShareGrants: async () => ({ totalCount: 0, items: [], hasMore: false, nextCursor: null }),
          previewExternalShareExpiryPolicy: async () => {
            previewCalls += 1;
            throw new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH');
          },
          updateExternalShareExpiryPolicy: async () => ({}),
          revokeExternalShareGrant: async () => ({ ok: true }),
        }
      );
      const harness = mountHook(
        () => mod.AdminExternalShareExpirySection({ user: adminUser }),
        undefined,
        reactRuntime
      );
      await harness.flush();
      (findByTestId(harness.current, 'external-share-expiry-preview-btn')!.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(previewCalls, 1);

      const conflictPreviewBtn = findByTestId(harness.current, 'external-share-expiry-conflict-preview-btn');
      assert.ok(conflictPreviewBtn);
      assert.equal(conflictPreviewBtn.props?.disabled, true);
      (conflictPreviewBtn.props!.onClick as () => void)();
      await harness.flush();
      assert.equal(previewCalls, 1);
      harness.unmount();
    }
  }

  // C-07b / P2-03: AdminExternalShareExpirySection reuses revoke Idempotency-Key on 503/network,
  // mints fresh key on 409/4xx, and protects newer epoch key from stale responses.
  {
    const reactRuntime = createMockReact();
    let keySeq = 0;
    const revokeKeys: string[] = [];
    let revokeCalls = 0;
    let resolveStaleEpochRevoke!: () => void;

    const grantItem = {
      id: 'grant-retry-1',
      fileId: 'file-1',
      fileName: 'doc.pdf',
      scope: 'external_partner' as const,
      grantedBy: 'owner-1',
      grantedByName: 'Owner',
      grantedByEmail: 'owner@example.com',
      expiresAt: '2027-01-10T00:00:00.000Z',
      createdAt: '2026-12-01T00:00:00.000Z',
    };

    const grantsResponse = {
      totalCount: 1,
      items: [grantItem],
      hasMore: false,
      nextCursor: null,
    };

    const mod = loadSection(
      { ...reactRuntime.react, useId: () => 'ext-c07b-admin-retry' },
      {
        ApiClientError,
        createIdempotencyKey: () => `admin-sg-k-${++keySeq}`,
        registerAuthPurgeHook: () => () => undefined,
        getExternalShareExpiryPolicy: async () => makePolicy('required', 90, '1'),
        listActiveExternalShareGrants: async () => grantsResponse,
        previewExternalShareExpiryPolicy: async () => makePreview('required', 90, '1'),
        updateExternalShareExpiryPolicy: async () => ({}),
        revokeExternalShareGrant: (
          _grantId: string,
          options?: { idempotencyKey?: string }
        ) => {
          revokeKeys.push(options?.idempotencyKey ?? '');
          revokeCalls += 1;
          if (revokeCalls === 1) {
            return Promise.reject(new ApiClientError(503, 'service unavailable', 'UNAVAILABLE'));
          }
          if (revokeCalls === 2) {
            return Promise.reject(new TypeError('network reset'));
          }
          if (revokeCalls === 3) {
            return Promise.reject(
              new ApiClientError(409, 'conflict', 'SHARE_GRANT_ALREADY_REVOKED')
            );
          }
          if (revokeCalls === 4) {
            return Promise.reject(new ApiClientError(400, 'bad request', 'INVALID_REQUEST'));
          }
          if (revokeCalls === 5) {
            return new Promise<void>((res) => {
              resolveStaleEpochRevoke = res;
            });
          }
          return Promise.resolve({
            shareGrant: {
              id: grantItem.id,
              fileId: grantItem.fileId,
              scope: 'external_partner',
              revokedAt: '2026-12-29T00:00:00.000Z',
            },
          });
        },
      }
    );

    const harness = mountHook(
      () => mod.AdminExternalShareExpirySection({ user: adminUser }),
      undefined,
      reactRuntime
    );
    await harness.flush();

    const clickRevoke = async () => {
      const btn = findByTestId(harness.current, `active-share-grant-revoke-${grantItem.id}`);
      assert.ok(btn, 'revoke button should be visible');
      (btn.props!.onClick as () => void)();
      await harness.flush();
    };

    // 1) 503 -> key 1; retry -> SAME key 1 (network error)
    await clickRevoke();
    await clickRevoke();
    // 2) network error -> retry -> SAME key 1 (409 clears key)
    await clickRevoke();
    assert.equal(revokeKeys[0], 'admin-sg-k-1');
    assert.equal(revokeKeys[1], 'admin-sg-k-1');
    assert.equal(revokeKeys[2], 'admin-sg-k-1');

    // 3) After 409 -> fresh key 2 (400 clears key)
    await clickRevoke();
    assert.equal(revokeKeys[3], 'admin-sg-k-2');

    // 4) After 400 -> fresh key 3 (call 5 hangs)
    await clickRevoke();
    assert.equal(revokeKeys[4], 'admin-sg-k-3');
    resolveStaleEpochRevoke();
    await harness.flush();
    harness.unmount();

    // Sub-test: strict P2-03 stale epoch response does NOT wipe newer epoch pending key
    const reactRuntime2 = createMockReact();
    let seq2 = 0;
    const epochKeys: string[] = [];
    let revCalls2 = 0;
    let resolveOldEpoch!: (v: unknown) => void;
    let shouldTriggerStaleEpoch = false;

    const mod2 = loadSection(
      { ...reactRuntime2.react, useId: () => 'ext-p203-stale' },
      {
        ApiClientError,
        createIdempotencyKey: () => `p203-k-${++seq2}`,
        registerAuthPurgeHook: () => () => undefined,
        getExternalShareExpiryPolicy: async () => makePolicy('required', 90, '1'),
        listActiveExternalShareGrants: async () => grantsResponse,
        previewExternalShareExpiryPolicy: async () => {
          if (shouldTriggerStaleEpoch) {
            shouldTriggerStaleEpoch = false;
            throw new ApiClientError(409, 'stale epoch', 'STALE_ACCESS_EPOCH');
          }
          return makePreview('required', 90, '1');
        },
        updateExternalShareExpiryPolicy: async () => ({}),
        revokeExternalShareGrant: (
          _grantId: string,
          options?: { idempotencyKey?: string }
        ) => {
          epochKeys.push(options?.idempotencyKey ?? '');
          revCalls2 += 1;
          if (revCalls2 === 1) {
            return new Promise((res) => {
              resolveOldEpoch = res;
            });
          }
          if (revCalls2 === 2) {
            return Promise.reject(new ApiClientError(503, 'temp outage', 'UNAVAILABLE'));
          }
          return Promise.resolve({
            shareGrant: {
              id: grantItem.id,
              fileId: grantItem.fileId,
              scope: 'external_partner',
              revokedAt: '2026-12-29T00:00:00.000Z',
            },
          });
        },
      }
    );
    const h2 = mountHook(
      () => mod2.AdminExternalShareExpirySection({ user: adminUser }),
      undefined,
      reactRuntime2
    );
    await h2.flush();

    // Call 1 starts in epoch 0 (hangs)
    (
      findByTestId(h2.current, `active-share-grant-revoke-${grantItem.id}`)!.props!
        .onClick as () => void
    )();
    await h2.flush();
    assert.equal(epochKeys[0], 'p203-k-1');

    // Force epoch advance via preview STALE_ACCESS_EPOCH
    shouldTriggerStaleEpoch = true;
    (
      findByTestId(h2.current, 'external-share-expiry-preview-btn')!.props!
        .onClick as () => void
    )();
    await h2.flush();

    // Reload to display grant button in epoch 1
    (
      findByTestId(h2.current, 'external-share-expiry-reload-btn')!.props!
        .onClick as () => void
    )();
    await h2.flush();

    // Call 2 in epoch 1 fails 503 -> keeps key p203-k-2
    (
      findByTestId(h2.current, `active-share-grant-revoke-${grantItem.id}`)!.props!
        .onClick as () => void
    )();
    await h2.flush();
    assert.equal(epochKeys[1], 'p203-k-2');

    // Late response from epoch 0 arrives -> MUST NOT delete p203-k-2!
    resolveOldEpoch({
      shareGrant: {
        id: grantItem.id,
        fileId: grantItem.fileId,
        scope: 'external_partner',
        revokedAt: '2026-12-29T00:00:00.000Z',
      },
    });
    await h2.flush();

    // Call 3 retries in epoch 1 -> MUST reuse p203-k-2!
    (
      findByTestId(h2.current, `active-share-grant-revoke-${grantItem.id}`)!.props!
        .onClick as () => void
    )();
    await h2.flush();
    assert.equal(epochKeys[2], 'p203-k-2');
    h2.unmount();
  }
});
