import { randomUUID } from 'node:crypto';
import {
  expect,
  test,
  type APIRequestContext,
  type Browser,
  type BrowserContext,
  type Page,
} from '@playwright/test';

const WEB_ORIGIN =
  process.env.E2E_OLTP_WEB_ORIGIN ??
  `http://localhost:${process.env.E2E_OLTP_WEB_PORT ?? 13001}`;

const DEV_ADMIN_ID = 'dev-admin-001';
const DEV_SEC_ID = 'dev-sec-001';
const DEV_MEMBER_ID = 'dev-member-001';
const DEV_GUEST_ID = 'dev-guest-001';
const DEV_GUEST_EMAIL = 'guest-partner@partner.example';
const DEV_GUEST_NAME = 'External Guest Partner';

function shortId(): string {
  return randomUUID().replaceAll('-', '').slice(0, 8);
}

function futureLocalInput(daysAhead: number): string {
  const dt = new Date(Date.now() + daysAhead * 86_400_000);
  dt.setSeconds(0, 0);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

async function futureLocalInputInPage(
  page: Page,
  daysAhead: number
): Promise<{ localValue: string; epochMs: number }> {
  return page.evaluate((days) => {
    const dt = new Date(Date.now() + days * 86_400_000);
    dt.setSeconds(0, 0);
    const pad = (n: number) => String(n).padStart(2, '0');
    const localValue = `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
    return { localValue, epochMs: dt.getTime() };
  }, daysAhead);
}

interface ActorSession {
  context: BrowserContext;
  page: Page;
  api: APIRequestContext;
}

async function openActor(browser: Browser, userId: string): Promise<ActorSession> {
  const context = await browser.newContext({ baseURL: WEB_ORIGIN });
  const page = await context.newPage();
  const loginRes = await context.request.post('/auth/dev-login', {
    headers: { Origin: WEB_ORIGIN },
    data: { userId },
  });
  expect(loginRes.status(), `dev-login failed for ${userId}`).toBe(200);
  return { context, page, api: context.request };
}

/**
 * Collects CSP violations across full page navigations and reloads on the
 * Playwright host side so earlier violations are never lost (P3 #9).
 */
async function attachErrorCollectors(page: Page): Promise<{
  pageErrors: string[];
  serverErrors: string[];
  cspViolations: string[];
}> {
  const pageErrors: string[] = [];
  const serverErrors: string[] = [];
  const cspViolations: string[] = [];
  await page.exposeFunction('__recordE2eCspViolation', (entry: string) => {
    cspViolations.push(entry);
  });
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (event) => {
      const fn = (window as unknown as { __recordE2eCspViolation?: (v: string) => void })
        .__recordE2eCspViolation;
      fn?.(`${event.violatedDirective}:${event.blockedURI || 'inline'}`);
    });
  });
  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.on('response', (res) => {
    if (
      res.status() >= 500 &&
      !(res.status() === 501 && res.url().includes('/api/sync/ws-ticket'))
    ) {
      serverErrors.push(`${res.status()} ${res.url()}`);
    }
  });
  return { pageErrors, serverErrors, cspViolations };
}

async function createFolderViaApi(
  api: APIRequestContext,
  input: { parentId: string | null; name: string; classification?: 'internal' | 'public' | 'confidential' }
): Promise<{ id: string; name: string }> {
  const res = await api.post('/api/folders', {
    headers: { Origin: WEB_ORIGIN },
    data: {
      parentId: input.parentId,
      name: input.name,
      classification: input.classification ?? 'internal',
    },
  });
  expect(res.status(), 'POST /api/folders').toBe(201);
  return ((await res.json()) as { folder: { id: string; name: string } }).folder;
}

async function uploadFileViaApi(
  api: APIRequestContext,
  input: { folderId: string; name: string; content: string }
): Promise<{ id: string; name: string }> {
  const bytes = Buffer.from(input.content, 'utf8');
  const initRes = await api.post('/api/files/upload-init', {
    headers: { Origin: WEB_ORIGIN },
    data: {
      folderId: input.folderId,
      fileName: input.name,
      mimeType: 'text/plain',
      sizeBytes: bytes.byteLength,
    },
  });
  expect(initRes.status(), 'POST /api/files/upload-init').toBe(200);
  const init = (await initRes.json()) as {
    fileId: string;
    versionId: string;
    uploadUrl: string;
  };
  const putRes = await api.put(init.uploadUrl, {
    headers: { Origin: WEB_ORIGIN, 'Content-Type': 'text/plain' },
    data: bytes,
  });
  expect(putRes.status(), 'PUT uploadUrl').toBe(200);
  const completeRes = await api.post('/api/files/upload-complete', {
    headers: { Origin: WEB_ORIGIN },
    data: { fileId: init.fileId, versionId: init.versionId },
  });
  expect(completeRes.status(), 'POST /api/files/upload-complete').toBe(201);
  return ((await completeRes.json()) as { file: { id: string; name: string } }).file;
}

async function getPolicyViaApi(api: APIRequestContext): Promise<{
  mode: 'required' | 'optional' | 'disabled';
  maxDays: number | null;
  version: string;
}> {
  const res = await api.get('/api/admin/external-share-expiry', {
    headers: { Origin: WEB_ORIGIN },
  });
  expect(res.status(), 'GET /api/admin/external-share-expiry').toBe(200);
  return (await res.json()) as {
    mode: 'required' | 'optional' | 'disabled';
    maxDays: number | null;
    version: string;
  };
}

async function cleanupFolderGuestPermission(
  api: APIRequestContext,
  folderId: string,
  permissionId?: string
): Promise<void> {
  const listRes = await api.get(
    `/api/permissions?targetType=folder&targetId=${encodeURIComponent(folderId)}`,
    { headers: { Origin: WEB_ORIGIN } }
  );
  if (listRes.status() !== 200) {
    throw new Error(`Failed to reload permission for cleanup: HTTP ${listRes.status()}`);
  }
  const data = (await listRes.json()) as {
    permissions: Array<{ id: string; granteeId: string; version: number }>;
  };
  const targets = permissionId
    ? data.permissions.filter((p) => p.id === permissionId)
    : data.permissions.filter((p) => p.granteeId === DEV_GUEST_ID);
  const errors: unknown[] = [];
  for (const perm of targets) {
    try {
      const delRes = await api.delete(
        `/api/permissions/${encodeURIComponent(perm.id)}?expectedVersion=${encodeURIComponent(String(perm.version))}`,
        { headers: { Origin: WEB_ORIGIN, 'Idempotency-Key': randomUUID() } }
      );
      expect(delRes.status(), `cleanup DELETE permission ${perm.id}`).toBe(200);
    } catch (err) {
      errors.push(err);
    }
  }
  if (errors.length > 0) {
    throw new AggregateError(errors, `Failed to clean up ${errors.length} guest permission(s)`);
  }
}

async function cleanupShareGrantBestEffort(
  api: APIRequestContext,
  grantId: string
): Promise<void> {
  const res = await api.post(`/api/share-grants/${encodeURIComponent(grantId)}/revoke`, {
    headers: { Origin: WEB_ORIGIN, 'Idempotency-Key': randomUUID() },
  });
  if (res.status() !== 200 && res.status() !== 404) {
    throw new Error(`Failed to revoke share grant ${grantId} in cleanup: HTTP ${res.status()}`);
  }
}

async function restoreDefaultPolicy(api: APIRequestContext): Promise<void> {
  const current = await getPolicyViaApi(api);
  if (current.mode === 'required' && current.maxDays === null) {
    return;
  }
  const previewRes = await api.post('/api/admin/external-share-expiry/preview', {
    headers: { Origin: WEB_ORIGIN },
    data: { mode: 'required', maxDays: null },
  });
  expect(previewRes.status(), 'restore preview').toBe(200);
  const preview = (await previewRes.json()) as {
    currentVersion: string;
    impactDigest: string;
    needsBackfill: boolean;
  };
  const patchRes = await api.patch('/api/admin/external-share-expiry', {
    headers: { Origin: WEB_ORIGIN },
    data: {
      mode: 'required',
      maxDays: null,
      expectedVersion: preview.currentVersion,
      expectedImpactDigest: preview.impactDigest,
      ...(current.mode === 'required' && current.maxDays !== null
        ? { reason: 'Restore default E2E policy' }
        : {}),
      ...(preview.needsBackfill
        ? { backfillExpiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString() }
        : {}),
    },
  });
  expect(patchRes.status(), 'restore default required policy').toBe(200);
}

async function publishExternalShareWorkflow(
  api: APIRequestContext,
  tag: string
): Promise<string> {
  const ruleId = `e2e-exp-rule-${tag}`;
  const wfId = `e2e-exp-wf-${tag}`;
  const ruleRes = await api.post('/api/governance/rules', {
    headers: { Origin: WEB_ORIGIN },
    data: {
      rule: {
        schema: 'draflow.rule',
        schemaVersion: 1,
        id: ruleId,
        revision: 1,
        semanticsVersion: 'strict/1',
        title: `Expiry Rule ${tag}`,
        inputSchema: {
          id: 'gov-input',
          revision: 1,
          fields: {
            classification: { type: 'string', required: true, nullable: false },
          },
        },
        when: { any: [{ field: 'classification', op: 'eq', value: 'confidential' }] },
      },
    },
  });
  expect(ruleRes.status()).toBe(201);
  const wfRes = await api.post('/api/governance/workflows', {
    headers: { Origin: WEB_ORIGIN },
    data: {
      definitionId: wfId,
      revision: 1,
      name: `Expiry WF ${tag}`,
      triggerEvent: 'file.share_requested',
      pinnedRuleId: ruleId,
      pinnedRuleRevision: 1,
      approvalPolicyId: `e2e-exp-pol-${tag}`,
      approvalPolicyRevision: 1,
    },
  });
  expect(wfRes.status()).toBe(201);
  return wfId;
}

test.describe('Issue #46 PR 2/2: External share expiry policy & PermissionsModal UI E2E', () => {
  test('admin policy modes, relaxation reason, preview/backfill, sec_admin read-only, and version conflict reload', async ({
    browser,
  }) => {
    const tag = shortId();
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const secAdmin = await openActor(browser, DEV_SEC_ID);
    const member = await openActor(browser, DEV_MEMBER_ID);
    const adminErrors = await attachErrorCollectors(admin.page);
    const secErrors = await attachErrorCollectors(secAdmin.page);
    const createdFolderIds: string[] = [];
    const createdPerms: Array<{ folderId: string; permissionId: string }> = [];

    try {
      await restoreDefaultPolicy(admin.api);

      // Member denied on /admin/governance
      await member.page.goto('/admin/governance');
      await expect(member.page.getByTestId('governance-access-denied')).toBeVisible();

      // sec_admin can view, preview, and revoke grants, but cannot save policy changes
      await secAdmin.page.goto('/admin/governance');
      await expect(secAdmin.page.getByTestId('external-share-expiry-section')).toBeVisible();
      await expect(secAdmin.page.getByTestId('external-share-expiry-readonly-banner')).toContainText(
        '早期失効'
      );
      await expect(secAdmin.page.getByTestId('external-share-expiry-save-btn')).toHaveCount(0);
      await secAdmin.page.getByTestId('external-share-expiry-preview-btn').click();
      await expect(secAdmin.page.getByTestId('external-share-expiry-preview-result')).toBeVisible();

      // sys_admin relaxes required -> disabled (reason required)
      await admin.page.goto('/admin/governance');
      const section = admin.page.getByTestId('external-share-expiry-section');
      await expect(section).toBeVisible();
      await section.getByTestId('external-share-expiry-mode-disabled').check();
      await expect(section.getByTestId('external-share-expiry-max-days-input')).toHaveCount(0);

      // Missing reason blocks submit
      await section.getByTestId('external-share-expiry-save-btn').click();
      await expect(section.getByTestId('external-share-expiry-reason-input')).toHaveAttribute(
        'aria-invalid',
        'true'
      );

      // Provide reason and save
      const reasonText = `E2E relaxation ${tag}`;
      await section.getByTestId('external-share-expiry-reason-input').fill(reasonText);
      await section.getByTestId('external-share-expiry-save-btn').click();
      await expect(section.getByTestId('external-share-expiry-notice')).toContainText('使わない');
      await expect(section.getByTestId('external-share-expiry-history-table')).toContainText(
        reasonText
      );

      // Create an active folder and grant a non-expiring guest permission while disabled
      const folder = await createFolderViaApi(admin.api, {
        parentId: null,
        name: `expiry-disabled-${tag}`,
      });
      createdFolderIds.push(folder.id);
      await admin.page.goto(`/workspace?folderId=${encodeURIComponent(folder.id)}`);
      await admin.page.getByTestId('workspace-permissions-button').first().click();
      const dialog = admin.page.getByRole('dialog', {
        name: `アクセス権限: ${folder.name}`,
      });
      await expect(dialog).toBeVisible();
      // Issue #46: expiry input field MUST be hidden in disabled mode
      await expect(dialog.getByTestId('permission-grant-expires-at')).toHaveCount(0);

      await dialog.locator('#permission-principal-search').fill(DEV_GUEST_EMAIL);
      const listbox = dialog.getByRole('listbox', { name: '検索候補' });
      await expect(listbox).toBeVisible();
      await listbox.getByRole('option').filter({ hasText: DEV_GUEST_NAME }).first().click();
      await dialog.getByRole('button', { name: '付与', exact: true }).click();
      const guestRow = dialog
        .getByTestId('permission-row-direct')
        .filter({ hasText: DEV_GUEST_NAME })
        .first();
      await expect(guestRow).toBeVisible();

      const permsRes = await admin.api.get(
        `/api/permissions?targetType=folder&targetId=${encodeURIComponent(folder.id)}`,
        { headers: { Origin: WEB_ORIGIN } }
      );
      expect(permsRes.status()).toBe(200);
      const permsJson = (await permsRes.json()) as {
        permissions: Array<{ id: string; granteeId: string }>;
      };
      const createdPerm = permsJson.permissions.find((p) => p.granteeId === DEV_GUEST_ID);
      if (createdPerm) {
        createdPerms.push({ folderId: folder.id, permissionId: createdPerm.id });
      }
      expect(createdPerm).toBeTruthy();

      // Switch back to required (maxDays: 30), preview sees the non-expiring guest share
      await admin.page.goto('/admin/governance');
      await expect(section).toBeVisible();
      await section.getByTestId('external-share-expiry-mode-required').check();
      await section.getByTestId('external-share-expiry-max-days-input').fill('30');
      await section.getByTestId('external-share-expiry-preview-btn').click();
      await expect(section.getByTestId('external-share-expiry-preview-result')).toBeVisible();
      const affectedCount = Number(
        await section.getByTestId('external-share-expiry-total-affected').textContent()
      );
      expect(affectedCount).toBeGreaterThanOrEqual(1);

      // Trigger concurrent update via API to force 409 VERSION_CONFLICT in UI
      const currentBeforeConflict = await getPolicyViaApi(admin.api);
      const bumpRes = await admin.api.patch('/api/admin/external-share-expiry', {
        headers: { Origin: WEB_ORIGIN },
        data: {
          mode: 'optional',
          maxDays: 90,
          expectedVersion: currentBeforeConflict.version,
        },
      });
      expect(bumpRes.status()).toBe(200);

      // Fill backfill expiry and attempt save with stale version
      await section.getByTestId('external-share-expiry-backfill-input').fill(futureLocalInput(10));
      await section.getByTestId('external-share-expiry-save-btn').click();
      await expect(section.getByTestId('external-share-expiry-conflict-notice')).toBeVisible();
      // Save is blocked until re-preview runs (P2 #4)
      await expect(section.getByTestId('external-share-expiry-save-btn')).toBeDisabled();

      // Re-preview after conflict reload, fill backfill again, and save cleanly
      await section.getByTestId('external-share-expiry-preview-btn').click();
      await expect(section.getByTestId('external-share-expiry-preview-result')).toBeVisible();
      await section.getByTestId('external-share-expiry-backfill-input').fill(futureLocalInput(10));
      await section.getByTestId('external-share-expiry-save-btn').click();
      await expect(section.getByTestId('external-share-expiry-notice')).toContainText(
        '必須（最大 30 日）'
      );

      // Post-apply preview confirms zero affected shares
      await section.getByTestId('external-share-expiry-preview-btn').click();
      await expect(section.getByTestId('external-share-expiry-total-affected')).toHaveText('0');

      expect(adminErrors.pageErrors).toEqual([]);
      expect(adminErrors.serverErrors).toEqual([]);
      expect(adminErrors.cspViolations).toEqual([]);
      expect(secErrors.pageErrors).toEqual([]);
      expect(secErrors.serverErrors).toEqual([]);
      expect(secErrors.cspViolations).toEqual([]);
    } finally {
      const cleanupErrors: unknown[] = [];
      const handledFolders = new Set<string>();
      for (const perm of createdPerms) {
        handledFolders.add(perm.folderId);
        try {
          await cleanupFolderGuestPermission(admin.api, perm.folderId, perm.permissionId);
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      for (const createdFolderId of createdFolderIds) {
        if (!handledFolders.has(createdFolderId)) {
          try {
            await cleanupFolderGuestPermission(admin.api, createdFolderId);
          } catch (err) {
            cleanupErrors.push(err);
          }
        }
      }
      try {
        await restoreDefaultPolicy(admin.api);
      } catch (err) {
        cleanupErrors.push(err);
      }
      for (const ctx of [admin.context, secAdmin.context, member.context]) {
        try {
          await ctx.close();
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      if (cleanupErrors.length > 0) {
        throw new AggregateError(
          cleanupErrors,
          `E2E Test 1 cleanup failed (${cleanupErrors.length} item(s))`
        );
      }
    }
  });

  test('PermissionsModal sets guest expiry, updates expiry (7d -> 14d verified), keeps existing expiry visible when disabled, and revokes early', async ({
    browser,
  }) => {
    const tag = shortId();
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const errors = await attachErrorCollectors(admin.page);
    let createdPermId: string | null = null;
    let folderId: string | null = null;

    try {
      await restoreDefaultPolicy(admin.api);
      const folder = await createFolderViaApi(admin.api, {
        parentId: null,
        name: `expiry-modal-${tag}`,
      });
      folderId = folder.id;

      await admin.page.goto(`/workspace?folderId=${encodeURIComponent(folder.id)}`);
      await admin.page.getByTestId('workspace-permissions-button').first().click();
      const dialog = admin.page.getByRole('dialog', {
        name: `アクセス権限: ${folder.name}`,
      });
      await expect(dialog).toBeVisible();

      // In required mode, expiry input is shown
      await expect(dialog.getByTestId('permission-grant-expires-at')).toBeVisible();

      await dialog.locator('#permission-principal-search').fill(DEV_GUEST_EMAIL);
      const listbox = dialog.getByRole('listbox', { name: '検索候補' });
      await expect(listbox).toBeVisible();
      await listbox.getByRole('option').filter({ hasText: DEV_GUEST_NAME }).first().click();

      // Attempt grant without expiry fails client validation and focuses input
      await dialog.getByRole('button', { name: '付与', exact: true }).click();
      await expect(dialog.getByTestId('permission-grant-expires-at')).toHaveAttribute(
        'aria-invalid',
        'true'
      );
      await expect(dialog.getByTestId('permission-grant-expires-at')).toBeFocused();

      // Select preset 7 days and grant
      await dialog.getByTestId('permission-grant-expiry-preset-7').click();
      await dialog.getByRole('button', { name: '付与', exact: true }).click();
      const guestRow = dialog
        .getByTestId('permission-row-direct')
        .filter({ hasText: DEV_GUEST_NAME })
        .first();
      await expect(guestRow).toBeVisible();
      await expect(guestRow.getByTestId('permission-expiry-badge')).toBeVisible();

      // Update expiry inline via PATCH /api/permissions/:id and verify timestamp changed 7d -> 14d
      const permsRes = await admin.api.get(
        `/api/permissions?targetType=folder&targetId=${encodeURIComponent(folder.id)}`,
        { headers: { Origin: WEB_ORIGIN } }
      );
      expect(permsRes.status()).toBe(200);
      const permsData = (await permsRes.json()) as {
        permissions: Array<{ id: string; granteeId: string; expiresAt: string | null }>;
      };
      const guestPerm = permsData.permissions.find((p) => p.granteeId === DEV_GUEST_ID);
      if (guestPerm) {
        createdPermId = guestPerm.id;
      }
      expect(guestPerm?.expiresAt).toBeTruthy();
      const beforeExpiresMs = Date.parse(guestPerm!.expiresAt!);

      const { localValue: target14Local, epochMs: expected14Ms } =
        await futureLocalInputInPage(admin.page, 14);
      await guestRow.getByTestId(`permission-edit-expiry-${guestPerm!.id}`).click();
      await guestRow
        .getByTestId(`permission-expiry-input-${guestPerm!.id}`)
        .fill(target14Local);
      await guestRow.getByTestId(`permission-expiry-save-${guestPerm!.id}`).click();
      await expect(guestRow.getByTestId(`permission-expiry-editor-${guestPerm!.id}`)).toHaveCount(0);

      const updatedPermsRes = await admin.api.get(
        `/api/permissions?targetType=folder&targetId=${encodeURIComponent(folder.id)}`,
        { headers: { Origin: WEB_ORIGIN } }
      );
      expect(updatedPermsRes.status()).toBe(200);
      const updatedPermsData = (await updatedPermsRes.json()) as typeof permsData;
      const updatedPerm = updatedPermsData.permissions.find((p) => p.id === guestPerm!.id);
      expect(updatedPerm?.expiresAt).toBeTruthy();
      const afterExpiresMs = Date.parse(updatedPerm!.expiresAt!);
      expect(afterExpiresMs).toBeGreaterThan(beforeExpiresMs + 5 * 86_400_000);
      expect(Math.abs(afterExpiresMs - expected14Ms)).toBeLessThan(60_000);

      // Switch policy to disabled via API -> new expiry field hidden, existing expiry STILL visible
      const current = await getPolicyViaApi(admin.api);
      const disableRes = await admin.api.patch('/api/admin/external-share-expiry', {
        headers: { Origin: WEB_ORIGIN },
        data: {
          mode: 'disabled',
          maxDays: null,
          reason: `E2E disable check ${tag}`,
          expectedVersion: current.version,
        },
      });
      expect(disableRes.status()).toBe(200);

      await admin.page.reload();
      await admin.page.getByTestId('workspace-permissions-button').first().click();
      const reloadedDialog = admin.page.getByRole('dialog', {
        name: `アクセス権限: ${folder.name}`,
      });
      await expect(reloadedDialog).toBeVisible();
      await expect(reloadedDialog.getByTestId('permission-grant-expires-at')).toHaveCount(0);
      const reloadedGuestRow = reloadedDialog
        .getByTestId('permission-row-direct')
        .filter({ hasText: DEV_GUEST_NAME })
        .first();
      await expect(reloadedGuestRow.getByTestId('permission-expiry-badge')).toBeVisible();

      // Early revocation works even before expiry and while policy is disabled
      await reloadedGuestRow.getByTestId(`permission-revoke-${guestPerm!.id}`).click();
      await expect(
        reloadedDialog
          .getByTestId('permission-row-direct')
          .filter({ hasText: DEV_GUEST_NAME })
      ).toHaveCount(0);
      createdPermId = null;

      expect(errors.pageErrors).toEqual([]);
      expect(errors.serverErrors).toEqual([]);
      expect(errors.cspViolations).toEqual([]);
    } finally {
      const cleanupErrors: unknown[] = [];
      if (folderId) {
        try {
          await cleanupFolderGuestPermission(
            admin.api,
            folderId,
            createdPermId ?? undefined
          );
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      try {
        await restoreDefaultPolicy(admin.api);
      } catch (err) {
        cleanupErrors.push(err);
      }
      try {
        await admin.context.close();
      } catch (err) {
        cleanupErrors.push(err);
      }
      if (cleanupErrors.length > 0) {
        throw new AggregateError(
          cleanupErrors,
          `E2E Test 2 cleanup failed (${cleanupErrors.length} item(s))`
        );
      }
    }
  });

  test('revokes BOTH non-expiring (preview table) and finite-expiry (active grants table) external_partner share grants early', async ({
    browser,
  }) => {
    const tag = shortId();
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const secAdmin = await openActor(browser, DEV_SEC_ID);
    const errors = await attachErrorCollectors(secAdmin.page);
    const unrevokedGrantIds = new Set<string>();

    try {
      await restoreDefaultPolicy(admin.api);

      const folder = await createFolderViaApi(admin.api, {
        parentId: null,
        name: `grant-revoke-${tag}`,
        classification: 'confidential',
      });
      const finiteFile = await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: `partner-finite-${tag}.txt`,
        content: 'Finite-expiry external partner share grant revocation test',
      });
      const nullFile = await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: `partner-null-${tag}.txt`,
        content: 'Non-expiring external partner share grant revocation test',
      });

      const wfId = await publishExternalShareWorkflow(admin.api, tag);

      // 1) Create a finite-expiry grant under required mode
      const evFiniteRes = await admin.api.post('/api/governance/events', {
        headers: { Origin: WEB_ORIGIN, 'Idempotency-Key': `e2e-exp-finite-${tag}` },
        data: {
          triggerEvent: 'file.share_requested',
          targetFileId: finiteFile.id,
          purpose: 'share_allow',
          definitionId: wfId,
          definitionRevision: 1,
          actionPayload: { scope: 'external_partner', expiresInHours: 48 },
          eventFacts: { classification: 'confidential' },
        },
      });
      expect(evFiniteRes.status()).toBe(201);
      const evFiniteData = (await evFiniteRes.json()) as {
        approval: { id: string; targetVersion: string };
      };
      const decideFiniteRes = await secAdmin.api.post(
        `/api/governance/approvals/${encodeURIComponent(evFiniteData.approval.id)}/decide`,
        {
          headers: { Origin: WEB_ORIGIN },
          data: {
            decision: 'approved',
            expectedTargetVersion: evFiniteData.approval.targetVersion,
          },
        }
      );
      expect(decideFiniteRes.status()).toBe(200);
      const decidedFinite = (await decideFiniteRes.json()) as {
        operation: { status: string; result?: { grantId?: string; shareGrantId?: string } };
      };
      const finiteGrantId =
        decidedFinite.operation.result?.shareGrantId ?? decidedFinite.operation.result?.grantId;
      if (finiteGrantId) {
        unrevokedGrantIds.add(finiteGrantId);
      }
      expect(decidedFinite.operation.status).toBe('committed');
      expect(finiteGrantId).toBeTruthy();

      // 2) Relax to disabled briefly to create a non-expiring grant
      const cur = await getPolicyViaApi(admin.api);
      const disableRes = await admin.api.patch('/api/admin/external-share-expiry', {
        headers: { Origin: WEB_ORIGIN },
        data: {
          mode: 'disabled',
          maxDays: null,
          reason: `E2E grant revoke ${tag}`,
          expectedVersion: cur.version,
        },
      });
      expect(disableRes.status()).toBe(200);

      const evNullRes = await admin.api.post('/api/governance/events', {
        headers: { Origin: WEB_ORIGIN, 'Idempotency-Key': `e2e-exp-null-${tag}` },
        data: {
          triggerEvent: 'file.share_requested',
          targetFileId: nullFile.id,
          purpose: 'share_allow',
          definitionId: wfId,
          definitionRevision: 1,
          actionPayload: { scope: 'external_partner' },
          eventFacts: { classification: 'confidential' },
        },
      });
      expect(evNullRes.status()).toBe(201);
      const evNullData = (await evNullRes.json()) as {
        approval: { id: string; targetVersion: string };
      };
      const decideNullRes = await secAdmin.api.post(
        `/api/governance/approvals/${encodeURIComponent(evNullData.approval.id)}/decide`,
        {
          headers: { Origin: WEB_ORIGIN },
          data: {
            decision: 'approved',
            expectedTargetVersion: evNullData.approval.targetVersion,
          },
        }
      );
      expect(decideNullRes.status()).toBe(200);
      const decidedNull = (await decideNullRes.json()) as {
        operation: { status: string; result?: { grantId?: string; shareGrantId?: string } };
      };
      const nullGrantId =
        decidedNull.operation.result?.shareGrantId ?? decidedNull.operation.result?.grantId;
      if (nullGrantId) {
        unrevokedGrantIds.add(nullGrantId);
      }
      expect(decidedNull.operation.status).toBe('committed');
      expect(nullGrantId).toBeTruthy();

      // sec_admin opens /admin/governance: revokes FINITE grant from active grants table (P2 #7)
      await secAdmin.page.goto('/admin/governance');
      const activeTable = secAdmin.page.getByTestId('active-external-share-grants-table');
      await expect(activeTable).toBeVisible();
      const finiteRow = activeTable.getByTestId(`active-share-grant-row-${finiteGrantId}`);
      await expect(finiteRow).toBeVisible();
      await expect(finiteRow).toContainText(finiteFile.name);
      await expect(finiteRow).not.toContainText('無期限');
      await finiteRow.getByTestId(`active-share-grant-revoke-${finiteGrantId}`).click();
      await expect(finiteRow).toHaveCount(0);
      unrevokedGrantIds.delete(finiteGrantId!);

      // And revokes NON-EXPIRING grant from preview table
      const section = secAdmin.page.getByTestId('external-share-expiry-section');
      await section.getByTestId('external-share-expiry-mode-required').check();
      await section.getByTestId('external-share-expiry-preview-btn').click();
      const previewResult = section.getByTestId('external-share-expiry-preview-result');
      await expect(previewResult).toBeVisible();
      const nullRow = previewResult.getByTestId(
        `external-share-preview-row-share_grant-${nullGrantId}`
      );
      await expect(nullRow).toBeVisible();
      const beforeCount = Number(
        await section.getByTestId('external-share-expiry-total-affected').textContent()
      );
      await nullRow.getByTestId(`external-share-revoke-grant-${nullGrantId}`).click();
      await expect(section.getByTestId('external-share-expiry-notice')).toContainText('早期失効');
      await expect(nullRow).toHaveCount(0);
      unrevokedGrantIds.delete(nullGrantId!);
      const afterCount = Number(
        await section.getByTestId('external-share-expiry-total-affected').textContent()
      );
      expect(afterCount).toBe(beforeCount - 1);

      expect(errors.pageErrors).toEqual([]);
      expect(errors.serverErrors).toEqual([]);
      expect(errors.cspViolations).toEqual([]);
    } finally {
      const cleanupErrors: unknown[] = [];
      for (const gid of unrevokedGrantIds) {
        try {
          await cleanupShareGrantBestEffort(admin.api, gid);
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      try {
        await restoreDefaultPolicy(admin.api);
      } catch (err) {
        cleanupErrors.push(err);
      }
      for (const ctx of [admin.context, secAdmin.context]) {
        try {
          await ctx.close();
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      if (cleanupErrors.length > 0) {
        throw new AggregateError(
          cleanupErrors,
          `E2E Test 3 cleanup failed (${cleanupErrors.length} item(s))`
        );
      }
    }
  });
});
