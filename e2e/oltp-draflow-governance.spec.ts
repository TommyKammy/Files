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

function shortId(): string {
  return randomUUID().replaceAll('-', '').slice(0, 8);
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

async function createFolderViaApi(
  api: APIRequestContext,
  input: {
    parentId: string | null;
    name: string;
    classification?: 'internal' | 'public' | 'confidential';
  }
): Promise<{ id: string; name: string }> {
  const res = await api.post('/api/folders', {
    headers: { Origin: WEB_ORIGIN },
    data: {
      parentId: input.parentId,
      name: input.name,
      classification: input.classification ?? 'confidential',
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

async function grantPermissionViaApi(
  api: APIRequestContext,
  input: {
    targetType: 'folder' | 'file';
    targetId: string;
    granteeType: 'user' | 'group';
    granteeId: string;
    role: string;
  }
): Promise<{ id: string; version: number }> {
  const res = await api.post('/api/permissions', {
    headers: { Origin: WEB_ORIGIN, 'Idempotency-Key': randomUUID() },
    data: input,
  });
  expect([200, 201], 'POST /api/permissions').toContain(res.status());
  return (await res.json()) as { id: string; version: number };
}

async function revokePermissionViaApi(
  api: APIRequestContext,
  permissionId: string,
  expectedVersion: number
): Promise<void> {
  const res = await api.delete(
    `/api/permissions/${encodeURIComponent(permissionId)}?expectedVersion=${encodeURIComponent(String(expectedVersion))}`,
    {
      headers: { Origin: WEB_ORIGIN, 'Idempotency-Key': randomUUID() },
    }
  );
  expect(res.status(), 'DELETE /api/permissions/:id').toBe(200);
}

async function publishShareGovernanceViaApi(
  api: APIRequestContext,
  tag: string
): Promise<{ ruleId: string; workflowId: string }> {
  const ruleId = `e2e-gov-rule-${tag}`;
  const workflowId = `e2e-gov-wf-${tag}`;

  const ruleRes = await api.post('/api/governance/rules', {
    headers: { Origin: WEB_ORIGIN },
    data: {
      rule: {
        schema: 'draflow.rule',
        schemaVersion: 1,
        id: ruleId,
        revision: 1,
        semanticsVersion: 'strict/1',
        title: `E2E Share Rule ${tag}`,
        inputSchema: {
          id: 'gov-input',
          revision: 1,
          fields: {
            classification: { type: 'string', required: true, nullable: false },
            dlpMatchCount: { type: 'number', required: false, nullable: true, integer: true },
          },
        },
        when: {
          any: [
            { field: 'classification', op: 'eq', value: 'confidential' },
            { field: 'dlpMatchCount', op: 'gte', value: 1 },
          ],
        },
      },
    },
  });
  expect(ruleRes.status(), 'POST /api/governance/rules').toBe(201);

  const wfRes = await api.post('/api/governance/workflows', {
    headers: { Origin: WEB_ORIGIN },
    data: {
      definitionId: workflowId,
      revision: 1,
      name: `E2E Share Approval ${tag}`,
      triggerEvent: 'file.share_requested',
      pinnedRuleId: ruleId,
      pinnedRuleRevision: 1,
      approvalPolicyId: `e2e-pol-${tag}`,
      approvalPolicyRevision: 1,
    },
  });
  expect(wfRes.status(), 'POST /api/governance/workflows').toBe(201);

  return { ruleId, workflowId };
}

async function triggerShareEventViaApi(
  api: APIRequestContext,
  input: { fileId: string; workflowId: string; idempotencyKey: string }
): Promise<{ operation: { id: string; status: string }; approval: { id: string } }> {
  const res = await api.post('/api/governance/events', {
    headers: {
      Origin: WEB_ORIGIN,
      'Idempotency-Key': input.idempotencyKey,
    },
    data: {
      triggerEvent: 'file.share_requested',
      targetFileId: input.fileId,
      purpose: 'share_allow',
      definitionId: input.workflowId,
      definitionRevision: 1,
      actionPayload: { scope: 'external_partner', expiresInHours: 48 },
      eventFacts: { classification: 'confidential' },
    },
  });
  expect(res.status(), 'POST /api/governance/events').toBe(201);
  return (await res.json()) as {
    operation: { id: string; status: string };
    approval: { id: string };
  };
}

function attachErrorCollectors(page: Page): {
  pageErrors: string[];
  serverErrors: string[];
  getCspViolations: () => Promise<string[]>;
} {
  const pageErrors: string[] = [];
  const serverErrors: string[] = [];
  void page.addInitScript(() => {
    const key = '__e2eCspViolations';
    const win = window as unknown as Record<string, string[]>;
    if (!Array.isArray(win[key])) win[key] = [];
    document.addEventListener('securitypolicyviolation', (event) => {
      win[key].push(`${event.violatedDirective}:${event.blockedURI || 'inline'}`);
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
  return {
    pageErrors,
    serverErrors,
    getCspViolations: async () =>
      page.evaluate(() => {
        const win = window as unknown as Record<string, string[] | undefined>;
        return win.__e2eCspViolations ?? [];
      }),
  };
}

test.describe('Phase 5 Item 1c-3: Draflow governance UI <-> apps/api-oltp E2E', () => {
  test('AC-36 / AC-37 / AC-38 / AC-41: blocks member access, renders accessible approval queue & definitions, commits approved share, and returns rejected share', async ({
    browser,
  }) => {
    const tag = shortId();
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const secAdmin = await openActor(browser, DEV_SEC_ID);
    const member = await openActor(browser, DEV_MEMBER_ID);
    const secErrors = attachErrorCollectors(secAdmin.page);
    const memberErrors = attachErrorCollectors(member.page);

    try {
      const folder = await createFolderViaApi(admin.api, {
        parentId: null,
        name: `gov-e2e-${tag}`,
        classification: 'confidential',
      });
      await grantPermissionViaApi(admin.api, {
        targetType: 'folder',
        targetId: folder.id,
        granteeType: 'user',
        granteeId: DEV_MEMBER_ID,
        role: 'editor',
      });
      const fileApprove = await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: `nda-approve-${tag}.txt`,
        content: 'Confidential NDA requiring sec_admin approval',
      });
      const fileReturn = await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: `nda-return-${tag}.txt`,
        content: 'Confidential draft to be returned',
      });

      const { ruleId, workflowId } = await publishShareGovernanceViaApi(admin.api, tag);
      const opApprove = await triggerShareEventViaApi(member.api, {
        fileId: fileApprove.id,
        workflowId,
        idempotencyKey: `e2e-approve-${tag}`,
      });
      const opReturn = await triggerShareEventViaApi(member.api, {
        fileId: fileReturn.id,
        workflowId,
        idempotencyKey: `e2e-return-${tag}`,
      });
      expect(opApprove.operation.status).toBe('pending_approval');
      expect(opReturn.operation.status).toBe('pending_approval');

      // Member fails closed on /admin/governance
      await member.page.goto('/admin/governance');
      await expect(member.page.getByTestId('governance-access-denied')).toBeVisible();

      // sec_admin opens /admin/governance
      await secAdmin.page.goto('/admin/governance');
      const approvalsTab = secAdmin.page.getByTestId('governance-tab-approvals');
      await expect(approvalsTab).toBeVisible();
      await expect(approvalsTab).toHaveAttribute('role', 'tab');
      const panelId = await approvalsTab.getAttribute('aria-controls');
      const tabId = await approvalsTab.getAttribute('id');
      expect(panelId).toBeTruthy();
      expect(tabId).toBeTruthy();

      const tabPanel = secAdmin.page.locator(`[id="${panelId}"]`);
      await expect(tabPanel).toHaveAttribute('role', 'tabpanel');
      await expect(tabPanel).toHaveAttribute('aria-labelledby', tabId!);

      // Accessible scrollable table region
      const tableRegion = tabPanel.locator('div[role="region"][tabindex="0"]').first();
      await expect(tableRegion).toBeVisible();
      const regionLabelId = await tableRegion.getAttribute('aria-labelledby');
      expect(regionLabelId).toBeTruthy();
      await expect(tableRegion.locator(`caption[id="${regionLabelId}"]`)).toBeAttached();
      await expect(tableRegion.locator('thead th[scope="col"]').first()).toBeVisible();

      // Pending row shows enriched file name and display_name (not raw email)
      const approveRow = secAdmin.page.getByTestId(
        `governance-approval-row-${opApprove.operation.id}`
      );
      await expect(approveRow).toBeVisible();
      await expect(approveRow).toContainText(fileApprove.name);
      await expect(approveRow).toContainText('Dev Member');
      await expect(approveRow.locator('th[scope="row"]')).toBeVisible();

      // Inspect native <dialog> detail view and ruleEvidence
      await approveRow.getByTestId('governance-inspect-btn').click();
      const dialog = secAdmin.page.getByRole('dialog', { name: 'ガバナンス操作詳細' });
      await expect(dialog).toBeVisible();
      await expect(dialog).toContainText('承認待ち');
      await expect(dialog).toContainText('ruleEvidence');
      await dialog.getByRole('button', { name: '詳細ダイアログを閉じる' }).click();
      await expect(dialog).toBeHidden();

      // Approve -> committed
      await approveRow.getByTestId('governance-approve-btn').click();
      const notice = secAdmin.page.getByTestId('governance-decision-notice');
      await expect(notice).toBeVisible();
      await expect(notice).toContainText('committed');

      // Return (reject with reason='returned') -> rejected
      const returnRow = secAdmin.page.getByTestId(
        `governance-approval-row-${opReturn.operation.id}`
      );
      await expect(returnRow).toBeVisible();
      await returnRow.getByTestId('governance-return-btn').click();
      await expect(notice).toContainText('rejected');
      await expect(notice).toContainText('returned');

      // Approved filter shows receipt digest
      await secAdmin.page.getByTestId('governance-filter-approved').click();
      const approvedRow = secAdmin.page.getByTestId(
        `governance-approval-row-${opApprove.operation.id}`
      );
      await expect(approvedRow).toBeVisible();
      await expect(approvedRow).toContainText('receipt:');

      // Rejected filter shows returned row
      await secAdmin.page.getByTestId('governance-filter-rejected').click();
      await expect(
        secAdmin.page.getByTestId(`governance-approval-row-${opReturn.operation.id}`)
      ).toBeVisible();

      // Definitions tab lists published rule and pinned workflow
      await secAdmin.page.getByTestId('governance-tab-definitions').click();
      await expect(secAdmin.page.getByText(`${workflowId}@r1`)).toBeVisible();
      await expect(secAdmin.page.getByText(`${ruleId}@r1`).first()).toBeVisible();

      expect(secErrors.pageErrors).toEqual([]);
      expect(secErrors.serverErrors).toEqual([]);
      expect(await secErrors.getCspViolations()).toEqual([]);
      expect(memberErrors.pageErrors).toEqual([]);
      expect(memberErrors.serverErrors).toEqual([]);
      expect(await memberErrors.getCspViolations()).toEqual([]);
    } finally {
      await admin.context.close();
      await secAdmin.context.close();
      await member.context.close();
    }
  });

  test('AC-37 / SEC-01: refuses host execution in UI when requester permission was revoked before approval', async ({
    browser,
  }) => {
    const tag = shortId();
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const secAdmin = await openActor(browser, DEV_SEC_ID);
    const member = await openActor(browser, DEV_MEMBER_ID);
    const secErrors = attachErrorCollectors(secAdmin.page);

    try {
      const folder = await createFolderViaApi(admin.api, {
        parentId: null,
        name: `gov-revoke-${tag}`,
        classification: 'confidential',
      });
      const memberPerm = await grantPermissionViaApi(admin.api, {
        targetType: 'folder',
        targetId: folder.id,
        granteeType: 'user',
        granteeId: DEV_MEMBER_ID,
        role: 'editor',
      });
      const file = await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: `revoked-share-${tag}.txt`,
        content: 'Confidential content whose requester loses access before approval',
      });

      const { workflowId } = await publishShareGovernanceViaApi(admin.api, tag);
      const op = await triggerShareEventViaApi(member.api, {
        fileId: file.id,
        workflowId,
        idempotencyKey: `e2e-revoke-${tag}`,
      });

      // Revoke member's folder permission before sec_admin approves
      await revokePermissionViaApi(admin.api, memberPerm.id, memberPerm.version);

      await secAdmin.page.goto('/admin/governance');
      const row = secAdmin.page.getByTestId(`governance-approval-row-${op.operation.id}`);
      await expect(row).toBeVisible();
      await row.getByTestId('governance-approve-btn').click();

      const notice = secAdmin.page.getByTestId(
        `governance-refused-notice-${op.operation.id}`
      );
      await expect(notice).toBeVisible();
      await expect(notice).toContainText('refused');

      expect(secErrors.pageErrors).toEqual([]);
      expect(secErrors.serverErrors).toEqual([]);
      expect(await secErrors.getCspViolations()).toEqual([]);
    } finally {
      await admin.context.close();
      await secAdmin.context.close();
      await member.context.close();
    }
  });

  test('P1/P2 regressions: purges governance state on 403 revocation and refreshes active filter after decision', async ({
    browser,
  }) => {
    const tag = shortId();
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const secAdmin = await openActor(browser, DEV_SEC_ID);
    const member = await openActor(browser, DEV_MEMBER_ID);

    try {
      const folder = await createFolderViaApi(admin.api, {
        parentId: null,
        name: `gov-reg-${tag}`,
        classification: 'confidential',
      });
      await grantPermissionViaApi(admin.api, {
        targetType: 'folder',
        targetId: folder.id,
        granteeType: 'user',
        granteeId: DEV_MEMBER_ID,
        role: 'editor',
      });
      const file1 = await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: `filter-race-1-${tag}.txt`,
        content: 'File 1 for filter race test',
      });
      const file2 = await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: `filter-race-2-${tag}.txt`,
        content: 'File 2 staying pending',
      });

      const { workflowId } = await publishShareGovernanceViaApi(admin.api, tag);
      const op1 = await triggerShareEventViaApi(member.api, {
        fileId: file1.id,
        workflowId,
        idempotencyKey: `e2e-reg1-${tag}`,
      });
      const op2 = await triggerShareEventViaApi(member.api, {
        fileId: file2.id,
        workflowId,
        idempotencyKey: `e2e-reg2-${tag}`,
      });

      await secAdmin.page.goto('/admin/governance');
      const row1 = secAdmin.page.getByTestId(`governance-approval-row-${op1.operation.id}`);
      const row2 = secAdmin.page.getByTestId(`governance-approval-row-${op2.operation.id}`);
      await expect(row1).toBeVisible();
      await expect(row2).toBeVisible();

      // P2: Delay POST /decide, switch to 'approved' filter before it resolves, ensure pending row2 does NOT appear under 'approved'
      let releaseDecide!: () => void;
      const decideGate = new Promise<void>((resolve) => {
        releaseDecide = resolve;
      });
      let decideIntercepted!: () => void;
      const decideStarted = new Promise<void>((resolve) => {
        decideIntercepted = resolve;
      });
      const decidePattern = `**/api/governance/approvals/${op1.approval.id}/decide`;
      await secAdmin.page.route(decidePattern, async (route) => {
        decideIntercepted();
        await decideGate;
        await route.continue();
      });

      await row1.getByTestId('governance-approve-btn').click();
      await decideStarted;
      await secAdmin.page.getByTestId('governance-filter-approved').click();
      releaseDecide();

      await expect(secAdmin.page.getByTestId('governance-decision-notice')).toContainText(
        'committed'
      );
      await secAdmin.page.unroute(decidePattern);
      await expect(row1).toBeVisible();
      await expect(row2).toBeHidden();

      // P1: Revocation (403) during refresh clears previously rendered metadata and fails closed
      const listPattern = '**/api/governance/approvals*';
      await secAdmin.page.route(listPattern, (route) =>
        route.fulfill({
          status: 403,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'Forbidden', code: 'FORBIDDEN' }),
        })
      );
      await secAdmin.page.getByRole('button', { name: '再読み込み' }).click();
      await expect(secAdmin.page.getByTestId('governance-access-denied')).toBeVisible();
      await expect(row1).toBeHidden();
      await secAdmin.page.unroute(listPattern);
    } finally {
      await admin.context.close();
      await secAdmin.context.close();
      await member.context.close();
    }
  });
});
