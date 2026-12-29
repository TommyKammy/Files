import { randomUUID } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';

const IDP_ORIGIN = `http://127.0.0.1:${process.env.E2E_OLTP_IDP_PORT ?? 18792}`;
const WEB_ORIGIN =
  process.env.E2E_OLTP_WEB_ORIGIN ??
  `http://localhost:${process.env.E2E_OLTP_WEB_PORT ?? 13001}`;

function shortToken(): string {
  return `oltp${randomUUID().replaceAll('-', '').slice(0, 10)}`;
}

async function expectRootFolders(page: Page, expectConf: boolean): Promise<void> {
  const main = page.getByRole('main');
  await expect(main.getByRole('button', { name: '全社共有', exact: true })).toBeVisible();
  if (expectConf) {
    await expect(main.getByRole('button', { name: '機密プロジェクト', exact: true })).toBeVisible();
  } else {
    await expect(main.getByRole('button', { name: '機密プロジェクト', exact: true })).toHaveCount(0);
  }
}

async function uploadThroughFileChooser(
  page: Page,
  payload: { name: string; mimeType: string; content: string }
): Promise<void> {
  const chooserPromise = page.waitForEvent('filechooser');
  await page.getByRole('button', { name: 'ファイルを選択', exact: true }).click();
  const chooser = await chooserPromise;
  await chooser.setFiles({
    name: payload.name,
    mimeType: payload.mimeType,
    buffer: Buffer.from(payload.content, 'utf8'),
  });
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
  page.on('pageerror', (err) => {
    pageErrors.push(err.message);
  });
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

async function expectClientCachesPurged(page: Page): Promise<void> {
  await expect
    .poll(async () =>
      page.evaluate(async () => {
        const hint = window.sessionStorage.getItem('files_sync_scope_v1');
        let syncDbCount = 0;
        if (typeof window.indexedDB?.databases === 'function') {
          const dbs = await window.indexedDB.databases();
          syncDbCount = dbs.filter((d) => d.name?.startsWith('files_sync_ws_v1:')).length;
        }
        return { hint, syncDbCount };
      })
    )
    .toEqual({ hint: null, syncDbCount: 0 });
}

test.describe('Phase 5 Item 1b: apps/web -> apps/api-oltp cutover E2E', () => {
  test('OIDC PKCE ブラウザリダイレクト認証で /workspace が PostgreSQL OLTP 上で表示される', async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    const health = await page.request.get('/api/health');
    expect(health.status()).toBe(200);
    expect(await health.json()).toEqual({ status: 'ok', profile: 'enterprise_oltp' });

    await page.goto('/workspace');
    await expect(
      page.getByRole('heading', { name: 'Files ワークスペースへサインイン' })
    ).toBeVisible();

    await page.goto('/auth/login?tenant=tenant-default&returnTo=%2Fworkspace');
    await page.waitForURL('**/workspace');

    await expectRootFolders(page, true);
    await expect(page.getByText('Dev Admin', { exact: true })).toBeVisible();

    const meRes = await page.request.get('/api/auth/me');
    expect(meRes.status()).toBe(200);
    const me = (await meRes.json()) as {
      user: { id: string; tenantId: string; role: string; displayName: string; sessionId: string | null };
    };
    expect(me.user.id).toBe('dev-admin-001');
    expect(me.user.tenantId).toBe('tenant-default');
    expect(me.user.role).toBe('sys_admin');
    expect(me.user.displayName).toBe('Dev Admin');
    expect(typeof me.user.sessionId).toBe('string');

    expect(errors.pageErrors).toEqual([]);
    expect(errors.serverErrors).toEqual([]);
    expect(await errors.getCspViolations()).toEqual([]);
  });

  test('開発ログイン → フォルダ作成・永続化 → 日本語ファイルアップロード・ダウンロード・検索', async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    await page.goto('/workspace');
    const sysAdminButton = page.getByRole('button', {
      name: /システム管理者 \(sys_admin\)/,
    });
    await expect(sysAdminButton).toBeVisible();
    await sysAdminButton.click();
    await expectRootFolders(page, true);

    const folderName = `e2e-oltp-${shortToken()}`;
    const searchToken = shortToken();
    const fileName = `${searchToken}.txt`;
    const fileContent = `OLTP E2E upload ${randomUUID()}\n日本語テキスト検証です。\n`;

    // 1. UI modal folder creation
    await page.getByRole('button', { name: '新規フォルダ', exact: true }).click();
    const dialog = page.getByRole('dialog', { name: '新規フォルダを作成' });
    await expect(dialog).toBeVisible();
    await dialog.locator('#workspace-modal-name').fill(folderName);
    await dialog.locator('#workspace-modal-classification').selectOption('internal');
    const createFolderResPromise = page.waitForResponse(
      (res) => res.request().method() === 'POST' && new URL(res.url()).pathname === '/api/folders'
    );
    await dialog.getByRole('button', { name: '保存', exact: true }).click();
    await expect(dialog).toBeHidden();
    const createFolderRes = await createFolderResPromise;
    expect(createFolderRes.status()).toBe(201);

    // 2. Reload to confirm PostgreSQL persistence (not optimistic state)
    await page.reload();
    await expectRootFolders(page, true);
    const folderRow = page.getByRole('main').getByRole('button', { name: folderName, exact: true });
    await expect(folderRow).toBeVisible();
    await folderRow.dblclick();

    await expect
      .poll(() => new URL(page.url()).searchParams.get('folderId'))
      .toBeTruthy();
    await expect(page.getByText('実効ロール: owner')).toBeVisible();
    const createdFolderId = new URL(page.url()).searchParams.get('folderId')!;

    // 3. Upload UTF-8 Japanese file via UI file chooser
    await uploadThroughFileChooser(page, {
      name: fileName,
      mimeType: 'text/plain',
      content: fileContent,
    });
    await expect(page.getByRole('main').getByRole('button', { name: fileName, exact: true })).toBeVisible();

    // 4. Verify content URL + exact downloaded bytes + nosniff header
    const childrenRes = await page.request.get(
      `/api/folders/${encodeURIComponent(createdFolderId)}/children?include=breadcrumbs`
    );
    expect(childrenRes.status()).toBe(200);
    const childrenBody = (await childrenRes.json()) as {
      files: Array<{ id: string; name: string; size_bytes: number }>;
    };
    const uploaded = childrenBody.files.find((f) => f.name === fileName);
    expect(uploaded).toBeTruthy();
    expect(uploaded!.size_bytes).toBe(Buffer.byteLength(fileContent, 'utf8'));

    const urlRes = await page.request.get(
      `/api/files/${encodeURIComponent(uploaded!.id)}/content-url?intent=download`
    );
    expect(urlRes.status()).toBe(200);
    const urlBody = (await urlRes.json()) as { url: string; disposition: string };
    expect(urlBody.disposition).toBe('attachment');

    const dlRes = await page.request.get(urlBody.url);
    expect(dlRes.status()).toBe(200);
    expect(dlRes.headers()['x-content-type-options']).toBe('nosniff');
    expect(await dlRes.text()).toBe(fileContent);

    // 5. Verify authorized search UI page
    await page.goto(`/workspace/search?q=${encodeURIComponent(searchToken)}`);
    await expect(page.getByText(fileName, { exact: true })).toBeVisible();

    expect(errors.pageErrors).toEqual([]);
    expect(errors.serverErrors).toEqual([]);
    expect(await errors.getCspViolations()).toEqual([]);
  });

  test('Closure Table ACL 境界（member は機密ルート不可視）と SCIM 即時サスペンド + ログアウト', async ({
    browser,
  }) => {
    // 1. Member sees only 全社共有, never 機密プロジェクト
    const memberCtx = await browser.newContext({ baseURL: WEB_ORIGIN });
    const memberPage = await memberCtx.newPage();
    await memberPage.goto('/workspace');
    await memberPage.getByRole('button', { name: /一般メンバー \(member\)/ }).click();
    await expectRootFolders(memberPage, false);

    const memberSearch = await memberPage.request.get(
      `/api/search?q=${encodeURIComponent('機密')}`
    );
    expect(memberSearch.status()).toBe(200);
    const memberSearchBody = (await memberSearch.json()) as {
      folders: Array<{ name: string }>;
      results: Array<{ name: string }>;
    };
    expect(memberSearchBody.folders.some((f) => f.name === '機密プロジェクト')).toBe(false);
    await memberCtx.close();

    // 2. Admin creates SCIM token -> provisions user -> user signs in via OIDC -> SCIM suspends -> instant 401
    const adminCtx = await browser.newContext({ baseURL: WEB_ORIGIN });
    const adminPage = await adminCtx.newPage();
    await adminPage.goto('/workspace');
    await adminPage.getByRole('button', { name: /システム管理者 \(sys_admin\)/ }).click();
    await expectRootFolders(adminPage, true);

    const tokRes = await adminPage.request.post('/api/admin/scim-tokens', {
      headers: {
        Origin: WEB_ORIGIN,
        'Idempotency-Key': `e2e-scim-token-${shortToken()}`,
      },
      data: { name: `e2e-scim-${shortToken()}`, idpIssuer: IDP_ORIGIN },
    });
    expect(tokRes.status()).toBe(201);
    const scimToken = ((await tokRes.json()) as { token: string }).token;

    const scimEmail = `scim-${shortToken()}@example.com`;
    const scimSub = `sub-${shortToken()}`;
    const createUserRes = await adminPage.request.post('/scim/v2/Users', {
      headers: {
        Authorization: `Bearer ${scimToken}`,
        'Content-Type': 'application/scim+json',
      },
      data: {
        externalId: scimSub,
        userName: scimEmail,
        displayName: 'SCIM E2E User',
        active: true,
      },
    });
    expect(createUserRes.status()).toBe(201);
    const scimUserId = ((await createUserRes.json()) as { id: string }).id;

    // Tell Mock OIDC IdP to issue claims for the newly provisioned SCIM user
    const claimsSet = await adminPage.request.post(`${IDP_ORIGIN}/__test/next-claims`, {
      data: {
        sub: scimSub,
        email: scimEmail,
        email_verified: true,
        name: 'SCIM E2E User',
      },
    });
    expect(claimsSet.status()).toBe(200);

    const scimCtx = await browser.newContext({ baseURL: WEB_ORIGIN });
    const scimPage = await scimCtx.newPage();
    await scimPage.goto('/auth/login?tenant=tenant-default&returnTo=%2Fworkspace');
    await scimPage.waitForURL('**/workspace');
    await expect(scimPage.getByText('SCIM E2E User', { exact: true })).toBeVisible();

    // Suspend user via SCIM PATCH
    const suspendRes = await adminPage.request.patch(`/scim/v2/Users/${scimUserId}`, {
      headers: {
        Authorization: `Bearer ${scimToken}`,
        'Content-Type': 'application/scim+json',
      },
      data: {
        Operations: [{ op: 'Replace', path: 'active', value: false }],
      },
    });
    expect(suspendRes.status()).toBe(200);

    // Session MUST be revoked immediately on next API call and reload returns to sign-in
    const scimMe = await scimPage.request.get('/api/auth/me');
    expect(scimMe.status()).toBe(401);
    await scimPage.reload();
    await expect(
      scimPage.getByRole('heading', { name: 'Files ワークスペースへサインイン' })
    ).toBeVisible();
    await expectClientCachesPurged(scimPage);
    await scimCtx.close();

    // 3. Explicit logout clears admin session
    const logoutRes = await adminPage.request.post('/auth/logout', {
      headers: { Origin: WEB_ORIGIN },
    });
    expect(logoutRes.status()).toBe(200);
    expect((await adminPage.request.get('/api/auth/me')).status()).toBe(401);
    await adminPage.reload();
    await expect(
      adminPage.getByRole('heading', { name: 'Files ワークスペースへサインイン' })
    ).toBeVisible();
    await expectClientCachesPurged(adminPage);
    await adminCtx.close();
  });
});
