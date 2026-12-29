import { randomUUID } from 'node:crypto';
import { expect, test, type APIRequestContext, type Browser, type BrowserContext, type Page } from '@playwright/test';

const WEB_ORIGIN =
  process.env.E2E_OLTP_WEB_ORIGIN ??
  `http://localhost:${process.env.E2E_OLTP_WEB_PORT ?? 13001}`;

const DEV_ADMIN_ID = 'dev-admin-001';
const DEV_MEMBER_ID = 'dev-member-001';
const ROOT_SHARED_ID = 'root-shared-001';

function shortToken(): string {
  return `tl${randomUUID().replaceAll('-', '').slice(0, 8)}`;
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
  input: { parentId: string; name: string; classification?: 'internal' | 'public' | 'confidential' }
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
  input: { folderId: string; name: string; mimeType?: string; content: string }
): Promise<{ id: string; name: string }> {
  const bytes = Buffer.from(input.content, 'utf8');
  const mimeType = input.mimeType ?? 'text/plain';
  const initRes = await api.post('/api/files/upload-init', {
    headers: { Origin: WEB_ORIGIN },
    data: {
      folderId: input.folderId,
      fileName: input.name,
      mimeType,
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
    headers: { Origin: WEB_ORIGIN, 'Content-Type': mimeType },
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
    expectedPermissionId?: string;
    expectedVersion?: number;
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

test.describe('Phase 5 Item 1c-1: <timeline-kit> apps/web <-> apps/api-oltp E2E', () => {
  test('AC-26 / AC-34 / AC-35 / OBS-01: Shadow DOM, Linear theme, ARIA tabpanel, IME guard, edit/delete, Activity projection, and draft discard', async ({
    browser,
  }) => {
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const member = await openActor(browser, DEV_MEMBER_ID);
    const errors = attachErrorCollectors(member.page);

    try {
      const folder = await createFolderViaApi(admin.api, {
        parentId: ROOT_SHARED_ID,
        name: `tl-oltp-${shortToken()}`,
        classification: 'internal',
      });
      const memberPerm = await grantPermissionViaApi(admin.api, {
        targetType: 'folder',
        targetId: folder.id,
        granteeType: 'user',
        granteeId: DEV_MEMBER_ID,
        role: 'viewer',
      });

      const fileAName = `alpha-${shortToken()}.txt`;
      const fileBName = `beta-${shortToken()}.txt`;
      await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: fileAName,
        content: 'OLTP TimelineKit file A',
      });
      await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: fileBName,
        content: 'OLTP TimelineKit file B',
      });

      await member.page.goto(`/workspace?folderId=${encodeURIComponent(folder.id)}`);
      const main = member.page.getByRole('main');
      await expect(main.getByRole('button', { name: fileAName, exact: true })).toBeVisible();
      await expect(main.getByRole('button', { name: fileBName, exact: true })).toBeVisible();

      // Open Inspector -> Comments tab on File A
      await main.getByRole('button', { name: fileAName, exact: true }).click();
      await member.page.keyboard.press('i');
      const commentsTab = member.page.getByTestId('inspector-tab-comments');
      await commentsTab.click();

      // Light-DOM ARIA tablist / tabpanel relationship (strictly outside Shadow DOM)
      const panelId = await commentsTab.getAttribute('aria-controls');
      const tabId = await commentsTab.getAttribute('id');
      expect(panelId).toBeTruthy();
      expect(tabId).toBeTruthy();
      const tabPanel = member.page.getByRole('tabpanel');
      await expect(tabPanel).toHaveAttribute('id', panelId!);
      await expect(tabPanel).toHaveAttribute('aria-labelledby', tabId!);

      const tlHost = member.page.getByTestId('timeline-kit-comments');
      await expect(tlHost).toBeVisible();

      // Shadow DOM mount + Linear accent token applied under CSP
      const hasShadowAndAccent = await tlHost.evaluate((el) => {
        const style = getComputedStyle(el);
        return {
          hasShadow: Boolean(el.shadowRoot),
          accent: style.getPropertyValue('--timeline-accent').trim().toLowerCase(),
        };
      });
      expect(hasShadowAndAccent.hasShadow).toBe(true);
      expect(hasShadowAndAccent.accent).toBe('#5e6ad2');

      // AC-35: Japanese IME composition inside Shadow DOM composer must NOT submit prematurely
      let commentPostCount = 0;
      member.page.on('request', (req) => {
        if (req.method() === 'POST' && req.url().includes('/timeline/comments')) {
          commentPostCount += 1;
        }
      });

      const composer = member.page.getByTestId('comment-composer-input');
      await expect(composer).toBeVisible();
      await composer.focus();
      await composer.evaluate((el) => {
        const ta = el as HTMLTextAreaElement;
        ta.value = '日本語IME変換中';
        ta.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true, data: '日本語' }));
        ta.dispatchEvent(
          new InputEvent('input', { bubbles: true, data: '日本語IME変換中', isComposing: true })
        );
        ta.dispatchEvent(
          new KeyboardEvent('keydown', {
            key: 'Enter',
            keyCode: 229,
            bubbles: true,
            cancelable: true,
            isComposing: true,
          })
        );
        ta.dispatchEvent(
          new CompositionEvent('compositionend', { bubbles: true, data: '日本語IME変換中' })
        );
      });
      await member.page.waitForTimeout(200);
      expect(commentPostCount).toBe(0);
      await expect(tlHost).not.toContainText('日本語IME変換中');

      // Explicit submit persists to PostgreSQL and shows actor displayName
      const finalCommentText = `TimelineKit確定-${shortToken()}`;
      await composer.fill(finalCommentText);
      await member.page.getByTestId('comment-submit-button').click();
      await expect(tlHost).toContainText(finalCommentText);
      await expect(tlHost).toContainText('Dev Member');

      // Edit via entryActions + verify IME composition Enter inside host edit textarea does NOT save
      let patchCount = 0;
      member.page.on('request', (req) => {
        if (req.method() === 'PATCH' && req.url().includes('/api/comments/')) {
          patchCount += 1;
        }
      });
      await tlHost.getByRole('button', { name: /編集/ }).first().click();
      const editInput = member.page.getByTestId('timeline-comment-edit-input');
      await expect(editInput).toBeVisible();
      await editInput.evaluate((el) => {
        const ta = el as HTMLTextAreaElement;
        ta.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true, data: '編集' }));
        ta.dispatchEvent(
          new KeyboardEvent('keydown', {
            key: 'Enter',
            keyCode: 229,
            metaKey: true,
            bubbles: true,
            cancelable: true,
            isComposing: true,
          })
        );
        ta.dispatchEvent(new CompositionEvent('compositionend', { bubbles: true, data: '編集' }));
      });
      expect(patchCount).toBe(0);

      const editedText = `更新済み-${shortToken()}`;
      await editInput.fill(editedText);
      await member.page.getByTestId('timeline-comment-edit-save').click();
      await expect(tlHost).toContainText(editedText);

      // Refresh returning 403 immediately clears open host edit box
      await tlHost.getByRole('button', { name: /編集/ }).first().click();
      await expect(member.page.getByTestId('timeline-comment-edit-box')).toBeVisible();
      await member.page.route('**/api/items/**/timeline*', (route) =>
        route.fulfill({
          status: 403,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'Forbidden' }),
        })
      );
      await tlHost.evaluate((el) => {
        (el as unknown as { refresh?: () => void }).refresh?.();
      });
      await expect(member.page.getByTestId('timeline-comment-edit-box')).toBeHidden();
      await expect(member.page.getByTestId('timeline-access-revoked')).toBeVisible();
      await member.page.unroute('**/api/items/**/timeline*');
      await member.page.getByTestId('timeline-access-revoked-reload').click();
      await expect(tlHost).toBeVisible();
      await expect(tlHost).toContainText(editedText);

      // AC-26 / OBS-01: Activity tab displays projected file.uploaded activity without raw audit_logs fields
      const activityTab = member.page.getByTestId('inspector-tab-activity');
      await activityTab.click();
      const activityPanelId = await activityTab.getAttribute('aria-controls');
      await expect(member.page.getByRole('tabpanel')).toHaveAttribute('id', activityPanelId!);

      const tlActivityHost = member.page.getByTestId('timeline-kit-activity');
      await expect(tlActivityHost).toContainText(fileAName);
      const activityText = await tlActivityHost.innerText();
      expect(activityText).not.toContain('dev-admin@example.com');
      expect(activityText).not.toContain('actor_ip');

      // AC-34: Unsent draft on File A is discarded when switching selection to File B
      await commentsTab.click();
      const draftMarker = `未送信ドラフト-${shortToken()}`;
      await member.page.getByTestId('comment-composer-input').fill(draftMarker);

      await main.getByRole('button', { name: fileBName, exact: true }).click();
      await commentsTab.click();
      await expect(member.page.getByTestId('comment-composer-input')).toHaveValue('');
      await expect(tlHost).not.toContainText(editedText);
      await expect(tlHost).not.toContainText(draftMarker);

      // Stale in-flight PATCH from File A must NOT clobber File B's edit draft
      const fileBComment = `FileBコメント-${shortToken()}`;
      await member.page.getByTestId('comment-composer-input').fill(fileBComment);
      await member.page.getByTestId('comment-submit-button').click();
      await expect(tlHost).toContainText(fileBComment);

      await main.getByRole('button', { name: fileAName, exact: true }).click();
      await commentsTab.click();
      await expect(tlHost).toContainText(editedText);
      await tlHost.getByRole('button', { name: /編集/ }).first().click();

      let markPatchIntercepted!: () => void;
      const patchIntercepted = new Promise<void>((resolve) => {
        markPatchIntercepted = resolve;
      });
      let releaseStalePatch!: () => void;
      const stalePatchReleased = new Promise<void>((resolve) => {
        releaseStalePatch = resolve;
      });

      await member.page.route('**/api/comments/*', async (route) => {
        if (route.request().method() === 'PATCH') {
          markPatchIntercepted();
          await stalePatchReleased;
          await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ ok: true, id: 'stale-id' }),
          });
          return;
        }
        await route.continue();
      });

      const stalePatchDone = member.page.waitForResponse(
        (res) => res.url().includes('/api/comments/') && res.request().method() === 'PATCH'
      );
      await member.page.getByTestId('timeline-comment-edit-input').fill(`${editedText}-inflight`);
      await member.page.getByTestId('timeline-comment-edit-save').click();
      await patchIntercepted;

      await main.getByRole('button', { name: fileBName, exact: true }).click();
      await commentsTab.click();
      await expect(tlHost).toContainText(fileBComment);
      await tlHost.getByRole('button', { name: /編集/ }).first().click();
      const fileBDraft = `FileB保護ドラフト-${shortToken()}`;
      await member.page.getByTestId('timeline-comment-edit-input').fill(fileBDraft);

      releaseStalePatch();
      await stalePatchDone;
      await member.page.unroute('**/api/comments/*');
      await expect(member.page.getByTestId('timeline-comment-edit-box')).toBeVisible();
      await expect(member.page.getByTestId('timeline-comment-edit-input')).toHaveValue(fileBDraft);
      await member.page
        .getByTestId('timeline-comment-edit-box')
        .getByRole('button', { name: 'キャンセル' })
        .click();

      // Delete File B comment via entryActions
      await tlHost.getByRole('button', { name: /削除/ }).first().click();
      await expect(tlHost).toContainText('この項目は削除されました');

      // Revoking member permission discards live composer & unsent draft
      const liveDraft = `失権時破棄ドラフト-${shortToken()}`;
      await member.page.getByTestId('comment-composer-input').fill(liveDraft);
      const draftStateBefore = await tlHost.evaluate((el) =>
        (el as unknown as { getDraftState?: () => { hasDraft: boolean } }).getDraftState?.()
      );
      expect(draftStateBefore?.hasDraft).toBe(true);

      await revokePermissionViaApi(admin.api, memberPerm.id, memberPerm.version);
      await tlHost
        .evaluate((el) => {
          (el as unknown as { refresh?: () => void }).refresh?.();
        })
        .catch(() => {});
      await expect(member.page.getByTestId('comment-composer-input')).toBeHidden();
      await expect(member.page.locator('body')).not.toContainText(liveDraft);

      expect(errors.pageErrors).toEqual([]);
      expect(errors.serverErrors).toEqual([]);
      expect(await errors.getCspViolations()).toEqual([]);
    } finally {
      await admin.context.close();
      await member.context.close();
    }
  });

  test('AC-34: lazy-mounted <timeline-kit> configures with latest context on mid-import selection switch', async ({
    browser,
  }) => {
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const member = await openActor(browser, DEV_MEMBER_ID);
    const errors = attachErrorCollectors(member.page);

    try {
      const folder = await createFolderViaApi(admin.api, {
        parentId: ROOT_SHARED_ID,
        name: `tl-lazy-${shortToken()}`,
        classification: 'internal',
      });
      await grantPermissionViaApi(admin.api, {
        targetType: 'folder',
        targetId: folder.id,
        granteeType: 'user',
        granteeId: DEV_MEMBER_ID,
        role: 'viewer',
      });

      const fileAName = `lazyA-${shortToken()}.txt`;
      const fileBName = `lazyB-${shortToken()}.txt`;
      await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: fileAName,
        content: 'Lazy mount OLTP file A',
      });
      await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: fileBName,
        content: 'Lazy mount OLTP file B',
      });

      await member.page.goto(`/workspace?folderId=${encodeURIComponent(folder.id)}`);
      const main = member.page.getByRole('main');
      const fileABtn = main.getByRole('button', { name: fileAName, exact: true });
      const fileBBtn = main.getByRole('button', { name: fileBName, exact: true });
      await expect(fileABtn).toBeVisible();
      await expect(fileBBtn).toBeVisible();

      let markLocaleChunkHeld!: () => void;
      const localeChunkHeld = new Promise<void>((resolve) => {
        markLocaleChunkHeld = resolve;
      });
      let releaseLocaleChunk!: () => void;
      const localeChunkReleased = new Promise<void>((resolve) => {
        releaseLocaleChunk = resolve;
      });
      let markLocaleChunkFulfilled!: () => void;
      const localeChunkFulfilled = new Promise<void>((resolve) => {
        markLocaleChunkFulfilled = resolve;
      });
      let heldOnce = false;

      await member.page.route('**/_next/static/chunks/**', async (route) => {
        const response = await route.fetch();
        const body = await response.text();
        let isHeldChunk = false;
        if (!heldOnce && body.includes('timeline.status.unconfigured')) {
          heldOnce = true;
          isHeldChunk = true;
          markLocaleChunkHeld();
          await localeChunkReleased;
        }
        try {
          await route.fulfill({ response, body });
        } finally {
          if (isHeldChunk) markLocaleChunkFulfilled();
        }
      });

      await fileABtn.click({ button: 'right' });
      const contextMenu = member.page.getByRole('menu', { name: 'コンテキストメニュー' });
      await expect(contextMenu).toBeVisible();
      await contextMenu.getByRole('menuitem', { name: '詳細', exact: true }).hover();
      await member.page.getByRole('menuitem', { name: 'アクティビティ', exact: true }).click();
      await localeChunkHeld;

      await fileBBtn.click();

      releaseLocaleChunk();
      await localeChunkFulfilled;
      await member.page.unroute('**/_next/static/chunks/**');

      const tlActivityHost = member.page.getByTestId('timeline-kit-activity');
      await expect(tlActivityHost).toBeVisible();
      await expect(tlActivityHost).toContainText(fileBName);
      await expect(tlActivityHost).not.toContainText(fileAName);

      await tlActivityHost.evaluate((el) => {
        (el as unknown as { refresh?: () => void }).refresh?.();
      });
      await expect(tlActivityHost).toContainText(fileBName);
      await expect(tlActivityHost).not.toContainText(fileAName);

      expect(errors.pageErrors).toEqual([]);
      expect(errors.serverErrors).toEqual([]);
      expect(await errors.getCspViolations()).toEqual([]);
    } finally {
      await admin.context.close();
      await member.context.close();
    }
  });

  test('AC-34 / SEC-08: role downgrade (co_owner -> viewer) purges internal notes via 409 VIEW_CHANGED on loadMore', async ({
    browser,
  }) => {
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const member = await openActor(browser, DEV_MEMBER_ID);
    const errors = attachErrorCollectors(member.page);

    try {
      const folder = await createFolderViaApi(admin.api, {
        parentId: ROOT_SHARED_ID,
        name: `tl-viewchg-${shortToken()}`,
        classification: 'internal',
      });
      const coOwnerPerm = await grantPermissionViaApi(admin.api, {
        targetType: 'folder',
        targetId: folder.id,
        granteeType: 'user',
        granteeId: DEV_MEMBER_ID,
        role: 'co_owner',
      });

      const file = await uploadFileViaApi(admin.api, {
        folderId: folder.id,
        name: `viewchange-${shortToken()}.txt`,
        content: 'OLTP View changed downgrade test',
      });

      const publicComment = `PublicComment-${shortToken()}`;
      const secretInternalNote = `SecretInternalNote-${shortToken()}`;

      const pubRes = await admin.api.post(`/api/items/file/${file.id}/timeline/comments`, {
        headers: { Origin: WEB_ORIGIN },
        data: {
          submissionId: randomUUID(),
          audience: 'participants',
          body: { format: 'plain', text: publicComment },
        },
      });
      expect(pubRes.status()).toBe(200);

      const intRes = await admin.api.post(`/api/items/file/${file.id}/timeline/comments`, {
        headers: { Origin: WEB_ORIGIN },
        data: {
          submissionId: randomUUID(),
          audience: 'internal',
          body: { format: 'plain', text: secretInternalNote },
        },
      });
      expect(intRes.status()).toBe(200);

      let limitRewritten = false;
      await member.page.route(`**/api/items/file/${file.id}/timeline?*`, async (route) => {
        if (!limitRewritten) {
          const url = new URL(route.request().url());
          if (!url.searchParams.has('cursor')) {
            limitRewritten = true;
            url.searchParams.set('limit', '1');
            const response = await route.fetch({ url: url.toString() });
            await route.fulfill({ response });
            return;
          }
        }
        await route.continue();
      });

      await member.page.goto(`/workspace?folderId=${encodeURIComponent(folder.id)}`);
      const main = member.page.getByRole('main');
      const fileBtn = main.getByRole('button', { name: file.name, exact: true });
      await expect(fileBtn).toBeVisible();
      await fileBtn.click();
      await member.page.keyboard.press('i');
      await member.page.getByTestId('inspector-tab-comments').click();

      const tlHost = member.page.getByTestId('timeline-kit-comments');
      await expect(tlHost).toContainText(secretInternalNote);
      const loadOlderBtn = tlHost.getByRole('button', { name: 'さらに古い履歴を表示' });
      await expect(loadOlderBtn).toBeVisible();

      // Abort background LiveSync folder refetch so props remain on stale co_owner role
      await member.page.route(`**/api/folders/${folder.id}/children*`, (route) => route.abort());

      const downgraded = await grantPermissionViaApi(admin.api, {
        targetType: 'folder',
        targetId: folder.id,
        granteeType: 'user',
        granteeId: DEV_MEMBER_ID,
        role: 'viewer',
        expectedPermissionId: coOwnerPerm.id,
        expectedVersion: coOwnerPerm.version,
      });
      expect(downgraded.id).toBe(coOwnerPerm.id);

      await loadOlderBtn.click();
      await expect(tlHost).not.toContainText(secretInternalNote);
      await expect(tlHost).toContainText(publicComment);

      await member.page.unroute(`**/api/folders/${folder.id}/children*`);
      await member.page.unroute(`**/api/items/file/${file.id}/timeline?*`);

      expect(errors.pageErrors).toEqual([]);
      expect(errors.serverErrors).toEqual([]);
      expect(await errors.getCspViolations()).toEqual([]);
    } finally {
      await admin.context.close();
      await member.context.close();
    }
  });
});
