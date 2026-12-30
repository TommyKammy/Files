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
const DEV_MEMBER_ID = 'dev-member-001';

const PNG_1X1 = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
  'base64'
);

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

test.describe('Phase 5 Item 1c-2: <nobita-editor> apps/web <-> apps/api-oltp E2E', () => {
  test('AC-34 / AC-35 / AC-40 / UI-01 / UI-02: creates Files Note under CSP with Linear tokens, handles Japanese IME + explicit save, uploads PNG attachments, resolves 409 conflict, blocks unsafe media URLs, and fences revoked permissions', async ({
    browser,
  }) => {
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const editor = await openActor(browser, DEV_MEMBER_ID);
    const errors = attachErrorCollectors(editor.page);

    try {
      const folder = await createFolderViaApi(admin.api, {
        parentId: null,
        name: `nobita-oltp-${shortId()}`,
        classification: 'internal',
      });
      const editorPerm = await grantPermissionViaApi(admin.api, {
        targetType: 'folder',
        targetId: folder.id,
        granteeType: 'user',
        granteeId: DEV_MEMBER_ID,
        role: 'editor',
      });

      const noteBaseName = `議事録-${shortId()}`;
      await editor.page.goto(`/workspace?folderId=${encodeURIComponent(folder.id)}`);

      const newDocBtn = editor.page.getByTestId('new-office-doc-button');
      await expect(newDocBtn).toBeVisible();
      await newDocBtn.click();

      const noteMenuItem = editor.page.getByTestId('create-files-note-menuitem');
      await expect(noteMenuItem).toBeVisible();
      await noteMenuItem.click();

      // IME-safe Enter check inside create modal input (must NOT submit prematurely)
      let createPostCount = 0;
      editor.page.on('request', (req) => {
        if (req.method() === 'POST' && req.url().endsWith('/api/notes')) {
          createPostCount += 1;
        }
      });

      const nameInput = editor.page.getByTestId('create-document-name-input');
      await expect(nameInput).toBeVisible();
      await nameInput.fill(noteBaseName);
      await nameInput.evaluate((el) => {
        const input = el as HTMLInputElement;
        input.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true, data: '議事録' }));
        input.dispatchEvent(
          new KeyboardEvent('keydown', {
            key: 'Enter',
            keyCode: 229,
            bubbles: true,
            cancelable: true,
            isComposing: true,
          })
        );
        input.dispatchEvent(new CompositionEvent('compositionend', { bubbles: true, data: '議事録' }));
      });
      await editor.page.waitForTimeout(150);
      expect(createPostCount).toBe(0);

      await editor.page.getByTestId('create-document-submit-button').click();
      await editor.page.waitForURL(/\/workspace\/file\/.+/);

      const noteUrl = new URL(editor.page.url());
      const fileId = decodeURIComponent(noteUrl.pathname.split('/').pop() ?? '');
      expect(fileId.length).toBeGreaterThan(0);

      const nobitaHost = editor.page.getByTestId('nobita-note-editor');
      await expect(nobitaHost).toBeVisible();

      // Shadow DOM mount + Linear light accent token (#5e6ad2) under CSP
      const hostStyle = await nobitaHost.evaluate((el) => ({
        hasShadow: Boolean(el.shadowRoot),
        accent: getComputedStyle(el).getPropertyValue('--nb-accent').trim().toLowerCase(),
      }));
      expect(hostStyle.hasShadow).toBe(true);
      expect(hostStyle.accent).toBe('#5e6ad2');

      // Accessible live status badge
      const badge = editor.page.getByTestId('note-status-badge');
      await expect(badge).toHaveAttribute('role', 'status');
      await expect(badge).toHaveAttribute('aria-live', 'polite');
      await expect(badge).toContainText('保存済み (v1)');

      // AC-35: Japanese IME composition + explicit save persists v2 across reload
      const noteParagraphText = `日本語IME議事録-${shortId()}`;
      await nobitaHost.evaluate((el, text) => {
        const editable = el.shadowRoot?.querySelector<HTMLElement>('[contenteditable="true"]');
        if (!editable) throw new Error('Nobita contenteditable surface not found');
        editable.focus();
        editable.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true, data: '日本語' }));
        editable.textContent = text;
        editable.dispatchEvent(new InputEvent('input', { bubbles: true, data: text, isComposing: false }));
        editable.dispatchEvent(new CompositionEvent('compositionend', { bubbles: true, data: text }));
      }, noteParagraphText);

      await expect(badge).toContainText('未保存の変更あり');
      await editor.page.getByTestId('note-save-button').click();
      await expect(badge).toContainText('保存済み (v2)');

      await editor.page.reload();
      await expect(editor.page.getByTestId('nobita-note-editor')).toBeVisible();
      await expect(editor.page.getByTestId('note-status-badge')).toContainText('保存済み (v2)');

      const reloadedText = await editor.page
        .getByTestId('nobita-note-editor')
        .evaluate((el) => el.shadowRoot?.textContent ?? '');
      expect(reloadedText).toContain(noteParagraphText);

      // AC-35: Real PNG attachment upload through host handler + unsafe URL blocking
      const attUploadResult = await editor.page
        .getByTestId('nobita-note-editor')
        .evaluate(async () => {
          const el = document.querySelector('[data-testid="nobita-note-editor"]') as
            | (HTMLElement & {
                uploadImage?: (file: File) => Promise<{ src: string; alt?: string } | string>;
                editor?: {
                  mediaUrl?: (
                    raw: string,
                    kind: 'image' | 'file' | 'avatar',
                    notify?: boolean
                  ) => string | null;
                };
              })
            | null;
          if (!el?.uploadImage) throw new Error('uploadImage handler not attached');
          const pngFile = new File(
            [
              new Uint8Array([
                0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
                0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
              ]),
            ],
            'e2e-oltp.png',
            { type: 'image/png' }
          );
          const uploaded = await el.uploadImage(pngFile);
          const uploadedUrl = typeof uploaded === 'string' ? uploaded : uploaded.src;
          const blockedResult = el.editor?.mediaUrl?.(
            'https://evil.example.com/xss.png',
            'image',
            true
          );
          return { uploadedUrl, blockedResult };
        });

      expect(attUploadResult.uploadedUrl).toMatch(
        new RegExp(`^/api/notes/${encodeURIComponent(fileId)}/attachments/`)
      );
      expect(attUploadResult.blockedResult).toBeNull();
      await expect(editor.page.getByTestId('note-blocked-media-banner')).toBeVisible();

      const attFetch = await editor.api.get(attUploadResult.uploadedUrl);
      expect(attFetch.status()).toBe(200);
      expect(attFetch.headers()['x-content-type-options']).toBe('nosniff');
      expect(attFetch.headers()['content-security-policy']).toBe("default-src 'none'; sandbox");

      // Conflict handling (409 VERSION_CONFLICT): admin advances server-side to v3
      const adminNoteRes = await admin.api.get(`/api/notes/${encodeURIComponent(fileId)}`);
      expect(adminNoteRes.status()).toBe(200);
      const adminNote = (await adminNoteRes.json()) as {
        note: { currentVersionNum: number; doc: Record<string, unknown> };
      };
      const adminSaveV3 = await admin.api.put(`/api/notes/${encodeURIComponent(fileId)}`, {
        headers: { Origin: WEB_ORIGIN },
        data: {
          expectedVersion: adminNote.note.currentVersionNum,
          doc: { ...adminNote.note.doc, title: `ServerConflict-${shortId()}` },
        },
      });
      expect(adminSaveV3.status()).toBe(200);

      await editor.page.getByTestId('note-save-button').click();
      await expect(editor.page.getByTestId('note-conflict-banner')).toBeVisible();

      const [reloadNoteRes] = await Promise.all([
        editor.page.waitForResponse(
          (res) =>
            res.request().method() === 'GET' &&
            res.url().includes(`/api/notes/${encodeURIComponent(fileId)}`) &&
            !res.url().includes('/attachments/')
        ),
        editor.page.getByTestId('note-conflict-reload').click(),
      ]);
      expect(reloadNoteRes.status()).toBe(200);
      await expect(editor.page.getByTestId('note-conflict-banner')).toBeHidden();
      await expect(badge).toContainText('保存済み (v3)');

      // AC-34: Revoking editor permission flips editor to revoked state on next save
      await revokePermissionViaApi(admin.api, editorPerm.id, editorPerm.version);
      await editor.page.getByTestId('note-save-button').click();
      await expect(editor.page.getByTestId('note-revoked-banner')).toBeVisible();
      await expect(editor.page.getByTestId('note-save-button')).toBeHidden();

      expect(errors.pageErrors).toEqual([]);
      expect(errors.serverErrors).toEqual([]);
      expect(await errors.getCspViolations()).toEqual([]);
    } finally {
      await admin.context.close();
      await editor.context.close();
    }
  });

  test('readonly viewer opens Files Note without save button, reads PNG attachment, and loses access after revocation', async ({
    browser,
  }) => {
    const admin = await openActor(browser, DEV_ADMIN_ID);
    const viewer = await openActor(browser, DEV_MEMBER_ID);
    const errors = attachErrorCollectors(viewer.page);

    try {
      const folder = await createFolderViaApi(admin.api, {
        parentId: null,
        name: `nobita-ro-oltp-${shortId()}`,
        classification: 'internal',
      });
      const viewerPerm = await grantPermissionViaApi(admin.api, {
        targetType: 'folder',
        targetId: folder.id,
        granteeType: 'user',
        granteeId: DEV_MEMBER_ID,
        role: 'viewer',
      });

      const createRes = await admin.api.post('/api/notes', {
        headers: { Origin: WEB_ORIGIN },
        data: { folderId: folder.id, name: `ReadOnlyCheck-${shortId()}` },
      });
      expect(createRes.status()).toBe(201);
      const created = (await createRes.json()) as { file: { id: string } };

      const attRes = await admin.api.post(
        `/api/notes/${encodeURIComponent(created.file.id)}/attachments`,
        {
          headers: {
            Origin: WEB_ORIGIN,
            'Content-Type': 'image/png',
            'X-File-Name': 'tiny.png',
            'Idempotency-Key': `e2e-note-att-${shortId()}`,
          },
          data: PNG_1X1,
        }
      );
      expect(attRes.status()).toBe(201);
      const att = (await attRes.json()) as { url: string };

      await viewer.page.goto(`/workspace/file/${encodeURIComponent(created.file.id)}`);
      await expect(viewer.page.getByTestId('nobita-note-editor')).toBeVisible();
      await expect(viewer.page.getByTestId('note-status-badge')).toContainText('閲覧専用 (v1)');
      await expect(viewer.page.getByTestId('note-save-button')).toHaveCount(0);

      const attGetOk = await viewer.api.get(att.url);
      expect(attGetOk.status()).toBe(200);

      await revokePermissionViaApi(admin.api, viewerPerm.id, viewerPerm.version);
      const attGetRevoked = await viewer.api.get(att.url);
      expect([403, 404]).toContain(attGetRevoked.status());

      expect(errors.pageErrors).toEqual([]);
      expect(errors.serverErrors).toEqual([]);
      expect(await errors.getCspViolations()).toEqual([]);
    } finally {
      await admin.context.close();
      await viewer.context.close();
    }
  });
});
