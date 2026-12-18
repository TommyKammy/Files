import { randomUUID } from 'node:crypto';
import { expect, test, DEV_USERS } from './fixtures';
import { createFolder, grantPermission, revokePermission } from './helpers/api';
import { uniqueName } from './helpers/browser';

const PNG_1X1 = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
  'base64'
);

function shortId(): string {
  return randomUUID().replaceAll('-', '').slice(0, 8);
}

test.describe('Phase 3 Issue 3.1: Nobita Files Notes integration', () => {
  test('AC-34 / AC-35 / AC-40: creates Files Note under CSP with Linear tokens, handles Japanese IME + explicit save, resolves 409 conflict, blocks unsafe media URLs, uploads PNG attachments, and fences revoked permissions', async ({
    as,
    cleanup,
  }) => {
    const admin = await as('sys_admin');
    const editor = await as('member');

    const folder = await createFolder(admin, {
      parentId: null,
      name: uniqueName('nobita-e2e'),
      classification: 'internal',
    });
    cleanup.registerFolder(folder.id);

    const editorPerm = await grantPermission(admin, {
      targetType: 'folder',
      targetId: folder.id,
      granteeType: 'user',
      granteeId: DEV_USERS.member.id,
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

    await editor.page.getByTestId('create-document-name-input').fill(noteBaseName);
    await editor.page.getByTestId('create-document-submit-button').click();

    await editor.page.waitForURL(/\/workspace\/file\/.+/);
    const noteUrl = new URL(editor.page.url());
    const fileId = decodeURIComponent(noteUrl.pathname.split('/').pop() ?? '');
    expect(fileId.length).toBeGreaterThan(0);

    const nobitaHost = editor.page.getByTestId('nobita-note-editor');
    await expect(nobitaHost).toBeVisible();

    // Verify Shadow DOM mounted with Linear light accent (#5e6ad2) under CSP.
    const hostStyle = await nobitaHost.evaluate((el) => {
      const accent = getComputedStyle(el).getPropertyValue('--nb-accent').trim().toLowerCase();
      return {
        hasShadow: Boolean(el.shadowRoot),
        accent,
      };
    });
    expect(hostStyle.hasShadow).toBe(true);
    expect(hostStyle.accent).toBe('#5e6ad2');

    await expect(editor.page.getByTestId('note-status-badge')).toContainText('保存済み (v1)');

    // AC-35: Japanese IME composition + explicit save persists v2 across reload.
    const noteParagraphText = `日本語IME議事録-${shortId()}`;
    await nobitaHost.evaluate((el, text) => {
      const editable = el.shadowRoot?.querySelector<HTMLElement>('[contenteditable="true"]');
      if (!editable) {
        throw new Error('Nobita contenteditable surface not found');
      }
      editable.focus();
      editable.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true, data: '日本語' }));
      editable.textContent = text;
      editable.dispatchEvent(new InputEvent('input', { bubbles: true, data: text, isComposing: false }));
      editable.dispatchEvent(new CompositionEvent('compositionend', { bubbles: true, data: text }));
    }, noteParagraphText);

    await expect(editor.page.getByTestId('note-status-badge')).toContainText('未保存の変更あり');
    await editor.page.getByTestId('note-save-button').click();
    await expect(editor.page.getByTestId('note-status-badge')).toContainText('保存済み (v2)');

    await editor.page.reload();
    await expect(editor.page.getByTestId('nobita-note-editor')).toBeVisible();
    await expect(editor.page.getByTestId('note-status-badge')).toContainText('保存済み (v2)');

    const reloadedText = await editor.page
      .getByTestId('nobita-note-editor')
      .evaluate((el) => el.shadowRoot?.textContent ?? '');
    expect(reloadedText).toContain(noteParagraphText);

    // AC-35: Upload valid PNG attachment through host handler (real multipart upload -> R2).
    const attUploadResult = await editor.page
      .getByTestId('nobita-note-editor')
      .evaluate(async () => {
        const el = document.querySelector('[data-testid="nobita-note-editor"]') as
          | (HTMLElement & {
              uploadImage?: (file: File) => Promise<{ src: string; alt?: string } | string>;
              mediaUrl?: (raw: string, kind: 'image' | 'file' | 'avatar', notify?: boolean) => string | null;
              editor?: {
                mediaUrl?: (raw: string, kind: 'image' | 'file' | 'avatar', notify?: boolean) => string | null;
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
          'e2e.png',
          { type: 'image/png' }
        );
        const uploaded = await el.uploadImage(pngFile);
        const uploadedUrl = typeof uploaded === 'string' ? uploaded : uploaded.src;
        const blockedResult = el.editor?.mediaUrl?.('https://evil.example.com/xss.png', 'image', true);
        return { uploadedUrl, blockedResult };
      });
    expect(attUploadResult.uploadedUrl).toMatch(
      new RegExp(`^/api/notes/${fileId}/attachments/`)
    );
    expect(attUploadResult.blockedResult).toBeNull();
    await expect(editor.page.getByTestId('note-blocked-media-banner')).toBeVisible();

    const attFetch = await editor.api.get(attUploadResult.uploadedUrl);
    expect(attFetch.status()).toBe(200);
    expect(attFetch.headers()['x-content-type-options']).toBe('nosniff');
    expect(attFetch.headers()['content-security-policy']).toBe("default-src 'none'; sandbox");

    // Verify conflict handling (`409 VERSION_CONFLICT`): advance version server-side via admin -> v3.
    const adminNoteRes = await admin.api.get(`/api/notes/${encodeURIComponent(fileId)}`);
    expect(adminNoteRes.status()).toBe(200);
    const adminNote = (await adminNoteRes.json()) as {
      note: { currentVersionNum: number; doc: { version: number; id: string; title: string; blocks: unknown[] } };
    };
    const v3Title = `ServerConflict-${shortId()}`;
    const adminSaveV3 = await admin.api.put(`/api/notes/${encodeURIComponent(fileId)}`, {
      data: {
        expectedVersion: adminNote.note.currentVersionNum,
        doc: { ...adminNote.note.doc, title: v3Title },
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
    await expect(editor.page.getByTestId('note-status-badge')).toContainText('保存済み (v3)');

    // AC-34: Permission revocation during editing immediately flips to readonly + displays banner.
    await revokePermission(admin, editorPerm.id);
    await editor.page.getByTestId('note-save-button').click();
    await expect(editor.page.getByTestId('note-revoked-banner')).toBeVisible();
    await expect(editor.page.getByTestId('note-save-button')).toBeHidden();
  });

  test('readonly viewer opens Files Note without save button and uploaded binary PNG works cleanly', async ({
    as,
    cleanup,
  }) => {
    const admin = await as('sys_admin');
    const viewer = await as('member');

    const folder = await createFolder(admin, {
      parentId: null,
      name: uniqueName('nobita-ro-e2e'),
      classification: 'internal',
    });
    cleanup.registerFolder(folder.id);

    await grantPermission(admin, {
      targetType: 'folder',
      targetId: folder.id,
      granteeType: 'user',
      granteeId: DEV_USERS.member.id,
      role: 'viewer',
    });

    const createRes = await admin.api.post('/api/notes', {
      data: { folderId: folder.id, name: 'ReadOnlyCheck' },
    });
    expect(createRes.status()).toBe(201);
    const created = (await createRes.json()) as { file: { id: string } };

    const attRes = await admin.api.post(
      `/api/notes/${encodeURIComponent(created.file.id)}/attachments`,
      {
        headers: { 'Content-Type': 'image/png', 'X-File-Name': 'tiny.png' },
        data: PNG_1X1,
      }
    );
    expect(attRes.status()).toBe(201);

    await viewer.page.goto(`/workspace/file/${encodeURIComponent(created.file.id)}`);
    await expect(viewer.page.getByTestId('nobita-note-editor')).toBeVisible();
    await expect(viewer.page.getByTestId('note-status-badge')).toContainText('閲覧専用 (v1)');
    await expect(viewer.page.getByTestId('note-save-button')).toHaveCount(0);
  });
});
