import { randomUUID } from 'node:crypto';
import { expect, test, DEV_USERS } from './fixtures';
import { createFolder, grantPermission, revokePermission, uploadFile } from './helpers/api';
import { uniqueName } from './helpers/browser';

function shortToken(): string {
  return `tl${randomUUID().replaceAll('-', '').slice(0, 8)}`;
}

test.describe('Phase 2 Issue 2.2: TimelineKit integration & OBS-01 separation', () => {
  test('AC-34 / AC-35 / AC-26: <timeline-kit> renders under CSP with Linear tokens, respects IME composition, supports edit/delete, shows projected activity, and discards drafts on scope/access change', async ({
    as,
    cleanup,
  }) => {
    const admin = await as('sys_admin');
    const member = await as('member');

    const root = await createFolder(admin, {
      parentId: null,
      name: uniqueName('tl-e2e'),
      classification: 'internal',
    });
    cleanup.registerFolder(root.id);

    const memberPerm = await grantPermission(admin, {
      targetType: 'folder',
      targetId: root.id,
      granteeType: 'user',
      granteeId: DEV_USERS.member.id,
      role: 'viewer',
    });

    const fileAName = `alpha-${shortToken()}.txt`;
    const fileBName = `beta-${shortToken()}.txt`;
    const fileA = await uploadFile(admin, {
      folderId: root.id,
      name: fileAName,
      mimeType: 'text/plain',
      content: 'TimelineKit integration file A',
    });
    await uploadFile(admin, {
      folderId: root.id,
      name: fileBName,
      mimeType: 'text/plain',
      content: 'TimelineKit integration file B',
    });

    await member.page.goto(`/workspace?folderId=${encodeURIComponent(root.id)}`);
    const main = member.page.getByRole('main');
    await expect(main.getByRole('button', { name: fileAName, exact: true })).toBeVisible();
    await expect(main.getByRole('button', { name: fileBName, exact: true })).toBeVisible();

    // Open Inspector -> Comments tab on File A
    await main.getByRole('button', { name: fileAName, exact: true }).click();
    await member.page.keyboard.press('i');
    await member.page.getByTestId('inspector-tab-comments').click();

    const tlHost = member.page.getByTestId('timeline-kit-comments');
    await expect(tlHost).toBeVisible();

    // Verify Shadow DOM mounted + Linear accent CSS custom property applied under CSP
    const hasShadowAndAccent = await tlHost.evaluate((el) => {
      const style = getComputedStyle(el);
      const accent = style.getPropertyValue('--timeline-accent').trim().toLowerCase();
      return {
        hasShadow: Boolean(el.shadowRoot),
        accent,
      };
    });
    expect(hasShadowAndAccent.hasShadow).toBe(true);
    expect(hasShadowAndAccent.accent).toBe('#5e6ad2');

    // AC-35: Japanese IME composition (compositionstart -> Enter -> compositionend) must NOT submit prematurely.
    const composer = member.page.getByTestId('comment-composer-input');
    await expect(composer).toBeVisible();
    await composer.focus();
    await composer.evaluate((el) => {
      const ta = el as HTMLTextAreaElement;
      ta.value = '日本語IME変換中';
      ta.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true, data: '日本語' }));
      ta.dispatchEvent(new InputEvent('input', { bubbles: true, data: '日本語IME変換中', isComposing: true }));
      ta.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true, isComposing: true })
      );
      ta.dispatchEvent(
        new CompositionEvent('compositionend', { bubbles: true, data: '日本語IME変換中' })
      );
    });
    await expect(tlHost).not.toContainText('日本語IME変換中');

    // Explicit submit via button posts once cleanly.
    const finalCommentText = `TimelineKit確定コメント-${shortToken()}`;
    await composer.fill(finalCommentText);
    await member.page.getByTestId('comment-submit-button').click();
    await expect(tlHost).toContainText(finalCommentText);

    // Edit via entryActions inside <timeline-kit>
    const editBtn = tlHost.getByRole('button', { name: /編集/ }).first();
    await expect(editBtn).toBeVisible();
    await editBtn.click();

    const editedText = `更新済みコメント-${shortToken()}`;
    await member.page.getByTestId('timeline-comment-edit-input').fill(editedText);
    await member.page.getByTestId('timeline-comment-edit-save').click();
    await expect(tlHost).toContainText(editedText);

    // Finding 4955698473: Opening host comment edit box and losing access on refresh (unchanged props)
    // must immediately clear editingEntry along with TimelineKit entries.
    const editBtnAgain = tlHost.getByRole('button', { name: /編集/ }).first();
    await editBtnAgain.click();
    await expect(member.page.getByTestId('timeline-comment-edit-box')).toBeVisible();
    await member.page.route('**/api/items/**/timeline*', (route) =>
      route.fulfill({
        status: 403,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'Forbidden' }),
      })
    );
    await member.page.getByTestId('timeline-kit-comments').evaluate((el) => {
      (el as unknown as { refresh?: () => void }).refresh?.();
    });
    await expect(member.page.getByTestId('timeline-comment-edit-box')).toBeHidden();
    await member.page.unroute('**/api/items/**/timeline*');
    await member.page.getByTestId('timeline-kit-comments').evaluate((el) => {
      (el as unknown as { refresh?: () => void }).refresh?.();
    });
    await expect(tlHost).toContainText(editedText);

    // AC-26 / OBS-01: Activity tab renders projected upload/comment timeline without exposing audit_logs secrets
    await member.page.getByTestId('inspector-tab-activity').click();
    const activityPanel = member.page.getByTestId('inspector-activity-panel');
    await expect(activityPanel).toBeVisible();
    const tlActivityHost = member.page.getByTestId('timeline-kit-activity');
    await expect(tlActivityHost).toContainText(fileAName);

    // AC-34: Typing an unsent draft on File A and switching to File B discards the draft & File A entries
    await member.page.getByTestId('inspector-tab-comments').click();
    const draftMarker = `未送信ドラフト-${shortToken()}`;
    await member.page.getByTestId('comment-composer-input').fill(draftMarker);

    await main.getByRole('button', { name: fileBName, exact: true }).click();
    await member.page.getByTestId('inspector-tab-comments').click();
    await expect(member.page.getByTestId('comment-composer-input')).toHaveValue('');
    await expect(tlHost).not.toContainText(editedText);
    await expect(tlHost).not.toContainText(draftMarker);

    // Finding 4955782119: An in-flight edit PATCH from File A must not clobber File B's edit draft.
    const fileBComment = `FileBコメント-${shortToken()}`;
    await member.page.getByTestId('comment-composer-input').fill(fileBComment);
    await member.page.getByTestId('comment-submit-button').click();
    await expect(tlHost).toContainText(fileBComment);

    await main.getByRole('button', { name: fileAName, exact: true }).click();
    await member.page.getByTestId('inspector-tab-comments').click();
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
          body: JSON.stringify({ comment: { id: 'stale-id', body: editedText } }),
        });
        return;
      }
      await route.continue();
    });

    const stalePatchResponsePromise = member.page.waitForResponse(
      (res) => res.url().includes('/api/comments/') && res.request().method() === 'PATCH'
    );
    await member.page.getByTestId('timeline-comment-edit-input').fill(`${editedText}-inflight`);
    await member.page.getByTestId('timeline-comment-edit-save').click();
    await patchIntercepted;

    // Switch to File B while File A's PATCH is still pending, open File B's edit box, and type a draft.
    await main.getByRole('button', { name: fileBName, exact: true }).click();
    await member.page.getByTestId('inspector-tab-comments').click();
    await expect(tlHost).toContainText(fileBComment);
    await tlHost.getByRole('button', { name: /編集/ }).first().click();
    const fileBDraft = `FileB保護ドラフト-${shortToken()}`;
    await member.page.getByTestId('timeline-comment-edit-input').fill(fileBDraft);

    // Let File A's stale PATCH resolve; File B's edit box and draft must stay intact.
    releaseStalePatch();
    await stalePatchResponsePromise;
    await member.page.unroute('**/api/comments/*');
    await expect(member.page.getByTestId('timeline-comment-edit-box')).toBeVisible();
    await expect(member.page.getByTestId('timeline-comment-edit-input')).toHaveValue(fileBDraft);
    await member.page.getByTestId('timeline-comment-edit-box').getByRole('button', { name: 'キャンセル' }).click();

    // AC-34: With an active draft in-place on File B, revoking member access causes live sync / refresh to discard composer & entries
    const liveDraft = `失権時破棄ドラフト-${shortToken()}`;
    await member.page.getByTestId('comment-composer-input').fill(liveDraft);
    const draftStateBefore = await tlHost.evaluate((el) =>
      (el as unknown as { getDraftState?: () => { hasDraft: boolean } }).getDraftState?.()
    );
    expect(draftStateBefore?.hasDraft).toBe(true);

    await revokePermission(admin, memberPerm.id);

    // Live sync unmounts the inspector OR <timeline-kit> clears composer on 403 ACCESS_DENIED — either way composer & draft vanish.
    await member.page.getByTestId('timeline-kit-comments').evaluate((el) => {
      (el as unknown as { refresh?: () => void }).refresh?.();
    }).catch(() => {});
    await expect(member.page.getByTestId('comment-composer-input')).toBeHidden();
    await expect(member.page.locator('body')).not.toContainText(liveDraft);
    expect(fileA.id).toBeTruthy();
  });
});
