import crypto from 'node:crypto';
import { validateSubmissionStatus, validateTimelinePage } from '@timelinekit/core';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import { ingestSourceActivityEvent } from '../../src/repositories/timeline-repository.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_timeline';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

describe.skipIf(!ADMIN_URL)(
  'Phase 2 Issue 2.2: Enterprise OLTP TimelineKit Projection, RLS, Cursor, & Idempotency',
  () => {
    let adminPool: Pool;
    let appDbHandle: OltpDbHandle;

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_URL! });
      await runOltpMigrations(adminPool, { installPgBoss: true });
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });
      appDbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD), { max: 5 });
    });

    afterAll(async () => {
      await appDbHandle?.close();
      await adminPool?.end();
    });

    it('AC-26 / OBS-01: enforces FORCE RLS on timeline tables, keeps raw audit_logs isolated, and deduplicates source events even after redaction', async () => {
      const tenantA = `tenant-tla-${crypto.randomUUID().slice(0, 8)}`;
      const tenantB = `tenant-tlb-${crypto.randomUUID().slice(0, 8)}`;
      const ownerA = 'u-tla-owner';
      const ownerB = 'u-tlb-owner';

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantA, name: 'TL A', slug: tenantA }).execute();
        await tx
          .insertInto('users')
          .values({
            id: ownerA,
            tenant_id: tenantA,
            email: 'owner@tla.test',
            display_name: 'Owner A',
            role: 'member',
          })
          .execute();
      });

      await withTenantTransaction(appDbHandle.db, tenantB, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantB, name: 'TL B', slug: tenantB }).execute();
        await tx
          .insertInto('users')
          .values({
            id: ownerB,
            tenant_id: tenantB,
            email: 'owner@tlb.test',
            display_name: 'Owner B',
            role: 'member',
          })
          .execute();
      });

      const fileA = `file-tla-${crypto.randomUUID().slice(0, 8)}`;
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const fld = await createFolder(tx, {
          tenantId: tenantA,
          actorId: ownerA,
          actorEmail: 'owner@tla.test',
          parentId: null,
          name: 'ProjectA',
        });
        await tx
          .insertInto('files')
          .values({
            id: fileA,
            tenant_id: tenantA,
            folder_id: fld.folderId,
            name: 'Spec.pdf',
            mime_type: 'application/pdf',
            upload_state: 'active',
            classification: 'internal',
            created_by: ownerA,
            updated_by: ownerA,
          })
          .execute();

        // Direct row in audit_logs MUST NEVER leak into /v1/oltp/timeline (`OBS-01`).
        await tx
          .insertInto('audit_logs')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            actor_id: ownerA,
            actor_email: 'owner@tla.test',
            actor_ip: '203.0.113.55',
            action: 'secret.audit_only_action',
            target_type: 'file',
            target_id: fileA,
            status: 'allowed',
            metadata_json: { secretToken: 'do-not-leak' },
          })
          .execute();

        const firstIngest = await ingestSourceActivityEvent(tx, {
          tenantId: tenantA,
          itemType: 'file',
          itemId: fileA,
          family: 'activity',
          eventType: 'file.uploaded',
          audience: 'participants',
          actorKind: 'user',
          actorId: ownerA,
          actorLabel: 'Owner A',
          summary: 'Spec.pdf をアップロードしました',
          sourceName: 'files-oltp',
          sourceEventId: 'op-upload-1',
        });
        expect(firstIngest.deduplicated).toBe(false);

        // Redact the projected entry, then re-deliver the same sourceEventId -> converges to 1 row.
        await tx
          .updateTable('timeline_entries')
          .set({ content_state: 'redacted', body_text: null })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', firstIngest.entryId)
          .execute();

        const redeliver = await ingestSourceActivityEvent(tx, {
          tenantId: tenantA,
          itemType: 'file',
          itemId: fileA,
          family: 'activity',
          eventType: 'file.uploaded',
          audience: 'participants',
          actorKind: 'user',
          actorId: ownerA,
          actorLabel: 'Owner A',
          summary: 'Spec.pdf をアップロードしました',
          sourceName: 'files-oltp',
          sourceEventId: 'op-upload-1',
        });
        expect(redeliver.deduplicated).toBe(true);
        expect(redeliver.entryId).toBe(firstIngest.entryId);
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });
      const resA = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileA}`, {
          headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': ownerA },
        })
      );
      expect(resA.status).toBe(200);
      expect(resA.headers.get('cache-control')).toBe('private, no-store');

      const pageJson = await resA.json();
      const validated = validateTimelinePage(pageJson, {
        expectedScope: { tenantId: tenantA, subject: { type: 'file', id: fileA } },
      });
      expect(validated.ok).toBe(true);
      if (validated.ok) {
        expect(validated.value.entries).toHaveLength(1);
        expect(validated.value.entries[0]?.contentState).toBe('redacted');
        expect('content' in (validated.value.entries[0] ?? {})).toBe(false);
        expect(JSON.stringify(validated.value)).not.toContain('secret.audit_only_action');
        expect(JSON.stringify(validated.value)).not.toContain('203.0.113.55');
        expect(JSON.stringify(validated.value)).not.toContain('do-not-leak');
      }

      // Cross-tenant access under FORCE RLS cannot see tenantA's file/timeline -> 404.
      const resB = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileA}`, {
          headers: { 'X-Oltp-Tenant-Id': tenantB, 'X-Oltp-User-Id': ownerB },
        })
      );
      expect(resB.status).toBe(404);
    });

    it('AC-04 / AC-23: enforces SQL internal-note isolation, opaque cursor binding, persistent submissionId idempotency, closed DTO (422), and comment PATCH/DELETE re-authz', async () => {
      const tenantId = `tenant-tl-${crypto.randomUUID().slice(0, 8)}`;
      const ownerId = 'u-tl-owner';
      const viewerId = 'u-tl-viewer';
      const adminId = 'u-tl-admin';

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'TL Main', slug: tenantId }).execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: ownerId,
              tenant_id: tenantId,
              email: 'owner@tl.test',
              display_name: 'Owner',
              role: 'member',
            },
            {
              id: viewerId,
              tenant_id: tenantId,
              email: 'viewer@tl.test',
              display_name: 'Viewer',
              role: 'member',
            },
            {
              id: adminId,
              tenant_id: tenantId,
              email: 'admin@tl.test',
              display_name: 'Admin',
              role: 'sys_admin',
            },
          ])
          .execute();
      });

      const fileId = `file-main-${crypto.randomUUID().slice(0, 8)}`;
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const fld = await createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@tl.test',
          parentId: null,
          name: 'Workspace',
        });
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: fld.folderId,
            grantee_type: 'user',
            grantee_id: viewerId,
            role: 'viewer',
            granted_by: ownerId,
          })
          .execute();
        await tx
          .insertInto('files')
          .values({
            id: fileId,
            tenant_id: tenantId,
            folder_id: fld.folderId,
            name: 'Contract.pdf',
            mime_type: 'application/pdf',
            upload_state: 'active',
            classification: 'internal',
            created_by: ownerId,
            updated_by: ownerId,
          })
          .execute();
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });
      const ownerHeaders = {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': ownerId,
      };
      const viewerHeaders = {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': viewerId,
      };
      const adminHeaders = {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': adminId,
      };

      // 1. Closed DTO check: actor spoofing field rejected with 422.
      const spoofRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/timeline/comments', {
          method: 'POST',
          headers: viewerHeaders,
          body: JSON.stringify({
            itemType: 'file',
            itemId: fileId,
            submissionId: crypto.randomUUID(),
            audience: 'participants',
            body: { format: 'plain', text: 'hello' },
            actor: { id: 'spoofed' },
          }),
        })
      );
      expect(spoofRes.status).toBe(422);

      // 2. Owner posts 2 internal notes; Viewer posts 1 participant comment with CRLF preservation & submissionId idempotency.
      for (const noteText of ['Internal note 1', 'Internal note 2']) {
        const res = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/timeline/comments', {
            method: 'POST',
            headers: ownerHeaders,
            body: JSON.stringify({
              itemType: 'file',
              itemId: fileId,
              submissionId: crypto.randomUUID(),
              audience: 'internal',
              body: { format: 'plain', text: noteText },
            }),
          })
        );
        expect(res.status).toBe(200);
      }

      // Viewer cannot post internal note -> 403.
      const viewerInternalRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/timeline/comments', {
          method: 'POST',
          headers: viewerHeaders,
          body: JSON.stringify({
            itemType: 'file',
            itemId: fileId,
            submissionId: crypto.randomUUID(),
            audience: 'internal',
            body: { format: 'plain', text: 'Should be forbidden' },
          }),
        })
      );
      expect(viewerInternalRes.status).toBe(403);

      // Viewer sees 0 entries and nextCursor === null (no internal leakage!).
      const viewerBeforeRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileId}&limit=1`, {
          headers: viewerHeaders,
        })
      );
      expect(viewerBeforeRes.status).toBe(200);
      const viewerBeforePage = (await viewerBeforeRes.json()) as {
        entries: unknown[];
        nextCursor: string | null;
        accessVersion: string;
        capabilities: { commentAudiences: string[] };
      };
      expect(viewerBeforePage.entries).toHaveLength(0);
      expect(viewerBeforePage.nextCursor).toBeNull();
      expect(viewerBeforePage.capabilities.commentAudiences).toEqual(['participants']);

      // Persistent submissionId idempotency + CRLF->LF normalization without trim.
      const subId = crypto.randomUUID();
      const submitPayload = {
        itemType: 'file',
        itemId: fileId,
        submissionId: subId,
        audience: 'participants',
        body: { format: 'plain', text: '  Line1\r\nLine2  ' },
      };
      const submit1 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/timeline/comments', {
          method: 'POST',
          headers: viewerHeaders,
          body: JSON.stringify(submitPayload),
        })
      );
      expect(submit1.status).toBe(200);
      const status1 = (await submit1.json()) as {
        status: string;
        receipt: { entryId: string; committedAt: string };
      };
      expect(validateSubmissionStatus(status1).ok).toBe(true);
      expect(status1.status).toBe('committed');

      // Replay with same submissionId & same payload returns exact same receipt.
      const submit2 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/timeline/comments', {
          method: 'POST',
          headers: viewerHeaders,
          body: JSON.stringify(submitPayload),
        })
      );
      expect(submit2.status).toBe(200);
      const status2 = await submit2.json();
      expect(status2).toEqual(status1);

      // Reuse same submissionId with altered body -> 409 IDEMPOTENCY_CONFLICT.
      const conflictRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/timeline/comments', {
          method: 'POST',
          headers: viewerHeaders,
          body: JSON.stringify({
            ...submitPayload,
            body: { format: 'plain', text: 'Altered body' },
          }),
        })
      );
      expect(conflictRes.status).toBe(409);

      // Status lookup endpoint recovers exact committed receipt (`C04` / `C06`).
      const lookupRes = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/timeline/submissions/${subId}?itemType=file&itemId=${fileId}`,
          { headers: viewerHeaders }
        )
      );
      expect(lookupRes.status).toBe(200);
      expect(await lookupRes.json()).toEqual(status1);

      // accessVersion does NOT change just from adding a new normal entry!
      const viewerAfterRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileId}`, {
          headers: viewerHeaders,
        })
      );
      const viewerAfterPage = (await viewerAfterRes.json()) as {
        accessVersion: string;
        entries: Array<{ content?: { body?: { text?: string } } }>;
      };
      expect(viewerAfterPage.accessVersion).toBe(viewerBeforePage.accessVersion);
      expect(viewerAfterPage.entries[0]?.content?.body?.text).toBe('  Line1\nLine2  ');

      // 3. Opaque cursor paging & cross-viewer / cross-filter rejection (409 CURSOR_EXPIRED).
      const ownerPage1Res = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileId}&limit=1`, {
          headers: ownerHeaders,
        })
      );
      expect(ownerPage1Res.status).toBe(200);
      const ownerPage1 = (await ownerPage1Res.json()) as { nextCursor: string | null };
      expect(ownerPage1.nextCursor).not.toBeNull();

      // Viewer cannot reuse Owner's cursor -> 409 CURSOR_EXPIRED.
      const hijackedCursorRes = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileId}&limit=1&cursor=${encodeURIComponent(ownerPage1.nextCursor!)}`,
          { headers: viewerHeaders }
        )
      );
      expect(hijackedCursorRes.status).toBe(409);
      expect(((await hijackedCursorRes.json()) as { code?: string }).code).toBe('CURSOR_EXPIRED');

      // Downgrading Owner to participant-only viewer while retaining read access -> 409 VIEW_CHANGED on stale cursor.
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .updateTable('permissions')
          .set({ role: 'viewer' })
          .where('tenant_id', '=', tenantId)
          .where('grantee_id', '=', ownerId)
          .execute();
      });
      try {
        const downgradedCursorRes = await app.fetch(
          new Request(
            `http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileId}&limit=1&cursor=${encodeURIComponent(ownerPage1.nextCursor!)}`,
            { headers: ownerHeaders }
          )
        );
        expect(downgradedCursorRes.status).toBe(409);
        expect(((await downgradedCursorRes.json()) as { code?: string }).code).toBe('VIEW_CHANGED');
      } finally {
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          await tx
            .updateTable('permissions')
            .set({ role: 'owner' })
            .where('tenant_id', '=', tenantId)
            .where('grantee_id', '=', ownerId)
            .execute();
        });
      }

      // Admin without folder ACL grant cannot edit/delete Viewer's comment -> 403 (`AC-04`).
      const adminNoGrantDelete = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline/comments/${status1.receipt.entryId}`, {
          method: 'DELETE',
          headers: adminHeaders,
        })
      );
      expect(adminNoGrantDelete.status).toBe(403);

      // Author (Viewer) edits comment -> accessVersion advances; then revoking Viewer's permission blocks further PATCH/DELETE (403).
      const patchRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline/comments/${status1.receipt.entryId}`, {
          method: 'PATCH',
          headers: viewerHeaders,
          body: JSON.stringify({ body: 'Updated by author', expectedVersion: 1 }),
        })
      );
      expect(patchRes.status).toBe(200);

      const viewerUpdatedPageRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileId}`, {
          headers: viewerHeaders,
        })
      );
      const viewerUpdatedPage = (await viewerUpdatedPageRes.json()) as { accessVersion: string };
      expect(viewerUpdatedPage.accessVersion).not.toBe(viewerBeforePage.accessVersion);

      // Revoke viewer permission -> PATCH and DELETE are denied with 403 even for comment author.
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .deleteFrom('permissions')
          .where('tenant_id', '=', tenantId)
          .where('grantee_id', '=', viewerId)
          .execute();
      });

      const revokedPatch = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline/comments/${status1.receipt.entryId}`, {
          method: 'PATCH',
          headers: viewerHeaders,
          body: JSON.stringify({ body: 'After revoke' }),
        })
      );
      expect(revokedPatch.status).toBe(403);

      const revokedDelete = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline/comments/${status1.receipt.entryId}`, {
          method: 'DELETE',
          headers: viewerHeaders,
        })
      );
      expect(revokedDelete.status).toBe(403);

      // Owner deletes Viewer's comment -> denied (only author or authorized admin), Owner is neither admin nor author.
      // Grant admin folder viewer role so admin HAS target access and can moderate -> 200.
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const fileRow = await tx
          .selectFrom('files')
          .select('folder_id')
          .where('id', '=', fileId)
          .executeTakeFirstOrThrow();
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: fileRow.folder_id!,
            grantee_type: 'user',
            grantee_id: adminId,
            role: 'viewer',
            granted_by: ownerId,
          })
          .execute();
      });

      const adminDeleteOk = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/timeline/comments/${status1.receipt.entryId}?expectedVersion=2`,
          {
            method: 'DELETE',
            headers: adminHeaders,
          }
        )
      );
      expect(adminDeleteOk.status).toBe(200);

      // Verify comment.create / comment.update / comment.delete audit_logs rows persisted
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const commentAudits = await tx
          .selectFrom('audit_logs')
          .select(['action', 'status'])
          .where('tenant_id', '=', tenantId)
          .where('action', 'in', ['comment.create', 'comment.update', 'comment.delete'])
          .execute();
        const actions = new Set(commentAudits.map((r) => r.action));
        expect(actions.has('comment.create')).toBe(true);
        expect(actions.has('comment.update')).toBe(true);
        expect(actions.has('comment.delete')).toBe(true);
      });

      // Soft-delete target file -> GET / PATCH return 404.
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .updateTable('files')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', fileId)
          .execute();
      });
      const deletedItemTimeline = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileId}`, {
          headers: ownerHeaders,
        })
      );
      expect(deletedItemTimeline.status).toBe(404);
    });

    it('H-2 regression: isolates guest accounts even when users.role is set to sec_admin', async () => {
      const tenantId = `tenant-tl-guest-${crypto.randomUUID().slice(0, 8)}`;
      const ownerId = 'u-tl-g-owner';
      const guestSecAdminId = 'u-tl-g-sec';
      const fileId = crypto.randomUUID();

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'TL Guest Org', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: ownerId,
              tenant_id: tenantId,
              email: 'owner@tlg.test',
              display_name: 'Owner',
              role: 'member',
              user_type: 'member',
            },
            {
              id: guestSecAdminId,
              tenant_id: tenantId,
              email: 'guestsec@tlg.test',
              display_name: 'Guest SecAdmin',
              role: 'sec_admin',
              user_type: 'guest',
            },
          ])
          .execute();

        const folder = await createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@tlg.test',
          parentId: null,
          name: 'GuestTLRoot',
        });

        await tx
          .insertInto('files')
          .values({
            id: fileId,
            tenant_id: tenantId,
            folder_id: folder.folderId,
            name: 'SharedNoteTarget.pdf',
            mime_type: 'application/pdf',
            size_bytes: '128',
            upload_state: 'active',
            classification: 'internal',
            created_by: ownerId,
            updated_by: ownerId,
          })
          .execute();

        // Grant guest sec_admin folder co_owner access to verify guest isolation still blocks internal notes & moderation.
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: folder.folderId,
            grantee_type: 'user',
            grantee_id: guestSecAdminId,
            role: 'co_owner',
            granted_by: ownerId,
          })
          .execute();
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });
      const ownerHeaders = {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': ownerId,
      };
      const guestHeaders = {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': guestSecAdminId,
      };

      const ownerPublic = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/timeline/comments', {
          method: 'POST',
          headers: ownerHeaders,
          body: JSON.stringify({
            itemType: 'file',
            itemId: fileId,
            submissionId: crypto.randomUUID(),
            audience: 'participants',
            body: { format: 'plain', text: 'Visible to participants' },
          }),
        })
      );
      expect(ownerPublic.status).toBe(200);
      const publicReceipt = (await ownerPublic.json()) as { receipt: { entryId: string } };

      const ownerInternal = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/timeline/comments', {
          method: 'POST',
          headers: ownerHeaders,
          body: JSON.stringify({
            itemType: 'file',
            itemId: fileId,
            submissionId: crypto.randomUUID(),
            audience: 'internal',
            body: { format: 'plain', text: 'Secret internal staff note' },
          }),
        })
      );
      expect(ownerInternal.status).toBe(200);

      // Guest with sec_admin role must NOT see internal notes or advertise 'internal' comment audience.
      const guestPageRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline?itemType=file&itemId=${fileId}`, {
          headers: guestHeaders,
        })
      );
      expect(guestPageRes.status).toBe(200);
      const guestPage = (await guestPageRes.json()) as {
        capabilities: { commentAudiences: string[] };
        entries: Array<{ audience: string }>;
      };
      expect(guestPage.capabilities.commentAudiences).toEqual(['participants']);
      expect(guestPage.entries).toHaveLength(1);
      expect(guestPage.entries[0]?.audience).toBe('participants');

      // Guest with sec_admin role cannot post internal note or edit/delete owner's comment.
      const guestInternalPost = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/timeline/comments', {
          method: 'POST',
          headers: guestHeaders,
          body: JSON.stringify({
            itemType: 'file',
            itemId: fileId,
            submissionId: crypto.randomUUID(),
            audience: 'internal',
            body: { format: 'plain', text: 'Should be blocked' },
          }),
        })
      );
      expect(guestInternalPost.status).toBe(403);

      const guestEditOther = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline/comments/${publicReceipt.receipt.entryId}`, {
          method: 'PATCH',
          headers: guestHeaders,
          body: JSON.stringify({ body: 'Tampered' }),
        })
      );
      expect(guestEditOther.status).toBe(403);

      const guestDeleteOther = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/timeline/comments/${publicReceipt.receipt.entryId}`, {
          method: 'DELETE',
          headers: guestHeaders,
        })
      );
      expect(guestDeleteOther.status).toBe(403);
    });
  }
);
