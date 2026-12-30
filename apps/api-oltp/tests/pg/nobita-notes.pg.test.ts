import crypto from 'node:crypto';
import { createBlock, createDoc } from '@nobita/core';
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
import {
  createFilesNote,
  getAuthorizedNoteAttachment,
  listNoteVersions,
  registerNoteAttachment,
} from '../../src/repositories/note-repository.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_nobita';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

const PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

describe.skipIf(!ADMIN_URL)(
  'Phase 3 Issue 3.1: Nobita Files Notes PG Repository, FORCE RLS, CAS, & Attachments',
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
      appDbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD));
    });

    afterAll(async () => {
      await appDbHandle?.close();
      await adminPool?.end();
    });

    it('enforces lifecycle, optimistic concurrency (409), idempotency, RBAC, soft-deleted ancestor revocation, FORCE RLS, and attachment security', async () => {
      const tenantA = `tenant-nb-a-${crypto.randomUUID().slice(0, 8)}`;
      const tenantB = `tenant-nb-b-${crypto.randomUUID().slice(0, 8)}`;
      const editorId = 'u-nb-editor';
      const viewerId = 'u-nb-viewer';
      const strangerId = 'u-nb-stranger';
      const otherTenantUserId = 'u-nb-other';

      let parentFolderId = '';
      let childFolderId = '';

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantA, name: 'Nobita Org A', slug: tenantA })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: editorId,
              tenant_id: tenantA,
              email: 'editor@nba.test',
              display_name: 'Editor',
              role: 'member',
              user_type: 'member',
            },
            {
              id: viewerId,
              tenant_id: tenantA,
              email: 'viewer@nba.test',
              display_name: 'Viewer',
              role: 'member',
              user_type: 'member',
            },
            {
              id: strangerId,
              tenant_id: tenantA,
              email: 'stranger@nba.test',
              display_name: 'Stranger',
              role: 'member',
              user_type: 'member',
            },
          ])
          .execute();

        const parent = await createFolder(tx, {
          tenantId: tenantA,
          actorId: editorId,
          actorEmail: 'editor@nba.test',
          parentId: null,
          name: 'NotesParent',
          classification: 'internal',
        });
        parentFolderId = parent.folderId;

        const child = await createFolder(tx, {
          tenantId: tenantA,
          actorId: editorId,
          actorEmail: 'editor@nba.test',
          parentId: parentFolderId,
          name: 'NotesSub',
        });
        childFolderId = child.folderId;

        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: parentFolderId,
            grantee_type: 'user',
            grantee_id: viewerId,
            role: 'viewer',
            granted_by: editorId,
          })
          .execute();
      });

      await withTenantTransaction(appDbHandle.db, tenantB, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantB, name: 'Nobita Org B', slug: tenantB })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: otherTenantUserId,
            tenant_id: tenantB,
            email: 'other@nbb.test',
            display_name: 'Other Tenant',
            role: 'sys_admin',
            user_type: 'member',
          })
          .execute();
      });

      const memoryStore = new Map<string, { bytes: Uint8Array; mimeType: string }>();
      const app = createOltpApp({
        db: appDbHandle.db,
        allowTestHeaderAuth: true,
        noteAttachmentStore: {
          async putObject(objectKey, bytes, mimeType) {
            memoryStore.set(objectKey, { bytes: new Uint8Array(bytes), mimeType });
          },
          async getObject(objectKey) {
            return memoryStore.get(objectKey) ?? null;
          },
        },
      });

      const headersFor = (tenantId: string, userId: string, extra?: Record<string, string>) => ({
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': userId,
        ...extra,
      });

      // 1. Viewer cannot create a note in parent/child folder (403)
      const viewerCreateRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, viewerId),
          body: JSON.stringify({ folderId: childFolderId, name: 'BlockedNote' }),
        })
      );
      expect(viewerCreateRes.status).toBe(403);

      // 2. Editor creates a note with Idempotency-Key (replays identically, rejects changed payload with 409)
      const idemKey = `create-note-${crypto.randomUUID()}`;
      const createRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': idemKey }),
          body: JSON.stringify({ folderId: childFolderId, name: '設計議事録' }),
        })
      );
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as {
        file: { id: string; name: string; classification: string; currentVersionNum: number };
        note: { currentVersionNum: number; doc: { version: number; id: string; title: string; blocks: unknown[] } };
        permissions: { canEdit: boolean };
      };
      expect(created.file.name).toBe('設計議事録.nobita.json');
      expect(created.file.classification).toBe('internal'); // inherited from parent
      expect(created.note.currentVersionNum).toBe(1);
      expect(created.permissions.canEdit).toBe(true);

      const replayRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': idemKey }),
          body: JSON.stringify({ folderId: childFolderId, name: '設計議事録' }),
        })
      );
      expect(replayRes.status).toBe(200);
      expect(((await replayRes.json()) as { file: { id: string } }).file.id).toBe(
        created.file.id
      );

      const conflictIdemRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': idemKey }),
          body: JSON.stringify({ folderId: childFolderId, name: '別ノート' }),
        })
      );
      expect(conflictIdemRes.status).toBe(409);

      const fileId = created.file.id;

      // 3. Cross-tenant FORCE RLS isolates tenantB from seeing tenantA's note even if guessed by UUID
      const crossTenantRead = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}`, {
          headers: headersFor(tenantB, otherTenantUserId),
        })
      );
      expect(crossTenantRead.status).toBe(404);

      // 4. Viewer reads note (`canEdit: false`), stranger gets 403, viewer cannot save or upload attachment
      const viewerRead = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}`, {
          headers: headersFor(tenantA, viewerId),
        })
      );
      expect(viewerRead.status).toBe(200);
      expect(((await viewerRead.json()) as { permissions: { canEdit: boolean } }).permissions.canEdit).toBe(
        false
      );

      const strangerRead = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}`, {
          headers: headersFor(tenantA, strangerId),
        })
      );
      expect(strangerRead.status).toBe(403);

      // 5. Attachment upload: reject SVG (415) & spoofed magic-bytes PNG (415); accept real PNG & serve with nosniff + sandbox CSP
      const svgUpload = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}/attachments`, {
          method: 'POST',
          headers: {
            'Content-Type': 'image/svg+xml',
            'X-Oltp-Tenant-Id': tenantA,
            'X-Oltp-User-Id': editorId,
          },
          body: '<svg onload="alert(1)"/>',
        })
      );
      expect(svgUpload.status).toBe(415);

      const spoofedPng = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}/attachments`, {
          method: 'POST',
          headers: {
            'Content-Type': 'image/png',
            'X-Oltp-Tenant-Id': tenantA,
            'X-Oltp-User-Id': editorId,
          },
          body: '<svg>not really png</svg>',
        })
      );
      expect(spoofedPng.status).toBe(415);

      const pngUpload = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}/attachments`, {
          method: 'POST',
          headers: {
            'Content-Type': 'image/png',
            'X-File-Name': 'diagram.png',
            'X-Oltp-Tenant-Id': tenantA,
            'X-Oltp-User-Id': editorId,
            'Idempotency-Key': `att-${crypto.randomUUID()}`,
          },
          body: PNG_BYTES,
        })
      );
      expect(pngUpload.status).toBe(201);
      const uploadedAtt = (await pngUpload.json()) as { id: string; url: string };

      const fetchAtt = await app.fetch(
        new Request(`http://127.0.0.1${uploadedAtt.url}`, {
          headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': viewerId },
        })
      );
      expect(fetchAtt.status).toBe(200);
      expect(fetchAtt.headers.get('content-security-policy')).toBe("default-src 'none'; sandbox");
      expect(fetchAtt.headers.get('x-content-type-options')).toBe('nosniff');
      expect(new Uint8Array(await fetchAtt.arrayBuffer())).toEqual(PNG_BYTES);

      // 6. Save v2 with valid attachment URL -> succeeds; stale expectedVersion=1 -> 409 VERSION_CONFLICT
      const docV2 = createDoc({
        id: fileId,
        title: '設計議事録 v2',
        blocks: [
          createBlock('paragraph', { text: '日本語IME入力本文と図表' }),
          createBlock('image', { props: { src: uploadedAtt.url, alt: '図1' } }),
        ],
      });
      const saveV2 = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}`, {
          method: 'PUT',
          headers: headersFor(tenantA, editorId),
          body: JSON.stringify({ doc: docV2, expectedVersion: 1 }),
        })
      );
      expect(saveV2.status).toBe(200);
      const savedV2 = (await saveV2.json()) as { note: { currentVersionNum: number } };
      expect(savedV2.note.currentVersionNum).toBe(2);

      const staleSave = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}`, {
          method: 'PUT',
          headers: headersFor(tenantA, editorId),
          body: JSON.stringify({ doc: docV2, expectedVersion: 1 }),
        })
      );
      expect(staleSave.status).toBe(409);
      const staleJson = (await staleSave.json()) as { code?: string; currentVersionNum?: number };
      expect(staleJson.code).toBe('VERSION_CONFLICT');
      expect(staleJson.currentVersionNum).toBe(2);

      // 7. Restore v1 appends forward v3 (immutable history)
      const restoreRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}/versions/1/restore`, {
          method: 'POST',
          headers: headersFor(tenantA, editorId),
          body: JSON.stringify({ expectedVersion: 2 }),
        })
      );
      expect(restoreRes.status).toBe(200);
      expect(((await restoreRes.json()) as { note: { currentVersionNum: number } }).note.currentVersionNum).toBe(
        3
      );

      const versionsRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}/versions`, {
          headers: headersFor(tenantA, viewerId),
        })
      );
      expect(versionsRes.status).toBe(200);
      expect(((await versionsRes.json()) as { versions: unknown[] }).versions).toHaveLength(3);

      // 8. Verify atomic audit_logs + outbox_events + timeline_entries were recorded
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const outbox = await tx
          .selectFrom('outbox_events')
          .select('event_type')
          .where('tenant_id', '=', tenantA)
          .execute();
        expect(outbox.map((r) => r.event_type)).toContain('note.created');
        expect(outbox.map((r) => r.event_type)).toContain('note.updated');

        const timeline = await tx
          .selectFrom('timeline_entries')
          .select('event_type')
          .where('tenant_id', '=', tenantA)
          .where('item_id', '=', fileId)
          .execute();
        expect(timeline.map((r) => r.event_type)).toContain('note.created');
        expect(timeline.map((r) => r.event_type)).toContain('note.updated');
      });

      // 9. Soft-delete ancestor folder immediately revokes viewer read + attachment fetch (`H-3` parity)
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', parentFolderId)
          .execute();
      });

      const deletedAncestorRead = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}`, {
          headers: headersFor(tenantA, viewerId),
        })
      );
      expect(deletedAncestorRead.status).toBe(404);

      const deletedAncestorAtt = await app.fetch(
        new Request(`http://127.0.0.1${uploadedAtt.url}`, {
          headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': viewerId },
        })
      );
      expect(deletedAncestorAtt.status).toBe(404);

      // 10. App without `noteAttachmentStore` fails closed (503) without creating DB rows
      const appWithoutStore = createOltpApp({
        db: appDbHandle.db,
        allowTestHeaderAuth: true,
      });
      const missingStorePost = await appWithoutStore.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}/attachments`, {
          method: 'POST',
          headers: {
            'X-Oltp-Tenant-Id': tenantA,
            'X-Oltp-User-Id': editorId,
            'Content-Type': 'image/png',
            'X-File-Name': 'lost.png',
          },
          body: PNG_BYTES,
        })
      );
      expect(missingStorePost.status).toBe(503);
      expect(((await missingStorePost.json()) as { code?: string }).code).toBe(
        'ATTACHMENT_STORE_UNCONFIGURED'
      );

      const missingStoreGet = await appWithoutStore.fetch(
        new Request(`http://127.0.0.1${uploadedAtt.url}`, {
          headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': editorId },
        })
      );
      expect(missingStoreGet.status).toBe(503);

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const lostRows = await tx
          .selectFrom('note_attachments')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('file_name', '=', 'lost.png')
          .execute();
        expect(lostRows).toHaveLength(0);
      });

      // 11. Denied note.create.denied / note.update.denied are committed in audit_logs despite 403
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .updateTable('folders')
          .set({ deleted_at: null })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', parentFolderId)
          .execute();
      });

      const deniedCreateRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, viewerId),
          body: JSON.stringify({ folderId: childFolderId, name: 'ViewerDenied' }),
        })
      );
      expect(deniedCreateRes.status).toBe(403);

      const deniedUpdateRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}`, {
          method: 'PUT',
          headers: headersFor(tenantA, viewerId),
          body: JSON.stringify({ doc: docV2, expectedVersion: 3 }),
        })
      );
      expect(deniedUpdateRes.status).toBe(403);

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const audits = await tx
          .selectFrom('audit_logs')
          .select(['action', 'target_id', 'status'])
          .where('tenant_id', '=', tenantA)
          .where('actor_id', '=', viewerId)
          .where('action', 'in', ['note.create.denied', 'note.update.denied'])
          .execute();
        expect(audits).toEqual(
          expect.arrayContaining([
            expect.objectContaining({
              action: 'note.create.denied',
              target_id: childFolderId,
              status: 'blocked',
            }),
            expect.objectContaining({
              action: 'note.update.denied',
              target_id: fileId,
              status: 'blocked',
            }),
          ])
        );
      });

      // 12. Retrying POST/PUT with ID-less explicit doc & same Idempotency-Key replays cleanly (200) instead of 409
      const idlessCreateKey = `idless-create-${crypto.randomUUID()}`;
      const idlessCreateDoc = {
        version: 1,
        title: 'ID-less Idempotent Note',
        blocks: [{ type: 'paragraph', text: 'first run without ids' }],
      };
      const firstIdlessCreate = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': idlessCreateKey }),
          body: JSON.stringify({
            folderId: childFolderId,
            name: 'IdlessRetry',
            doc: idlessCreateDoc,
          }),
        })
      );
      expect(firstIdlessCreate.status).toBe(201);
      const firstIdlessCreatedBody = (await firstIdlessCreate.json()) as {
        file: { id: string };
        note: { currentVersionNum: number };
      };

      const retryIdlessCreate = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': idlessCreateKey }),
          body: JSON.stringify({
            folderId: childFolderId,
            name: 'IdlessRetry',
            doc: idlessCreateDoc,
          }),
        })
      );
      expect(retryIdlessCreate.status).toBe(200);
      const retryIdlessBody = (await retryIdlessCreate.json()) as {
        file: { id: string };
        replayed?: boolean;
      };
      expect(retryIdlessBody.replayed).toBe(true);
      expect(retryIdlessBody.file.id).toBe(firstIdlessCreatedBody.file.id);

      const conflictIdlessCreate = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': idlessCreateKey }),
          body: JSON.stringify({
            folderId: childFolderId,
            name: 'IdlessRetry',
            doc: { ...idlessCreateDoc, title: 'Mutated Title' },
          }),
        })
      );
      expect(conflictIdlessCreate.status).toBe(409);

      // 13. Revoked / downgraded access revalidates cached snapshot on idempotent replay
      const saveReplayKey = `save-replay-${crypto.randomUUID()}`;
      const saveBeforeRevoke = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${firstIdlessCreatedBody.file.id}`, {
          method: 'PUT',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': saveReplayKey }),
          body: JSON.stringify({
            doc: { ...idlessCreateDoc, blocks: [{ type: 'paragraph', text: 'updated v2' }] },
            expectedVersion: 1,
          }),
        })
      );
      expect(saveBeforeRevoke.status).toBe(200);

      // Downgrade editorId on childFolderId to viewer (loses item.edit_content, keeps item.preview)
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .updateTable('permissions')
          .set({ role: 'viewer' })
          .where('tenant_id', '=', tenantA)
          .where('target_id', '=', parentFolderId)
          .where('grantee_id', '=', editorId)
          .execute();
      });

      const downgradedCreateReplay = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': idlessCreateKey }),
          body: JSON.stringify({
            folderId: childFolderId,
            name: 'IdlessRetry',
            doc: idlessCreateDoc,
          }),
        })
      );
      expect(downgradedCreateReplay.status).toBe(200);
      const downgradedCreateBody = (await downgradedCreateReplay.json()) as {
        replayed?: boolean;
        permissions: { effectiveRole: string; canEdit: boolean };
      };
      expect(downgradedCreateBody.replayed).toBe(true);
      expect(downgradedCreateBody.permissions.effectiveRole).toBe('viewer');
      expect(downgradedCreateBody.permissions.canEdit).toBe(false);

      const downgradedSaveReplay = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${firstIdlessCreatedBody.file.id}`, {
          method: 'PUT',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': saveReplayKey }),
          body: JSON.stringify({
            doc: { ...idlessCreateDoc, blocks: [{ type: 'paragraph', text: 'updated v2' }] },
            expectedVersion: 1,
          }),
        })
      );
      expect(downgradedSaveReplay.status).toBe(403);

      // Full revocation also blocks create replay (403)
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .deleteFrom('permissions')
          .where('tenant_id', '=', tenantA)
          .where('target_id', '=', parentFolderId)
          .where('grantee_id', '=', editorId)
          .execute();
      });

      const fullyRevokedCreateReplay = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': idlessCreateKey }),
          body: JSON.stringify({
            folderId: childFolderId,
            name: 'IdlessRetry',
            doc: idlessCreateDoc,
          }),
        })
      );
      expect(fullyRevokedCreateReplay.status).toBe(403);

      // 14. Attachment upload rejects non-note files (ordinary PDF without note_documents row)
      const plainFileId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: parentFolderId,
            grantee_type: 'user',
            grantee_id: editorId,
            role: 'owner',
            granted_by: editorId,
          })
          .execute();
        await tx
          .insertInto('files')
          .values({
            id: plainFileId,
            tenant_id: tenantA,
            folder_id: childFolderId,
            name: 'plain-document.pdf',
            extension: 'pdf',
            mime_type: 'application/pdf',
            size_bytes: '256',
            upload_state: 'active',
            classification: 'internal',
            current_version_id: null,
            version: '1',
            created_by: editorId,
            updated_by: editorId,
            deleted_at: null,
          })
          .execute();
      });

      const plainAttRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${plainFileId}/attachments`, {
          method: 'POST',
          headers: {
            'X-Oltp-Tenant-Id': tenantA,
            'X-Oltp-User-Id': editorId,
            'Content-Type': 'image/png',
            'X-File-Name': 'illegal-plain.png',
          },
          body: PNG_BYTES,
        })
      );
      expect(plainAttRes.status).toBe(404);
      expect(((await plainAttRes.json()) as { code?: string }).code).toBe('NOTE_NOT_FOUND');

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const rows = await tx
          .selectFrom('note_attachments')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', plainFileId)
          .execute();
        expect(rows).toHaveLength(0);
      });

      // 15. Idempotency hashing preserves nested JSON-looking strings verbatim on POST and PUT
      const jsonTextCreateKey = `json-text-create-${crypto.randomUUID()}`;
      const jsonTextDocA = {
        version: 1,
        title: 'JsonTextNote',
        blocks: [{ type: 'paragraph', text: '[1, 2]' }],
      };
      const jsonTextDocB = {
        version: 1,
        title: 'JsonTextNote',
        blocks: [{ type: 'paragraph', text: '[1,2]' }],
      };

      const createTextA = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': jsonTextCreateKey }),
          body: JSON.stringify({
            folderId: childFolderId,
            name: 'JsonTextNote',
            doc: jsonTextDocA,
          }),
        })
      );
      expect(createTextA.status).toBe(201);
      const createdTextABody = (await createTextA.json()) as {
        file: { id: string };
        note: { doc: { blocks: Array<{ text?: string }> } };
      };

      const replayTextA = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': jsonTextCreateKey }),
          body: JSON.stringify({
            folderId: childFolderId,
            name: 'JsonTextNote',
            doc: jsonTextDocA,
          }),
        })
      );
      expect(replayTextA.status).toBe(200);
      expect(((await replayTextA.json()) as { replayed?: boolean }).replayed).toBe(true);

      const conflictTextB = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/notes', {
          method: 'POST',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': jsonTextCreateKey }),
          body: JSON.stringify({
            folderId: childFolderId,
            name: 'JsonTextNote',
            doc: jsonTextDocB,
          }),
        })
      );
      expect(conflictTextB.status).toBe(409);
      expect(((await conflictTextB.json()) as { code?: string }).code).toBe(
        'IDEMPOTENCY_CONFLICT'
      );

      const jsonTextPutKey = `json-text-put-${crypto.randomUUID()}`;
      const putTextA = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${createdTextABody.file.id}`, {
          method: 'PUT',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': jsonTextPutKey }),
          body: JSON.stringify({
            doc: { version: 1, title: 'JsonTextNote', blocks: [{ type: 'paragraph', text: '[3, 4]' }] },
            expectedVersion: 1,
          }),
        })
      );
      expect(putTextA.status).toBe(200);

      const putReplayA = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${createdTextABody.file.id}`, {
          method: 'PUT',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': jsonTextPutKey }),
          body: JSON.stringify({
            doc: { version: 1, title: 'JsonTextNote', blocks: [{ type: 'paragraph', text: '[3, 4]' }] },
            expectedVersion: 1,
          }),
        })
      );
      expect(putReplayA.status).toBe(200);
      expect(((await putReplayA.json()) as { replayed?: boolean }).replayed).toBe(true);

      const putConflictB = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${createdTextABody.file.id}`, {
          method: 'PUT',
          headers: headersFor(tenantA, editorId, { 'Idempotency-Key': jsonTextPutKey }),
          body: JSON.stringify({
            doc: { version: 1, title: 'JsonTextNote', blocks: [{ type: 'paragraph', text: '[3,4]' }] },
            expectedVersion: 1,
          }),
        })
      );
      expect(putConflictB.status).toBe(409);
      expect(((await putConflictB.json()) as { code?: string }).code).toBe(
        'IDEMPOTENCY_CONFLICT'
      );

      // 16. Phase 3 hardening H-2: restoreNoteVersion authorizes BEFORE reading note_versions (no version oracle)
      const strangerRestoreRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}/versions/999/restore`, {
          method: 'POST',
          headers: headersFor(tenantA, strangerId),
          body: JSON.stringify({}),
        })
      );
      expect(strangerRestoreRes.status).toBe(403);
      expect(((await strangerRestoreRes.json()) as { code?: string }).code).toBe('FORBIDDEN');

      // 17. Phase 3 hardening H-2: DELETE /v1/oltp/notes/:fileId refuses non-note regular files
      const deletePlainRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${plainFileId}`, {
          method: 'DELETE',
          headers: headersFor(tenantA, editorId),
        })
      );
      expect(deletePlainRes.status).toBe(404);
      expect(((await deletePlainRes.json()) as { code?: string }).code).toBe('NOTE_NOT_FOUND');
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const plainRow = await tx
          .selectFrom('files')
          .select('deleted_at')
          .where('tenant_id', '=', tenantA)
          .where('id', '=', plainFileId)
          .executeTakeFirstOrThrow();
        expect(plainRow.deleted_at).toBeNull();
      });

      // Trigger note.delete.denied audit log via viewer attempting to delete note
      const viewerDeleteRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}`, {
          method: 'DELETE',
          headers: headersFor(tenantA, viewerId),
        })
      );
      expect(viewerDeleteRes.status).toBe(403);

      // Authorized editor soft-deletes note -> emits note.delete audit_logs row
      const curNote = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/notes/${fileId}`, {
          headers: headersFor(tenantA, editorId),
        })
      );
      const curNoteJson = (await curNote.json()) as { note: { currentVersionNum: number } };
      const editorDeleteRes = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/notes/${fileId}?expectedVersion=${curNoteJson.note.currentVersionNum}`,
          {
            method: 'DELETE',
            headers: headersFor(tenantA, editorId),
          }
        )
      );
      expect(editorDeleteRes.status).toBe(200);

      // 18. Phase 3 hardening H-1 & M-4: every persisted note.* Retraced outbox event (including note.attachment_uploaded)
      // builds cleanly with acting principal, and denial audits carry scopeSnapshot.actorId
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const outboxRows = await tx
          .selectFrom('outbox_events')
          .selectAll()
          .where('tenant_id', '=', tenantA)
          .where('sink', '=', 'retraced')
          .where('event_type', 'like', 'note.%')
          .execute();
        expect(outboxRows.some((r) => r.event_type === 'note.attachment_uploaded')).toBe(true);
        for (const row of outboxRows) {
          const built = buildRetracedEventPayload(row);
          expect(built.ok, `failed for ${row.event_type}`).toBe(true);
          if (built.ok) {
            expect(built.payload.actor.id, row.event_type).not.toBe('system');
          }
        }

        const deniedAudits = await tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'actor_id', 'scope_snapshot_json'])
          .where('tenant_id', '=', tenantA)
          .where('status', '=', 'blocked')
          .where('action', 'like', 'note.%.denied')
          .execute();
        const actions = new Set(deniedAudits.map((r) => r.action));
        expect(actions.has('note.read.denied')).toBe(true);
        expect(actions.has('note.restore.denied')).toBe(true);
        expect(actions.has('note.delete.denied')).toBe(true);
        for (const row of deniedAudits) {
          const snap = row.scope_snapshot_json as { actorId?: string } | null;
          expect(snap?.actorId, row.action).toBe(row.actor_id);
        }

        const allowedNoteAudits = await tx
          .selectFrom('audit_logs')
          .select(['action', 'status'])
          .where('tenant_id', '=', tenantA)
          .where('status', '=', 'allowed')
          .where('action', 'in', ['note.create', 'note.update', 'note.delete', 'note.attachment_upload'])
          .execute();
        const allowedActions = new Set(allowedNoteAudits.map((r) => r.action));
        expect(allowedActions.has('note.create')).toBe(true);
        expect(allowedActions.has('note.update')).toBe(true);
        expect(allowedActions.has('note.delete')).toBe(true);
        expect(allowedActions.has('note.attachment_upload')).toBe(true);
      });
    });

    it('Issue #51 Batch A: denies listNoteVersions, registerNoteAttachment, and getAuthorizedNoteAttachment when missing capability', async () => {
      const tenantId = `t-note-ba-${crypto.randomUUID().slice(0, 8)}`;
      const ownerId = `u-owner-${crypto.randomUUID().slice(0, 6)}`;
      const viewerId = `u-viewer-${crypto.randomUUID().slice(0, 6)}`;
      const uploaderId = `u-uploader-${crypto.randomUUID().slice(0, 6)}`;
      let noteFileId = '';

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'Note Batch A', slug: tenantId }).execute();
        await tx
          .insertInto('users')
          .values([
            { id: ownerId, tenant_id: tenantId, email: 'owner@noteba.test', display_name: 'Owner', role: 'sys_admin' },
            { id: viewerId, tenant_id: tenantId, email: 'viewer@noteba.test', display_name: 'Viewer', role: 'member' },
            { id: uploaderId, tenant_id: tenantId, email: 'uploader@noteba.test', display_name: 'Uploader', role: 'member' },
          ])
          .execute();
        const folder = await createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@noteba.test',
          parentId: null,
          name: 'Notes',
        });
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: folder.folderId,
              grantee_type: 'user',
              grantee_id: viewerId,
              role: 'viewer',
              granted_by: ownerId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: folder.folderId,
              grantee_type: 'user',
              grantee_id: uploaderId,
              role: 'uploader',
              granted_by: ownerId,
            },
          ])
          .execute();

        const created = await createFilesNote(
          tx,
          { id: ownerId, tenantId, email: 'owner@noteba.test', status: 'active' },
          {
            folderId: folder.folderId,
            name: 'Guard Note',
            doc: createDoc({
              title: 'Guard Note',
              blocks: [createBlock('paragraph', { text: 'hello' })],
            }),
          }
        );
        expect('file' in created).toBe(true);
        if (!('file' in created)) throw new Error('expected note creation');
        noteFileId = created.file.id;

        // note-repository.ts:991 — uploader lacks item.preview for listNoteVersions
        const listDenied = await listNoteVersions(
          tx,
          { id: uploaderId, tenantId, status: 'active' },
          noteFileId
        );
        expect(listDenied).toMatchObject({ denied: { action: 'note.read.denied' } });

        // note-repository.ts:1406 — uploader lacks item.preview for getAuthorizedNoteAttachment on a REAL attachment
        const ownerAtt = await registerNoteAttachment(
          tx,
          { id: ownerId, tenantId, email: 'owner@noteba.test', status: 'active' },
          {
            fileId: noteFileId,
            fileName: 'real.png',
            declaredMimeType: 'image/png',
            bytes: PNG_BYTES,
          }
        );
        expect('id' in ownerAtt).toBe(true);
        if (!('id' in ownerAtt)) throw new Error('expected attachment creation');
        const readAttDenied = await getAuthorizedNoteAttachment(
          tx,
          { id: uploaderId, tenantId, status: 'active' },
          noteFileId,
          ownerAtt.id
        );
        expect(readAttDenied).toMatchObject({ denied: { action: 'note.attachment_read.denied' } });

        // note-repository.ts:1288 — viewer lacks item.edit_content for registerNoteAttachment
        const uploadAttDenied = await registerNoteAttachment(
          tx,
          { id: viewerId, tenantId, email: 'viewer@noteba.test', status: 'active' },
          {
            fileId: noteFileId,
            fileName: 'img.png',
            declaredMimeType: 'image/png',
            bytes: PNG_BYTES,
          }
        );
        expect(uploadAttDenied).toMatchObject({ denied: { action: 'note.attachment_upload.denied' } });
      });
    });
  }
);
