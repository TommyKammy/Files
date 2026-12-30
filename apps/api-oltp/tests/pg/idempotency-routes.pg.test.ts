import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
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
import { sql } from 'kysely';
import { createFilesNote, uploadNoteAttachmentWithStore } from '../../src/repositories/note-repository.js';
import { lockIdempotencyKey } from '../../src/repositories/folder-repository.js';
import {
  createFsNoteAttachmentStore,
  createFsSyncObjectStore,
  type SyncObjectStore,
} from '../../src/repositories/sync-object-store.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_idem_routes_test';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const APP_ORIGIN = 'http://127.0.0.1:3000';

const PNG_BYTES = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
  'base64'
);
const PNG_BYTES_ALT = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x72, 0xb6, 0x0d, 0x24,
]);

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

describe.skipIf(!ADMIN_URL)(
  'Issue #63 PR 2/2 (C-07b): mandatory Idempotency-Key across legal holds, retention policies, note attachments, API tokens, and SCIM tokens',
  () => {
    let adminPool: Pool;
    let dbHandle: OltpDbHandle;
    let tmpDir: string;
    let objectStore: SyncObjectStore;

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_URL! });
      await runOltpMigrations(adminPool, { installPgBoss: true });
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });
      dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD), { max: 12 });
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-c07b-pr2-'));
      objectStore = createFsSyncObjectStore(tmpDir);
    });

    afterAll(async () => {
      await dbHandle?.close();
      await adminPool?.end();
      if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    async function createFixture() {
      const tenantId = `tenant-idem2-${crypto.randomUUID().slice(0, 8)}`;
      const adminId = crypto.randomUUID();
      const admin2Id = crypto.randomUUID();
      const ownerId = crypto.randomUUID();
      const viewerId = crypto.randomUUID();
      const stateCookieKey = crypto.randomBytes(32).toString('hex');

      const attachmentObjects = new Map<string, { bytes: Uint8Array; mimeType: string }>();
      let putObjectCalls = 0;
      let deleteObjectCalls = 0;
      let failNextPutObject: Error | null = null;
      const noteAttachmentStore = {
        async putObject(objectKey: string, bytes: Uint8Array, mimeType: string) {
          putObjectCalls += 1;
          if (failNextPutObject) {
            const err = failNextPutObject;
            failNextPutObject = null;
            throw err;
          }
          attachmentObjects.set(objectKey, { bytes: new Uint8Array(bytes), mimeType });
        },
        async getObject(objectKey: string) {
          return attachmentObjects.get(objectKey) ?? null;
        },
        async deleteObject(objectKey: string) {
          deleteObjectCalls += 1;
          attachmentObjects.delete(objectKey);
        },
      };

      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'Idempotency Routes Tenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: adminId,
              tenant_id: tenantId,
              email: 'admin1@idem2.test',
              display_name: 'Admin 1',
              role: 'sys_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: admin2Id,
              tenant_id: tenantId,
              email: 'admin2@idem2.test',
              display_name: 'Admin 2',
              role: 'sys_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: ownerId,
              tenant_id: tenantId,
              email: 'owner@idem2.test',
              display_name: 'Owner',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: viewerId,
              tenant_id: tenantId,
              email: 'viewer@idem2.test',
              display_name: 'Viewer',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
          ])
          .execute();
      });

      const app = createOltpApp({
        db: dbHandle.db,
        allowTestHeaderAuth: true,
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        syncObjectStore: objectStore,
        noteAttachmentStore,
        oidc: {
          appOrigin: APP_ORIGIN,
          stateCookieKey: Buffer.from(stateCookieKey, 'hex').toString('base64'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
      });

      const { folderId, noteFileId } = await withTenantTransaction(
        dbHandle.db,
        tenantId,
        async (tx) => {
          const folder = await createFolder(tx, {
            tenantId,
            actorId: ownerId,
            actorEmail: 'owner@idem2.test',
            parentId: null,
            name: 'IdemRoot',
            classification: 'internal',
          });
          const note = await createFilesNote(tx, {
            id: ownerId,
            tenantId,
            email: 'owner@idem2.test',
            status: 'active',
          }, {
            folderId: folder.folderId,
            name: 'SpecNote.nobita.json',
          });
          if ('denied' in note) {
            throw new Error(`Unexpected note creation denial: ${note.denied.message}`);
          }
          await tx
            .insertInto('permissions')
            .values([
              {
                id: crypto.randomUUID(),
                tenant_id: tenantId,
                target_type: 'folder',
                target_id: folder.folderId,
                grantee_type: 'user',
                grantee_id: adminId,
                role: 'viewer',
                granted_by: ownerId,
              },
              {
                id: crypto.randomUUID(),
                tenant_id: tenantId,
                target_type: 'folder',
                target_id: folder.folderId,
                grantee_type: 'user',
                grantee_id: admin2Id,
                role: 'viewer',
                granted_by: ownerId,
              },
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
            ])
            .execute();
          return { folderId: folder.folderId, noteFileId: note.file.id };
        }
      );

      const loginCookie = async (userId: string): Promise<string> => {
        const res = await app.request(`${APP_ORIGIN}/auth/dev-login`, {
          method: 'POST',
          headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId }),
        });
        expect(res.status).toBe(200);
        const setCookie = res.headers.get('set-cookie') ?? '';
        const match = setCookie.match(/files_session_local=([^;]+)/);
        expect(match?.[1]).toBeTruthy();
        return `files_session_local=${match![1]}`;
      };

      const oltpHeaders = (userId: string, extra?: Record<string, string>) => ({
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': userId,
        'Content-Type': 'application/json',
        ...extra,
      });

      const webHeaders = (cookie: string, extra?: Record<string, string>) => ({
        Cookie: cookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        ...extra,
      });

      return {
        tenantId,
        adminId,
        admin2Id,
        ownerId,
        viewerId,
        folderId,
        noteFileId,
        app,
        loginCookie,
        oltpHeaders,
        webHeaders,
        attachmentObjects,
        getPutObjectCalls: () => putObjectCalls,
        getDeleteObjectCalls: () => deleteObjectCalls,
        resetStoreCounters: () => {
          putObjectCalls = 0;
          deleteObjectCalls = 0;
        },
        setFailNextPutObject: (err: Error | null) => {
          failNextPutObject = err;
        },
      };
    }

    it('enforces idempotency on POST /v1/oltp/governance/legal-holds with authz-first, conflict checks, and live re-projection', async () => {
      const fx = await createFixture();
      const key = `lh-${crypto.randomUUID()}`;
      const payload = {
        name: 'Litigation Hold #1',
        reason: 'Preservation',
        targetType: 'folder',
        targetId: fx.folderId,
      };

      // Authz-first beats missing key
      const unauthRes = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.viewerId),
        body: JSON.stringify(payload),
      });
      expect(unauthRes.status).toBe(403);

      // Missing key -> 400 IDEMPOTENCY_KEY_REQUIRED
      const missingKeyRes = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId),
        body: JSON.stringify(payload),
      });
      expect(missingKeyRes.status).toBe(400);
      expect(((await missingKeyRes.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');

      // Invalid key / header vs body conflict -> 400 INVALID_REQUEST
      const badKeyRes = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': 'bad key with spaces' }),
        body: JSON.stringify(payload),
      });
      expect(badKeyRes.status).toBe(400);
      const conflictKeyRes = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': 'lh-hdr' }),
        body: JSON.stringify({ ...payload, idempotencyKey: 'lh-body' }),
      });
      expect(conflictKeyRes.status).toBe(400);

      // Concurrent duplicate creation -> [201, 200] with 1 DB row & 1 audit & 1 outbox
      const [r1, r2] = await Promise.all([
        fx.app.request('/v1/oltp/governance/legal-holds', {
          method: 'POST',
          headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
          body: JSON.stringify(payload),
        }),
        fx.app.request('/v1/oltp/governance/legal-holds', {
          method: 'POST',
          headers: fx.oltpHeaders(fx.adminId),
          body: JSON.stringify({ ...payload, idempotencyKey: key }),
        }),
      ]);
      expect([r1.status, r2.status].sort((a, b) => a - b)).toEqual([200, 201]);
      const createdRes = r1.status === 201 ? r1 : r2;
      const replayedRes = r1.status === 200 ? r1 : r2;
      expect(replayedRes.headers.get('idempotency-replayed')).toBe('true');

      const createdBody = (await createdRes.json()) as { legalHold: { id: string; status: string } };
      const replayedBody = (await replayedRes.json()) as {
        legalHold: { id: string; status: string };
        replayed: boolean;
        currentState: string;
      };
      expect(replayedBody.replayed).toBe(true);
      expect(replayedBody.currentState).toBe('active');
      expect(replayedBody.legalHold.id).toBe(createdBody.legalHold.id);

      const counts = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => ({
        holds: await tx.selectFrom('legal_holds').select('id').where('tenant_id', '=', fx.tenantId).execute(),
        audits: await tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', fx.tenantId)
          .where('action', '=', 'legal_hold.create')
          .execute(),
        outbox: await tx
          .selectFrom('outbox_events')
          .select('id')
          .where('tenant_id', '=', fx.tenantId)
          .where('event_type', '=', 'legal_hold.created')
          .execute(),
      }));
      expect(counts.holds).toHaveLength(1);
      expect(counts.audits).toHaveLength(1);
      expect(counts.outbox).toHaveLength(1);

      // Payload mismatch & cross-actor mismatch -> 409 IDEMPOTENCY_CONFLICT
      const mismatchPayloadRes = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
        body: JSON.stringify({ ...payload, name: 'Different Name' }),
      });
      expect(mismatchPayloadRes.status).toBe(409);
      expect(((await mismatchPayloadRes.json()) as { code: string }).code).toBe('IDEMPOTENCY_CONFLICT');

      const mismatchActorRes = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.admin2Id, { 'Idempotency-Key': key }),
        body: JSON.stringify(payload),
      });
      expect(mismatchActorRes.status).toBe(409);

      // Live re-projection after release
      expect(
        (
          await fx.app.request(`/v1/oltp/governance/legal-holds/${createdBody.legalHold.id}/release`, {
            method: 'POST',
            headers: fx.oltpHeaders(fx.adminId),
          })
        ).status
      ).toBe(200);
      const afterRelease = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
        body: JSON.stringify(payload),
      });
      expect(afterRelease.status).toBe(200);
      expect(await afterRelease.json()).toMatchObject({
        replayed: true,
        currentState: 'released',
        legalHold: { id: createdBody.legalHold.id, status: 'released' },
      });

      // Live re-projection after delete
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .deleteFrom('legal_holds')
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', createdBody.legalHold.id)
          .execute()
      );
      const afterDelete = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
        body: JSON.stringify(payload),
      });
      expect(afterDelete.status).toBe(200);
      expect(await afterDelete.json()).toMatchObject({
        replayed: true,
        currentState: 'deleted',
        legalHold: null,
      });
    });

    it('enforces idempotency on POST /v1/oltp/governance/retention-policies with authz-first, conflict checks, and deleted re-projection', async () => {
      const fx = await createFixture();
      const key = `rp-${crypto.randomUUID()}`;
      const payload = {
        name: 'Retention 30d',
        targetType: 'folder',
        targetValue: fx.folderId,
        retentionDays: 30,
        enabled: true,
      };

      const unauthRes = await fx.app.request('/v1/oltp/governance/retention-policies', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.viewerId),
        body: JSON.stringify(payload),
      });
      expect(unauthRes.status).toBe(403);

      const missingKeyRes = await fx.app.request('/v1/oltp/governance/retention-policies', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId),
        body: JSON.stringify(payload),
      });
      expect(missingKeyRes.status).toBe(400);
      expect(((await missingKeyRes.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');

      const mismatchKeyRes = await fx.app.request('/v1/oltp/governance/retention-policies', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': 'rp-hdr' }),
        body: JSON.stringify({ ...payload, idempotencyKey: 'rp-body' }),
      });
      expect(mismatchKeyRes.status).toBe(400);

      const [r1, r2] = await Promise.all([
        fx.app.request('/v1/oltp/governance/retention-policies', {
          method: 'POST',
          headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
          body: JSON.stringify(payload),
        }),
        fx.app.request('/v1/oltp/governance/retention-policies', {
          method: 'POST',
          headers: fx.oltpHeaders(fx.adminId),
          body: JSON.stringify({ ...payload, idempotencyKey: key }),
        }),
      ]);
      expect([r1.status, r2.status].sort((a, b) => a - b)).toEqual([200, 201]);
      const createdRes = r1.status === 201 ? r1 : r2;
      const replayedRes = r1.status === 200 ? r1 : r2;
      expect(replayedRes.headers.get('idempotency-replayed')).toBe('true');
      const createdId = ((await createdRes.json()) as { retentionPolicy: { id: string } }).retentionPolicy.id;
      expect(await replayedRes.json()).toMatchObject({
        replayed: true,
        currentState: 'active',
        retentionPolicy: { id: createdId },
      });

      const counts = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => ({
        policies: await tx.selectFrom('retention_policies').select('id').where('tenant_id', '=', fx.tenantId).execute(),
        audits: await tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', fx.tenantId)
          .where('action', '=', 'retention_policy.create')
          .execute(),
      }));
      expect(counts.policies).toHaveLength(1);
      expect(counts.audits).toHaveLength(1);

      const mismatchPayloadRes = await fx.app.request('/v1/oltp/governance/retention-policies', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
        body: JSON.stringify({ ...payload, retentionDays: 60 }),
      });
      expect(mismatchPayloadRes.status).toBe(409);

      // Delete policy then replay -> retentionPolicy: null, currentState: 'deleted'
      expect(
        (
          await fx.app.request(`/v1/oltp/governance/retention-policies/${createdId}?expectedVersion=1`, {
            method: 'DELETE',
            headers: fx.oltpHeaders(fx.adminId),
          })
        ).status
      ).toBe(200);
      const afterDelete = await fx.app.request('/v1/oltp/governance/retention-policies', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
        body: JSON.stringify(payload),
      });
      expect(afterDelete.status).toBe(200);
      expect(await afterDelete.json()).toMatchObject({
        replayed: true,
        currentState: 'deleted',
        retentionPolicy: null,
      });
    });

    it('enforces idempotency on /api and /v1/oltp note attachment uploads, skips putObject on replay, and rolls back on failure', async () => {
      const fx = await createFixture();
      const ownerCookie = await fx.loginCookie(fx.ownerId);
      const viewerCookie = await fx.loginCookie(fx.viewerId);

      // Authz-first & existence-first beat missing key
      const unauthBff = await fx.app.request(`${APP_ORIGIN}/api/notes/${fx.noteFileId}/attachments`, {
        method: 'POST',
        headers: {
          Cookie: viewerCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'image/png',
          'X-File-Name': 'denied.png',
        },
        body: PNG_BYTES,
      });
      expect(unauthBff.status).toBe(403);

      const missingNote = await fx.app.request(`/v1/oltp/notes/${crypto.randomUUID()}/attachments`, {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': fx.tenantId,
          'X-Oltp-User-Id': fx.ownerId,
          'Content-Type': 'image/png',
          'X-File-Name': 'missing.png',
        },
        body: PNG_BYTES,
      });
      expect(missingNote.status).toBe(404);

      // Missing key -> 400 IDEMPOTENCY_KEY_REQUIRED with 0 putObject calls
      const missingKeyRes = await fx.app.request(`/v1/oltp/notes/${fx.noteFileId}/attachments`, {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': fx.tenantId,
          'X-Oltp-User-Id': fx.ownerId,
          'Content-Type': 'image/png',
          'X-File-Name': 'nokey.png',
        },
        body: PNG_BYTES,
      });
      expect(missingKeyRes.status).toBe(400);
      expect(((await missingKeyRes.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');
      expect(fx.getPutObjectCalls()).toBe(0);

      // putObject failure rolls back DB row, audit, and operation_idempotency; retry succeeds
      const rollbackKey = `att-rb-${crypto.randomUUID()}`;
      fx.setFailNextPutObject(new Error('simulated object store outage'));
      const failRes = await fx.app.request(`${APP_ORIGIN}/api/notes/${fx.noteFileId}/attachments`, {
        method: 'POST',
        headers: {
          Cookie: ownerCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'image/png',
          'X-File-Name': 'retry.png',
          'Idempotency-Key': rollbackKey,
        },
        body: PNG_BYTES,
      });
      expect(failRes.status).toBe(500);

      const afterFail = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => ({
        atts: await tx.selectFrom('note_attachments').select('id').where('tenant_id', '=', fx.tenantId).execute(),
        idems: await tx
          .selectFrom('operation_idempotency')
          .select('idempotency_key')
          .where('tenant_id', '=', fx.tenantId)
          .where('idempotency_key', '=', rollbackKey)
          .execute(),
      }));
      expect(afterFail.atts).toHaveLength(0);
      expect(afterFail.idems).toHaveLength(0);

      fx.resetStoreCounters();
      // Concurrent retry across /api and /v1/oltp with same key -> [201, 200], putObject called EXACTLY once
      const [a1, a2] = await Promise.all([
        fx.app.request(`${APP_ORIGIN}/api/notes/${fx.noteFileId}/attachments`, {
          method: 'POST',
          headers: {
            Cookie: ownerCookie,
            Origin: APP_ORIGIN,
            'Content-Type': 'image/png',
            'X-File-Name': 'retry.png',
            'Idempotency-Key': rollbackKey,
          },
          body: PNG_BYTES,
        }),
        fx.app.request(`/v1/oltp/notes/${fx.noteFileId}/attachments`, {
          method: 'POST',
          headers: {
            'X-Oltp-Tenant-Id': fx.tenantId,
            'X-Oltp-User-Id': fx.ownerId,
            'Content-Type': 'image/png',
            'X-File-Name': 'retry.png',
            'Idempotency-Key': rollbackKey,
          },
          body: PNG_BYTES,
        }),
      ]);
      expect([a1.status, a2.status].sort((a, b) => a - b)).toEqual([200, 201]);
      expect(fx.getPutObjectCalls()).toBe(1);
      const createdAtt = a1.status === 201 ? a1 : a2;
      const replayedAtt = a1.status === 200 ? a1 : a2;
      expect(replayedAtt.headers.get('idempotency-replayed')).toBe('true');
      const createdAttBody = (await createdAtt.json()) as { id: string };
      const replayedAttBody = (await replayedAtt.json()) as { id: string; replayed: boolean };
      expect(replayedAttBody.replayed).toBe(true);
      expect(replayedAttBody.id).toBe(createdAttBody.id);

      const attCounts = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => ({
        atts: await tx.selectFrom('note_attachments').select('id').where('tenant_id', '=', fx.tenantId).execute(),
        audits: await tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', fx.tenantId)
          .where('action', '=', 'note.attachment_upload')
          .execute(),
      }));
      expect(attCounts.atts).toHaveLength(1);
      expect(attCounts.audits).toHaveLength(1);

      // Different bytes with same key -> 409 IDEMPOTENCY_CONFLICT
      const conflictBytes = await fx.app.request(`/v1/oltp/notes/${fx.noteFileId}/attachments`, {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': fx.tenantId,
          'X-Oltp-User-Id': fx.ownerId,
          'Content-Type': 'image/png',
          'X-File-Name': 'retry.png',
          'Idempotency-Key': rollbackKey,
        },
        body: PNG_BYTES_ALT,
      });
      expect(conflictBytes.status).toBe(409);

      // Soft-deleted attachment replay -> 404 ATTACHMENT_NOT_FOUND
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .updateTable('note_attachments')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', createdAttBody.id)
          .execute()
      );
      const deletedReplay = await fx.app.request(`/v1/oltp/notes/${fx.noteFileId}/attachments`, {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': fx.tenantId,
          'X-Oltp-User-Id': fx.ownerId,
          'Content-Type': 'image/png',
          'X-File-Name': 'retry.png',
          'Idempotency-Key': rollbackKey,
        },
        body: PNG_BYTES,
      });
      expect(deletedReplay.status).toBe(404);
      expect(((await deletedReplay.json()) as { code: string }).code).toBe('ATTACHMENT_NOT_FOUND');
    });

    it('enforces idempotency on /api and /v1/oltp API token creation without storing plaintext secret or hash', async () => {
      const fx = await createFixture();
      const adminCookie = await fx.loginCookie(fx.adminId);
      const viewerCookie = await fx.loginCookie(fx.viewerId);
      const key = `apitok-${crypto.randomUUID()}`;
      const payload = {
        name: 'Idem Token',
        purpose: 'testing replay',
        scopes: ['files:metadata:read'],
        folderIds: [fx.folderId],
        includeSubfolders: false,
        expiresInDays: 7,
      };

      // Authz-first beats missing key
      const unauthRes = await fx.app.request(`${APP_ORIGIN}/api/api-tokens`, {
        method: 'POST',
        headers: fx.webHeaders(viewerCookie),
        body: JSON.stringify({ ...payload, scopes: ['files:create'] }),
      });
      expect(unauthRes.status).toBe(403);

      // Missing key -> 400 IDEMPOTENCY_KEY_REQUIRED
      const missingRes = await fx.app.request('/v1/oltp/api-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId),
        body: JSON.stringify(payload),
      });
      expect(missingRes.status).toBe(400);
      expect(((await missingRes.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');

      // Header/body conflict -> 400
      const conflictKeyRes = await fx.app.request(`${APP_ORIGIN}/api/api-tokens`, {
        method: 'POST',
        headers: fx.webHeaders(adminCookie, { 'Idempotency-Key': 'tok-hdr' }),
        body: JSON.stringify({ ...payload, idempotencyKey: 'tok-body' }),
      });
      expect(conflictKeyRes.status).toBe(400);

      // Concurrent creation across /api and /v1/oltp
      const [t1, t2] = await Promise.all([
        fx.app.request(`${APP_ORIGIN}/api/api-tokens`, {
          method: 'POST',
          headers: fx.webHeaders(adminCookie, { 'Idempotency-Key': key }),
          body: JSON.stringify(payload),
        }),
        fx.app.request('/v1/oltp/api-tokens', {
          method: 'POST',
          headers: fx.oltpHeaders(fx.adminId),
          body: JSON.stringify({ ...payload, idempotencyKey: key }),
        }),
      ]);
      expect([t1.status, t2.status].sort((a, b) => a - b)).toEqual([200, 201]);
      const createdRes = t1.status === 201 ? t1 : t2;
      const replayedRes = t1.status === 200 ? t1 : t2;
      expect(replayedRes.headers.get('idempotency-replayed')).toBe('true');

      const createdBody = (await createdRes.json()) as { token: string; apiToken: { id: string } };
      const replayedBody = (await replayedRes.json()) as {
        token: null;
        apiToken: { id: string };
        replayed: boolean;
        currentState: string;
      };
      expect(createdBody.token.startsWith('fls_')).toBe(true);
      expect(replayedBody.token).toBeNull();
      expect(replayedBody.replayed).toBe(true);
      expect(replayedBody.currentState).toBe('active');
      expect(replayedBody.apiToken.id).toBe(createdBody.apiToken.id);

      // Direct DB check: operation_idempotency must NOT store plaintext secret or hash
      const stored = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
        const row = await tx
          .selectFrom('operation_idempotency')
          .select(['result_json', 'action'])
          .where('tenant_id', '=', fx.tenantId)
          .where('idempotency_key', '=', key)
          .executeTakeFirstOrThrow();
        const tokens = await tx.selectFrom('api_tokens').select(['id', 'token_hash']).where('tenant_id', '=', fx.tenantId).execute();
        const audits = await tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', fx.tenantId)
          .where('action', '=', 'api_token.created')
          .execute();
        return { row, tokens, audits };
      });
      expect(stored.tokens).toHaveLength(1);
      expect(stored.audits).toHaveLength(1);
      const serialized = JSON.stringify(stored.row.result_json);
      expect(serialized).not.toContain('fls_');
      expect(serialized).not.toContain(createdBody.token);
      expect(serialized).not.toContain(stored.tokens[0]!.token_hash);
      expect(serialized.toLowerCase()).not.toContain('tokenhash');
      expect(serialized.toLowerCase()).not.toContain('token_hash');

      // Mismatch payload & cross-actor -> 409
      expect(
        (
          await fx.app.request('/v1/oltp/api-tokens', {
            method: 'POST',
            headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
            body: JSON.stringify({ ...payload, name: 'Other Token' }),
          })
        ).status
      ).toBe(409);
      expect(
        (
          await fx.app.request('/v1/oltp/api-tokens', {
            method: 'POST',
            headers: fx.oltpHeaders(fx.admin2Id, { 'Idempotency-Key': key }),
            body: JSON.stringify(payload),
          })
        ).status
      ).toBe(409);

      // Revoked replay -> currentState: 'revoked', token: null
      expect(
        (
          await fx.app.request(`/v1/oltp/api-tokens/${createdBody.apiToken.id}`, {
            method: 'DELETE',
            headers: fx.oltpHeaders(fx.adminId),
          })
        ).status
      ).toBe(200);
      const revokedReplay = await fx.app.request('/v1/oltp/api-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
        body: JSON.stringify(payload),
      });
      expect(revokedReplay.status).toBe(200);
      expect(await revokedReplay.json()).toMatchObject({
        token: null,
        replayed: true,
        currentState: 'revoked',
      });

      // Deleted replay -> currentState: 'deleted', apiToken: null, token: null
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .deleteFrom('api_tokens')
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', createdBody.apiToken.id)
          .execute()
      );
      const deletedReplay = await fx.app.request('/v1/oltp/api-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
        body: JSON.stringify(payload),
      });
      expect(deletedReplay.status).toBe(200);
      expect(await deletedReplay.json()).toMatchObject({
        token: null,
        apiToken: null,
        replayed: true,
        currentState: 'deleted',
      });
    });

    it('enforces idempotency on /api/admin and /v1/oltp/admin SCIM token creation without storing plaintext secret or hash', async () => {
      const fx = await createFixture();
      const adminCookie = await fx.loginCookie(fx.adminId);
      const admin2Cookie = await fx.loginCookie(fx.admin2Id);
      const viewerCookie = await fx.loginCookie(fx.viewerId);
      const key = `scimtok-${crypto.randomUUID()}`;
      const payload = {
        name: 'Okta SCIM',
        idpIssuer: 'https://idp.example.test',
      };

      // Authz-first beats missing key
      const unauthRes = await fx.app.request(`${APP_ORIGIN}/api/admin/scim-tokens`, {
        method: 'POST',
        headers: fx.webHeaders(viewerCookie),
        body: JSON.stringify(payload),
      });
      expect(unauthRes.status).toBe(403);

      // Missing key -> 400 IDEMPOTENCY_KEY_REQUIRED
      const missingRes = await fx.app.request('/v1/oltp/admin/scim-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId),
        body: JSON.stringify(payload),
      });
      expect(missingRes.status).toBe(400);
      expect(((await missingRes.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');

      // Header/body conflict -> 400
      const conflictKeyRes = await fx.app.request(`${APP_ORIGIN}/api/admin/scim-tokens`, {
        method: 'POST',
        headers: fx.webHeaders(adminCookie, { 'Idempotency-Key': 'scim-hdr' }),
        body: JSON.stringify({ ...payload, idempotencyKey: 'scim-body' }),
      });
      expect(conflictKeyRes.status).toBe(400);

      // Concurrent creation across /api/admin and /v1/oltp/admin
      const [s1, s2] = await Promise.all([
        fx.app.request(`${APP_ORIGIN}/api/admin/scim-tokens`, {
          method: 'POST',
          headers: fx.webHeaders(adminCookie, { 'Idempotency-Key': key }),
          body: JSON.stringify(payload),
        }),
        fx.app.request('/v1/oltp/admin/scim-tokens', {
          method: 'POST',
          headers: fx.oltpHeaders(fx.adminId),
          body: JSON.stringify({ ...payload, idempotencyKey: key }),
        }),
      ]);
      expect([s1.status, s2.status].sort((a, b) => a - b)).toEqual([200, 201]);
      const createdRes = s1.status === 201 ? s1 : s2;
      const replayedRes = s1.status === 200 ? s1 : s2;
      expect(replayedRes.headers.get('idempotency-replayed')).toBe('true');

      const createdBody = (await createdRes.json()) as { token: string; scimToken: { id: string } };
      const replayedBody = (await replayedRes.json()) as {
        token: null;
        scimToken: { id: string };
        replayed: boolean;
        currentState: string;
      };
      expect(createdBody.token.startsWith('scim_')).toBe(true);
      expect(replayedBody.token).toBeNull();
      expect(replayedBody.replayed).toBe(true);
      expect(replayedBody.currentState).toBe('active');
      expect(replayedBody.scimToken.id).toBe(createdBody.scimToken.id);

      // Direct DB check: operation_idempotency must NOT store plaintext secret or hash
      const stored = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
        const row = await tx
          .selectFrom('operation_idempotency')
          .select(['result_json', 'action'])
          .where('tenant_id', '=', fx.tenantId)
          .where('idempotency_key', '=', key)
          .executeTakeFirstOrThrow();
        const tokens = await tx.selectFrom('scim_tokens').select(['id', 'token_hash']).where('tenant_id', '=', fx.tenantId).execute();
        const audits = await tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', fx.tenantId)
          .where('action', '=', 'scim.token_created')
          .execute();
        return { row, tokens, audits };
      });
      expect(stored.tokens).toHaveLength(1);
      expect(stored.audits).toHaveLength(1);
      const serialized = JSON.stringify(stored.row.result_json);
      expect(serialized).not.toContain('scim_');
      expect(serialized).not.toContain(createdBody.token);
      expect(serialized).not.toContain(stored.tokens[0]!.token_hash);
      expect(serialized.toLowerCase()).not.toContain('tokenhash');
      expect(serialized.toLowerCase()).not.toContain('token_hash');

      // Mismatch payload & cross-actor -> 409
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/admin/scim-tokens`, {
            method: 'POST',
            headers: fx.webHeaders(adminCookie, { 'Idempotency-Key': key }),
            body: JSON.stringify({ ...payload, name: 'Different SCIM' }),
          })
        ).status
      ).toBe(409);
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/admin/scim-tokens`, {
            method: 'POST',
            headers: fx.webHeaders(admin2Cookie, { 'Idempotency-Key': key }),
            body: JSON.stringify(payload),
          })
        ).status
      ).toBe(409);

      // Revoked replay -> currentState: 'revoked', token: null
      expect(
        (
          await fx.app.request(`/v1/oltp/admin/scim-tokens/${createdBody.scimToken.id}`, {
            method: 'DELETE',
            headers: fx.oltpHeaders(fx.adminId),
          })
        ).status
      ).toBe(200);
      const revokedReplay = await fx.app.request('/v1/oltp/admin/scim-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
        body: JSON.stringify(payload),
      });
      expect(revokedReplay.status).toBe(200);
      expect(await revokedReplay.json()).toMatchObject({
        token: null,
        replayed: true,
        currentState: 'revoked',
      });

      // Deleted replay -> currentState: 'deleted', scimToken: null, token: null
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .deleteFrom('scim_tokens')
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', createdBody.scimToken.id)
          .execute()
      );
      const deletedReplay = await fx.app.request('/v1/oltp/admin/scim-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
        body: JSON.stringify(payload),
      });
      expect(deletedReplay.status).toBe(200);
      expect(await deletedReplay.json()).toMatchObject({
        token: null,
        scimToken: null,
        replayed: true,
        currentState: 'deleted',
      });
    });

    it('Codex R1 P1-1: preserves committed attachment object on ambiguous COMMIT failure and cleans up partial putObject failures', async () => {
      const fx = await createFixture();
      const keyCommitLost = `att-commit-lost-${crypto.randomUUID()}`;
      const objects = new Map<string, { bytes: Uint8Array; mimeType: string }>();
      let deleteCalls = 0;
      const store = {
        async putObject(objectKey: string, bytes: Uint8Array, mimeType: string) {
          objects.set(objectKey, { bytes: new Uint8Array(bytes), mimeType });
        },
        async getObject(objectKey: string) {
          return objects.get(objectKey) ?? null;
        },
        async deleteObject(objectKey: string) {
          deleteCalls += 1;
          objects.delete(objectKey);
        },
      };

      // Simulate COMMIT succeeding in PostgreSQL followed by lost response on client side
      let failNextExecute = true;
      const ambiguousDb = new Proxy(dbHandle.db, {
        get(target, prop, receiver) {
          if (prop === 'transaction') {
            return () => ({
              execute: async (fn: (tx: unknown) => Promise<unknown>) => {
                const realResult = await target.transaction().execute(fn as never);
                if (failNextExecute && objects.size > 0) {
                  failNextExecute = false;
                  throw new Error('simulated COMMIT response loss');
                }
                return realResult;
              },
            });
          }
          return Reflect.get(target, prop, receiver);
        },
      });

      const user = {
        id: fx.ownerId,
        tenantId: fx.tenantId,
        email: 'owner@idem2.test',
        status: 'active' as const,
      };
      await expect(
        uploadNoteAttachmentWithStore(ambiguousDb, store, user, {
          fileId: fx.noteFileId,
          fileName: 'commit-lost.png',
          declaredMimeType: 'image/png',
          bytes: PNG_BYTES,
          idempotencyKey: keyCommitLost,
          requireIdempotencyKey: true,
        })
      ).rejects.toThrow('simulated COMMIT response loss');

      // Row exists in DB -> committed object MUST NOT be deleted
      expect(deleteCalls).toBe(0);
      expect(objects.size).toBe(1);

      // Replaying with the same key returns existing row with intact object
      const replayed = await uploadNoteAttachmentWithStore(dbHandle.db, store, user, {
        fileId: fx.noteFileId,
        fileName: 'commit-lost.png',
        declaredMimeType: 'image/png',
        bytes: PNG_BYTES,
        idempotencyKey: keyCommitLost,
        requireIdempotencyKey: true,
      });
      expect('denied' in replayed).toBe(false);
      if (!('denied' in replayed)) {
        expect(replayed.replayed).toBe(true);
        expect(objects.has(replayed.objectKey)).toBe(true);
      }

      // Partial putObject failure (bytes written, then error thrown) -> MUST clean up orphan
      const keyPartial = `att-partial-${crypto.randomUUID()}`;
      const partialObjects = new Map<string, { bytes: Uint8Array; mimeType: string }>();
      let partialDeletes = 0;
      const partialStore = {
        async putObject(objectKey: string, bytes: Uint8Array, mimeType: string) {
          partialObjects.set(objectKey, { bytes: new Uint8Array(bytes), mimeType });
          throw new Error('simulated .meta.json failure');
        },
        async deleteObject(objectKey: string) {
          partialDeletes += 1;
          partialObjects.delete(objectKey);
        },
      };
      await expect(
        uploadNoteAttachmentWithStore(dbHandle.db, partialStore, user, {
          fileId: fx.noteFileId,
          fileName: 'partial.png',
          declaredMimeType: 'image/png',
          bytes: PNG_BYTES,
          idempotencyKey: keyPartial,
          requireIdempotencyKey: true,
        })
      ).rejects.toThrow('simulated .meta.json failure');
      expect(partialDeletes).toBe(1);
      expect(partialObjects.size).toBe(0);

      // FsNoteAttachmentStore cleans up main file if .meta.json write fails
      const attTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-note-fs-'));
      try {
        const fsStore = createFsNoteAttachmentStore(attTmpDir);
        const badKey = `tenants/${fx.tenantId}/note-attachments/${fx.noteFileId}/bad-meta.png`;
        const metaBlockingDir = path.join(attTmpDir, `${badKey}.meta.json`);
        fs.mkdirSync(metaBlockingDir, { recursive: true });
        await expect(fsStore.putObject(badKey, PNG_BYTES, 'image/png')).rejects.toThrow();
        expect(fs.existsSync(path.join(attTmpDir, badKey))).toBe(false);
      } finally {
        fs.rmSync(attTmpDir, { recursive: true, force: true });
      }

      // Codex R2 P1-01 (a): Verification tx MUST serialize on lockIdempotencyKey so an in-flight
      // COMMIT is NOT mistaken for rollback.
      {
        const waitForBlockedOnHolder = async (pid: number) => {
          const deadline = Date.now() + 5_000;
          while (Date.now() < deadline) {
            const check = await adminPool.query<{ pid: number }>(
              `SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`,
              [pid]
            );
            if (check.rows.length > 0) return;
            await new Promise((r) => setTimeout(r, 15));
          }
          throw new Error(`Timed out waiting for verification tx blocked on PID ${pid}`);
        };

        const inflightStore = {
          objects: new Map<string, { bytes: Uint8Array; mimeType: string }>(),
          deletes: 0,
          async putObject(objectKey: string, bytes: Uint8Array, mimeType: string) {
            this.objects.set(objectKey, { bytes: new Uint8Array(bytes), mimeType });
          },
          async deleteObject(objectKey: string) {
            this.deletes += 1;
            this.objects.delete(objectKey);
          },
        };

        const realKey = `att-inflight-seq-${crypto.randomUUID()}`;
        let firstCall = true;
        let secondHolderDone: Promise<void> = Promise.resolve();
        const raceDb = new Proxy(dbHandle.db, {
          get(target, prop, receiver) {
            if (prop === 'transaction') {
              return () => ({
                execute: async (fn: (tx: unknown) => Promise<unknown>) => {
                  const res = await target.transaction().execute(fn as never);
                  if (firstCall && inflightStore.objects.size > 0) {
                    firstCall = false;
                    // Acquire the same idempotency lock in another tx BEFORE verification runs
                    // to prove verification blocks on lockIdempotencyKey before checking persistence.
                    let lockAcquired!: () => void;
                    const acquired = new Promise<void>((resolve) => {
                      lockAcquired = resolve;
                    });
                    let letGo!: () => void;
                    const go = new Promise<void>((resolve) => {
                      letGo = resolve;
                    });
                    let pid2 = 0;
                    secondHolderDone = withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
                      pid2 = (
                        await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
                      ).rows[0]!.pid;
                      await lockIdempotencyKey(tx, fx.tenantId, realKey);
                      lockAcquired();
                      await go;
                    });
                    await acquired;
                    setTimeout(() => {
                      void waitForBlockedOnHolder(pid2).then(() => letGo());
                    }, 0);
                    throw new Error('simulated ambiguous COMMIT with lock contention');
                  }
                  return res;
                },
              });
            }
            return Reflect.get(target, prop, receiver);
          },
        });
        await expect(
          uploadNoteAttachmentWithStore(raceDb, inflightStore, user, {
            fileId: fx.noteFileId,
            fileName: 'inflight.png',
            declaredMimeType: 'image/png',
            bytes: PNG_BYTES,
            idempotencyKey: realKey,
            requireIdempotencyKey: true,
          })
        ).rejects.toThrow('simulated ambiguous COMMIT with lock contention');
        await secondHolderDone;
        expect(inflightStore.deletes).toBe(0);
        expect(inflightStore.objects.size).toBe(1);
      }

      // Codex R2 P1-01 (b): Verification query failure / lock timeout -> MUST preserve object
      {
        const timeoutKey = `att-verify-fail-${crypto.randomUUID()}`;
        const timeoutObjects = new Map<string, { bytes: Uint8Array; mimeType: string }>();
        let timeoutDeletes = 0;
        const timeoutStore = {
          async putObject(objectKey: string, bytes: Uint8Array, mimeType: string) {
            timeoutObjects.set(objectKey, { bytes: new Uint8Array(bytes), mimeType });
          },
          async deleteObject(objectKey: string) {
            timeoutDeletes += 1;
            timeoutObjects.delete(objectKey);
          },
        };
        let txCallCount = 0;
        const failingVerifyDb = new Proxy(dbHandle.db, {
          get(target, prop, receiver) {
            if (prop === 'transaction') {
              return () => ({
                execute: async (fn: (tx: unknown) => Promise<unknown>) => {
                  txCallCount += 1;
                  if (timeoutObjects.size === 0) {
                    return target.transaction().execute(fn as never);
                  }
                  if (txCallCount === 3) {
                    throw new Error('simulated lock_timeout / DB unreachable');
                  }
                  await target.transaction().execute(fn as never);
                  throw new Error('simulated ambiguous COMMIT before verify failure');
                },
              });
            }
            return Reflect.get(target, prop, receiver);
          },
        });
        await expect(
          uploadNoteAttachmentWithStore(failingVerifyDb, timeoutStore, user, {
            fileId: fx.noteFileId,
            fileName: 'verify-fail.png',
            declaredMimeType: 'image/png',
            bytes: PNG_BYTES,
            idempotencyKey: timeoutKey,
            requireIdempotencyKey: true,
          })
        ).rejects.toThrow('simulated ambiguous COMMIT before verify failure');
        expect(txCallCount).toBe(3);
        expect(timeoutDeletes).toBe(0);
        expect(timeoutObjects.size).toBe(1);
      }
    });

    it('Codex R1 P1-2: re-validates actor role/status after lock wait across legal hold, retention, SCIM, and API tokens', async () => {
      const waitForBlockedOnPid = async (holderPid: number) => {
        const deadline = Date.now() + 5_000;
        while (Date.now() < deadline) {
          const check = await adminPool.query<{ pid: number }>(
            `SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`,
            [holderPid]
          );
          if (check.rows.length > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for query blocked on PID ${holderPid}`);
      };

      // 1. Legal Hold: demote admin while request waits on oltp_idempotency lock -> 403
      {
        const fx = await createFixture();
        const key = `lh-race-${crypto.randomUUID()}`;
        let resPromise!: Promise<Response>;
        await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
          const holderPid = (
            await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
          ).rows[0]!.pid;
          await lockIdempotencyKey(tx, fx.tenantId, key);
          resPromise = Promise.resolve(
            fx.app.request('/v1/oltp/governance/legal-holds', {
              method: 'POST',
              headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
              body: JSON.stringify({
                name: 'Blocked Hold',
                targetType: 'folder',
                targetId: fx.folderId,
              }),
            })
          );
          await waitForBlockedOnPid(holderPid);
          await tx
            .updateTable('users')
            .set({ role: 'member' })
            .where('tenant_id', '=', fx.tenantId)
            .where('id', '=', fx.adminId)
            .execute();
        });
        const res = await resPromise;
        expect(res.status).toBe(403);
        const rows = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
          tx.selectFrom('legal_holds').select('id').where('tenant_id', '=', fx.tenantId).execute()
        );
        expect(rows).toHaveLength(0);
      }

      // 2. Retention Policy: suspend admin while request waits on oltp_idempotency lock -> 403
      {
        const fx = await createFixture();
        const key = `rp-race-${crypto.randomUUID()}`;
        let resPromise!: Promise<Response>;
        await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
          const holderPid = (
            await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
          ).rows[0]!.pid;
          await lockIdempotencyKey(tx, fx.tenantId, key);
          resPromise = Promise.resolve(
            fx.app.request('/v1/oltp/governance/retention-policies', {
              method: 'POST',
              headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
              body: JSON.stringify({
                name: 'Blocked Policy',
                targetType: 'folder',
                targetValue: fx.folderId,
                retentionDays: 30,
              }),
            })
          );
          await waitForBlockedOnPid(holderPid);
          await tx
            .updateTable('users')
            .set({ status: 'suspended' })
            .where('tenant_id', '=', fx.tenantId)
            .where('id', '=', fx.adminId)
            .execute();
        });
        const res = await resPromise;
        expect(res.status).toBe(403);
        const rows = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
          tx.selectFrom('retention_policies').select('id').where('tenant_id', '=', fx.tenantId).execute()
        );
        expect(rows).toHaveLength(0);
      }

      // 3. SCIM Token: demote admin while request waits on users FOR SHARE -> 403
      {
        const fx = await createFixture();
        const key = `scim-race-${crypto.randomUUID()}`;
        let resPromise!: Promise<Response>;
        await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
          const holderPid = (
            await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
          ).rows[0]!.pid;
          await tx
            .selectFrom('users')
            .select('id')
            .where('tenant_id', '=', fx.tenantId)
            .where('id', '=', fx.adminId)
            .forNoKeyUpdate()
            .executeTakeFirstOrThrow();
          resPromise = Promise.resolve(
            fx.app.request('/v1/oltp/admin/scim-tokens', {
              method: 'POST',
              headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
              body: JSON.stringify({ name: 'Blocked SCIM', idpIssuer: 'https://idp.example.test' }),
            })
          );
          await waitForBlockedOnPid(holderPid);
          await tx
            .updateTable('users')
            .set({ role: 'member' })
            .where('tenant_id', '=', fx.tenantId)
            .where('id', '=', fx.adminId)
            .execute();
        });
        const res = await resPromise;
        expect(res.status).toBe(403);
        const rows = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
          tx.selectFrom('scim_tokens').select('id').where('tenant_id', '=', fx.tenantId).execute()
        );
        expect(rows).toHaveLength(0);
      }

      // 4. API Token: suspend user while request waits on users FOR SHARE -> 401
      {
        const fx = await createFixture();
        const key = `apitok-race-${crypto.randomUUID()}`;
        let resPromise!: Promise<Response>;
        await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
          const holderPid = (
            await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
          ).rows[0]!.pid;
          await tx
            .selectFrom('users')
            .select('id')
            .where('tenant_id', '=', fx.tenantId)
            .where('id', '=', fx.adminId)
            .forNoKeyUpdate()
            .executeTakeFirstOrThrow();
          resPromise = Promise.resolve(
            fx.app.request('/v1/oltp/api-tokens', {
              method: 'POST',
              headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': key }),
              body: JSON.stringify({
                name: 'Blocked Token',
                purpose: 'race',
                scopes: ['files:metadata:read'],
                folderIds: [fx.folderId],
                includeSubfolders: false,
                expiresInDays: 7,
              }),
            })
          );
          await waitForBlockedOnPid(holderPid);
          await tx
            .updateTable('users')
            .set({ status: 'suspended' })
            .where('tenant_id', '=', fx.tenantId)
            .where('id', '=', fx.adminId)
            .execute();
        });
        const res = await resPromise;
        expect(res.status).toBe(401);
        const rows = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
          tx.selectFrom('api_tokens').select('id').where('tenant_id', '=', fx.tenantId).execute()
        );
        expect(rows).toHaveLength(0);
      }

      // 5. Codex R2 P1-02 — Notes attachment: suspend owner while request waits on oltp_idempotency -> 403
      {
        const fx = await createFixture();
        const key = `att-race-${crypto.randomUUID()}`;
        let resPromise!: Promise<Response>;
        await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
          const holderPid = (
            await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
          ).rows[0]!.pid;
          await lockIdempotencyKey(tx, fx.tenantId, key);
          resPromise = Promise.resolve(
            fx.app.request(`/v1/oltp/notes/${fx.noteFileId}/attachments`, {
              method: 'POST',
              headers: {
                'X-Oltp-Tenant-Id': fx.tenantId,
                'X-Oltp-User-Id': fx.ownerId,
                'Content-Type': 'image/png',
                'X-File-Name': 'suspended.png',
                'Idempotency-Key': key,
              },
              body: PNG_BYTES,
            })
          );
          await waitForBlockedOnPid(holderPid);
          await tx
            .updateTable('users')
            .set({ status: 'suspended' })
            .where('tenant_id', '=', fx.tenantId)
            .where('id', '=', fx.ownerId)
            .execute();
        });
        const res = await resPromise;
        expect(res.status).toBe(403);
        expect(fx.getPutObjectCalls()).toBe(0);
        const check = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => ({
          atts: await tx.selectFrom('note_attachments').select('id').where('tenant_id', '=', fx.tenantId).execute(),
          audits: await tx
            .selectFrom('audit_logs')
            .select('id')
            .where('tenant_id', '=', fx.tenantId)
            .where('action', '=', 'note.attachment_upload')
            .execute(),
        }));
        expect(check.atts).toHaveLength(0);
        expect(check.audits).toHaveLength(0);
      }
    });

    it('Codex R1 P2-1: evaluates input syntax and target existence before key-required and conflict checks while preserving deleted-target replay', async () => {
      const fx = await createFixture();
      const admin2Key = `shared-admin2-${crypto.randomUUID()}`;

      // Seed an existing key owned by admin2
      const seedHold = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.admin2Id, { 'Idempotency-Key': admin2Key }),
        body: JSON.stringify({
          name: 'Admin2 Hold',
          targetType: 'folder',
          targetId: fx.folderId,
        }),
      });
      expect(seedHold.status).toBe(201);

      // Legal Hold nonexistent folder: no key / unused key / other actor's key -> ALL 404 TARGET_NOT_FOUND
      const missingFolderPayload = {
        name: 'Ghost Hold',
        targetType: 'folder',
        targetId: crypto.randomUUID(),
      };
      for (const headers of [
        fx.oltpHeaders(fx.adminId),
        fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': `unused-${crypto.randomUUID()}` }),
        fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': admin2Key }),
      ]) {
        const res = await fx.app.request('/v1/oltp/governance/legal-holds', {
          method: 'POST',
          headers,
          body: JSON.stringify(missingFolderPayload),
        });
        expect(res.status).toBe(404);
        expect(((await res.json()) as { code: string }).code).toBe('TARGET_NOT_FOUND');
      }

      // Retention Policy invalid classification: no key / unused key / other actor's key -> ALL 400 INVALID_REQUEST
      const badClassPayload = {
        name: 'Bad Class Policy',
        targetType: 'classification',
        targetValue: 'top_secret_invalid',
        retentionDays: 30,
      };
      for (const headers of [
        fx.oltpHeaders(fx.adminId),
        fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': `unused-${crypto.randomUUID()}` }),
        fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': admin2Key }),
      ]) {
        const res = await fx.app.request('/v1/oltp/governance/retention-policies', {
          method: 'POST',
          headers,
          body: JSON.stringify(badClassPayload),
        });
        expect(res.status).toBe(400);
        expect(((await res.json()) as { code: string }).code).toBe('INVALID_REQUEST');
      }

      // SCIM invalid name/idpIssuer without key -> 400 syntax error (not IDEMPOTENCY_KEY_REQUIRED)
      const badScimName = await fx.app.request('/v1/oltp/admin/scim-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId),
        body: JSON.stringify({ name: '', idpIssuer: 'https://idp.example.test' }),
      });
      expect(badScimName.status).toBe(400);
      expect(((await badScimName.json()) as { code: string }).code).toBe('INVALID_SCIM_TOKEN_NAME');

      const badScimIssuer = await fx.app.request('/v1/oltp/admin/scim-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId),
        body: JSON.stringify({ name: 'Valid Name', idpIssuer: '   ' }),
      });
      expect(badScimIssuer.status).toBe(400);
      expect(((await badScimIssuer.json()) as { code: string }).code).toBe('INVALID_IDP_ISSUER');

      // Exact-match replay STILL returns 200 currentState: 'deleted' even after both hold and target folder are deleted
      const tempFolderId = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: fx.tenantId,
          actorId: fx.ownerId,
          actorEmail: 'owner@idem2.test',
          parentId: null,
          name: 'TempHoldFolder',
          classification: 'internal',
        }).then((r) => r.folderId)
      );
      const delKey = `lh-del-target-${crypto.randomUUID()}`;
      const delPayload = { name: 'Temp Hold', targetType: 'folder', targetId: tempFolderId };
      const createdDel = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': delKey }),
        body: JSON.stringify(delPayload),
      });
      expect(createdDel.status).toBe(201);
      const createdDelId = ((await createdDel.json()) as { legalHold: { id: string } }).legalHold.id;
      await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
        await tx
          .deleteFrom('legal_holds')
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', createdDelId)
          .execute();
        await tx
          .deleteFrom('folder_closures')
          .where('tenant_id', '=', fx.tenantId)
          .where('descendant_id', '=', tempFolderId)
          .execute();
        await tx
          .deleteFrom('folders')
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', tempFolderId)
          .execute();
      });
      const replayDeleted = await fx.app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': delKey }),
        body: JSON.stringify(delPayload),
      });
      expect(replayDeleted.status).toBe(200);
      expect(await replayDeleted.json()).toMatchObject({
        replayed: true,
        currentState: 'deleted',
        legalHold: null,
      });
    });

    it('Codex R1 P2-3 & P3-2: aligns expired API token replay currentState and shares operation_id with audit_logs for API/SCIM tokens', async () => {
      const fx = await createFixture();
      const apiKey = `apitok-exp-${crypto.randomUUID()}`;
      const apiPayload = {
        name: 'Expiring Token',
        purpose: 'traceability',
        scopes: ['files:metadata:read'],
        folderIds: [fx.folderId],
        includeSubfolders: false,
        expiresInDays: 7,
      };
      const apiCreated = await fx.app.request('/v1/oltp/api-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': apiKey }),
        body: JSON.stringify(apiPayload),
      });
      expect(apiCreated.status).toBe(201);
      const apiTokenId = ((await apiCreated.json()) as { apiToken: { id: string } }).apiToken.id;

      // Backdate created_at and expires_at together (satisfies api_tokens_check: expires_at > created_at)
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .updateTable('api_tokens')
          .set({
            created_at: new Date(Date.now() - 120_000),
            expires_at: new Date(Date.now() - 60_000),
          })
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', apiTokenId)
          .execute()
      );
      const apiReplay = await fx.app.request('/v1/oltp/api-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': apiKey }),
        body: JSON.stringify(apiPayload),
      });
      expect(apiReplay.status).toBe(200);
      expect(await apiReplay.json()).toMatchObject({
        token: null,
        replayed: true,
        currentState: 'expired',
        apiToken: { id: apiTokenId, status: 'expired' },
      });

      // Shared operation_id for API token (operation_idempotency + audit_logs + outbox_events)
      const apiTrace = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => ({
        idem: await tx
          .selectFrom('operation_idempotency')
          .select('operation_id')
          .where('tenant_id', '=', fx.tenantId)
          .where('idempotency_key', '=', apiKey)
          .executeTakeFirstOrThrow(),
        audit: await tx
          .selectFrom('audit_logs')
          .select('operation_id')
          .where('tenant_id', '=', fx.tenantId)
          .where('target_id', '=', apiTokenId)
          .where('action', '=', 'api_token.created')
          .executeTakeFirstOrThrow(),
        outbox: await tx
          .selectFrom('outbox_events')
          .select('operation_id')
          .where('tenant_id', '=', fx.tenantId)
          .where('event_type', '=', 'api_token.created')
          .executeTakeFirstOrThrow(),
      }));
      expect(apiTrace.idem.operation_id).toBe(apiTrace.audit.operation_id);
      expect(apiTrace.idem.operation_id).toBe(apiTrace.outbox.operation_id);

      // Shared operation_id for SCIM token (operation_idempotency + audit_logs + outbox_events)
      const scimKey = `scim-trace-${crypto.randomUUID()}`;
      const scimCreated = await fx.app.request('/v1/oltp/admin/scim-tokens', {
        method: 'POST',
        headers: fx.oltpHeaders(fx.adminId, { 'Idempotency-Key': scimKey }),
        body: JSON.stringify({ name: 'Traced SCIM', idpIssuer: 'https://idp.example.test' }),
      });
      expect(scimCreated.status).toBe(201);
      const scimTokenId = ((await scimCreated.json()) as { scimToken: { id: string } }).scimToken.id;
      const scimTrace = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => ({
        idem: await tx
          .selectFrom('operation_idempotency')
          .select('operation_id')
          .where('tenant_id', '=', fx.tenantId)
          .where('idempotency_key', '=', scimKey)
          .executeTakeFirstOrThrow(),
        audit: await tx
          .selectFrom('audit_logs')
          .select('operation_id')
          .where('tenant_id', '=', fx.tenantId)
          .where('target_id', '=', scimTokenId)
          .where('action', '=', 'scim.token_created')
          .executeTakeFirstOrThrow(),
        outbox: await tx
          .selectFrom('outbox_events')
          .select('operation_id')
          .where('tenant_id', '=', fx.tenantId)
          .where('event_type', '=', 'scim.token_created')
          .executeTakeFirstOrThrow(),
      }));
      expect(scimTrace.idem.operation_id).toBe(scimTrace.audit.operation_id);
      expect(scimTrace.idem.operation_id).toBe(scimTrace.outbox.operation_id);
    });
  }
);
