import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { sql } from 'kysely';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  StorageIoInsideTransactionError,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import type { OltpAuthUser } from '../../src/repositories/authorization-repository.js';
import {
  cleanupPrewrittenOrphanObject,
  drainStorageBlobDeletions,
  reservePrewriteBlobDeletionInTx,
  stageAndRegisterCasBlobWithStore,
  verifyPrewriteOrphanAfterAmbiguousCommit,
} from '../../src/repositories/cas-repository.js';
import { createApiToken } from '../../src/repositories/api-token-repository.js';
import { createFolder, OltpDomainError } from '../../src/repositories/folder-repository.js';
import { markUploadOperationFailedInTx } from '../../src/repositories/upload-operation-repository.js';
import {
  createFilesNote,
  uploadNoteAttachmentWithStore,
} from '../../src/repositories/note-repository.js';
import {
  createFsNoteAttachmentStore,
  createFsSyncObjectStore,
  type NoteAttachmentStore,
  type SyncObjectStore,
} from '../../src/repositories/sync-object-store.js';
import {
  cleanupExpiredSyncUploadSessions,
  commitSyncUpload,
  completeWebUploadWithStore,
  downloadSyncChunk,
  handleSyncChunkUploadError,
  handleSyncCommitError,
  initSyncUpload,
  UploadClassificationRejectedError,
  uploadSyncChunk,
  type SyncContentInspector,
} from '../../src/repositories/sync-repository.js';
import { DeliveryIoLimiter } from '../../src/security/delivery-io-limiter.js';

const ADMIN_PG_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ORIGIN = 'http://127.0.0.1:3000';
const API_ORIGIN = 'http://127.0.0.1:4100';
const APP_ROLE = `files_app_txiso_${crypto.randomUUID().slice(0, 6)}`;
const APP_PASSWORD = `pw_${crypto.randomUUID()}`;

function buildRoleUrl(baseUrl: string, user: string, password: string): string {
  const url = new URL(baseUrl);
  url.username = user;
  url.password = password;
  return url.toString();
}

// Minimal valid 1x1 PNG (matches magic bytes check in `detectImageMagicMime`)
const TINY_PNG = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
  'hex'
);

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function createDeferred() {
  let resolve!: () => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function extractCookie(res: Response, name: string): string | null {
  const raw = res.headers.getSetCookie?.() ?? [];
  for (const header of raw) {
    const first = header.split(';')[0] ?? '';
    const eq = first.indexOf('=');
    if (eq > 0 && first.slice(0, eq).trim() === name) {
      return decodeURIComponent(first.slice(eq + 1).trim());
    }
  }
  return null;
}

describe.skipIf(!ADMIN_PG_URL)(
  'C-07a storage I/O outside PostgreSQL transactions (Issue #44 PR 1/2)',
  () => {
    let adminPool: Pool;
    let dbHandle: OltpDbHandle;
    let tmpDir: string;
    let baseSyncStore: SyncObjectStore;
    let baseNoteStore: NoteAttachmentStore;

    let tenantId: string;
    let adminId: string;
    let editorId: string;
    let peerId: string;
    let rootFolderId: string;
    let adminUser: OltpAuthUser;
    let editorUser: OltpAuthUser;

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_PG_URL });
      await runOltpMigrations(adminPool, { installPgBoss: true });
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });

      dbHandle = createOltpDb(buildRoleUrl(ADMIN_PG_URL!, APP_ROLE, APP_PASSWORD), { max: 12 });
      tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'files-tx-iso-'));
      baseSyncStore = createFsSyncObjectStore(path.join(tmpDir, 'sync'));
      baseNoteStore = createFsNoteAttachmentStore(path.join(tmpDir, 'notes'));

      const suffix = crypto.randomUUID().slice(0, 8);
      tenantId = `tenant-txiso-${suffix}`;
      adminId = `user-txiso-admin-${suffix}`;
      editorId = `user-txiso-editor-${suffix}`;
      peerId = `user-txiso-peer-${suffix}`;

      await adminPool.query(
        `INSERT INTO tenants (id, slug, name, authz_epoch) VALUES ($1, $2, $3, 1)`,
        [tenantId, `txiso-${suffix}`, `TxIso ${suffix}`]
      );
      await adminPool.query(
        `INSERT INTO tenant_policies (tenant_id, external_share_expiry_mode) VALUES ($1, 'optional')`,
        [tenantId]
      );
      await adminPool.query(
        `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
         VALUES ($1, $4, $5, 'Admin', 'sys_admin', 'member', 'active'),
                ($2, $4, $6, 'Editor', 'member', 'member', 'active'),
                ($3, $4, $7, 'Peer', 'member', 'member', 'active')`,
        [
          adminId,
          editorId,
          peerId,
          tenantId,
          `admin-${suffix}@example.test`,
          `editor-${suffix}@example.test`,
          `peer-${suffix}@example.test`,
        ]
      );

      adminUser = {
        id: adminId,
        tenantId,
        email: `admin-${suffix}@example.test`,
        role: 'sys_admin',
        userType: 'member',
        status: 'active',
      };
      editorUser = {
        id: editorId,
        tenantId,
        email: `editor-${suffix}@example.test`,
        role: 'member',
        userType: 'member',
        status: 'active',
      };

      const folder = await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        const f = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: null,
          name: `txiso-root-${suffix}`,
          classification: 'internal',
        });
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: f.folderId,
            grantee_type: 'user',
            grantee_id: editorId,
            role: 'editor',
            granted_by: adminId,
          })
          .execute();
        return f;
      });
      rootFolderId = folder.folderId;
    });

    afterAll(async () => {
      await dbHandle?.close();
      await adminPool?.end();
      if (tmpDir) {
        await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
      }
    });

    async function countIdleInTransaction(): Promise<number> {
      const res = await adminPool.query<{ cnt: number }>(
        `SELECT count(*)::int AS cnt
           FROM pg_stat_activity
          WHERE datname = current_database()
            AND usename = $1
            AND state = 'idle in transaction'`,
        [APP_ROLE]
      );
      return res.rows[0]?.cnt ?? 0;
    }

    function createSpyStores(onCall: (label: string, key?: string) => Promise<void> | void) {
      const writtenSyncKeys: string[] = [];
      const deletedSyncKeys: string[] = [];
      const writtenNoteKeys: string[] = [];
      const deletedNoteKeys: string[] = [];
      let failDelete = false;

      const syncStore: SyncObjectStore = {
        async putChunk(sessionKey, chunkIndex, bytes) {
          await onCall('sync.putChunk', sessionKey);
          return baseSyncStore.putChunk(sessionKey, chunkIndex, bytes);
        },
        async getChunk(chunkKey) {
          await onCall('sync.getChunk', chunkKey);
          return baseSyncStore.getChunk(chunkKey);
        },
        async deleteSessionChunks(sessionKey) {
          await onCall('sync.deleteSessionChunks', sessionKey);
          return baseSyncStore.deleteSessionChunks(sessionKey);
        },
        async putObject(objectKey, bytes) {
          writtenSyncKeys.push(objectKey);
          await onCall('sync.putObject', objectKey);
          return baseSyncStore.putObject(objectKey, bytes);
        },
        async deleteObject(objectKey) {
          await onCall('sync.deleteObject', objectKey);
          if (failDelete) throw new Error('simulated delete failure');
          deletedSyncKeys.push(objectKey);
          return baseSyncStore.deleteObject(objectKey);
        },
        async getObjectSlice(objectKey, offset, length, options) {
          return baseSyncStore.getObjectSlice(objectKey, offset, length, options);
        },
      };

      const noteStore: NoteAttachmentStore = {
        async putObject(objectKey, bytes, mimeType) {
          writtenNoteKeys.push(objectKey);
          await onCall('note.putObject', objectKey);
          return baseNoteStore.putObject(objectKey, bytes, mimeType);
        },
        async getObject(objectKey) {
          await onCall('note.getObject', objectKey);
          return baseNoteStore.getObject(objectKey);
        },
        async deleteObject(objectKey) {
          await onCall('note.deleteObject', objectKey);
          if (failDelete) throw new Error('simulated note delete failure');
          deletedNoteKeys.push(objectKey);
          return baseNoteStore.deleteObject!(objectKey);
        },
      };

      return {
        syncStore,
        noteStore,
        writtenSyncKeys,
        deletedSyncKeys,
        writtenNoteKeys,
        deletedNoteKeys,
        setFailDelete: (v: boolean) => {
          failDelete = v;
        },
      };
    }

    async function makeAuthedApp(syncStore: SyncObjectStore, noteStore: NoteAttachmentStore) {
      const app = createOltpApp({
        db: dbHandle.db,
        syncObjectStore: syncStore,
        noteAttachmentStore: noteStore,
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        oidc: {
          appOrigin: APP_ORIGIN,
          stateCookieKey: crypto.randomBytes(32).toString('base64'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
      });
      const loginAdmin = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: adminId }),
      });
      const adminCookie = `files_session_local=${encodeURIComponent(extractCookie(loginAdmin, 'files_session_local')!)}`;
      const loginEditor = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: editorId }),
      });
      const editorCookie = `files_session_local=${encodeURIComponent(extractCookie(loginEditor, 'files_session_local')!)}`;
      return { app, adminCookie, editorCookie };
    }

    it('rejects guarded object-store calls executed inside withTenantTransaction', async () => {
      await expect(
        withTenantTransaction(dbHandle.db, tenantId, async () => {
          await baseSyncStore.putObject('tenants/x/forbidden', Buffer.from('x'));
        })
      ).rejects.toBeInstanceOf(StorageIoInsideTransactionError);

      await expect(
        withTenantTransaction(dbHandle.db, tenantId, async () => {
          await baseSyncStore.putChunk('x/s', 0, Buffer.from('x'));
        })
      ).rejects.toBeInstanceOf(StorageIoInsideTransactionError);

      await expect(
        withTenantTransaction(dbHandle.db, tenantId, async () => {
          await baseNoteStore.putObject('tenants/x/note-forbidden', TINY_PNG, 'image/png');
        })
      ).rejects.toBeInstanceOf(StorageIoInsideTransactionError);
    });

    it('observes zero idle-in-transaction DB sessions during all upload, note, and GC storage calls', async () => {
      const observations: Array<{ label: string; idleCount: number }> = [];
      const spy = createSpyStores(async (label) => {
        observations.push({ label, idleCount: await countIdleInTransaction() });
      });
      const { app, adminCookie } = await makeAuthedApp(spy.syncStore, spy.noteStore);

      // 1. Web BFF upload-init -> upload-put -> upload-complete
      const webPayload = Buffer.from(`web-iso-${crypto.randomUUID()}`, 'utf8');
      const webInit = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          folderId: rootFolderId,
          fileName: `web-iso-${crypto.randomUUID().slice(0, 6)}.txt`,
          mimeType: 'text/plain',
          sizeBytes: webPayload.byteLength,
        }),
      });
      expect(webInit.status).toBe(200);
      const webInitBody = (await webInit.json()) as {
        fileId: string;
        versionId: string;
        uploadUrl: string;
      };
      const webPut = await app.request(`${API_ORIGIN}${webInitBody.uploadUrl}`, {
        method: 'PUT',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
        body: webPayload,
      });
      expect(webPut.status).toBe(200);
      const webDone = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ fileId: webInitBody.fileId, versionId: webInitBody.versionId }),
      });
      expect(webDone.status).toBe(201);

      // 2. OLTP sync init -> chunk -> commit
      const syncPayload = Buffer.from(`sync-iso-${crypto.randomUUID()}`, 'utf8');
      const syncSha = sha256Hex(syncPayload);
      const syncInit = await app.request(`${API_ORIGIN}/v1/oltp/sync/uploads/init`, {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          folderId: rootFolderId,
          relativePath: `sync-iso-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: syncSha,
          totalSizeBytes: syncPayload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(syncInit.status).toBe(201);
      const syncInitBody = (await syncInit.json()) as { sessionId: string };
      const syncChunk = await app.request(
        `${API_ORIGIN}/v1/oltp/sync/uploads/${syncInitBody.sessionId}/chunks/0`,
        {
          method: 'PUT',
          headers: {
            Cookie: adminCookie,
            Origin: APP_ORIGIN,
            'x-chunk-sha256': syncSha,
          },
          body: syncPayload,
        }
      );
      expect(syncChunk.status).toBe(200);
      const syncCommit = await app.request(
        `${API_ORIGIN}/v1/oltp/sync/uploads/${syncInitBody.sessionId}/commit`,
        {
          method: 'POST',
          headers: { Cookie: adminCookie, Origin: APP_ORIGIN },
        }
      );
      expect(syncCommit.status).toBe(200);

      // 3. Note attachment upload + download (Web BFF & OLTP)
      const note = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFilesNote(tx, adminUser, {
          folderId: rootFolderId,
          name: `txiso-note-${crypto.randomUUID().slice(0, 6)}.nobita.json`,
        })
      );
      if ('denied' in note) throw new Error('unexpected note denial');
      const noteUpWeb = await app.request(`${API_ORIGIN}/api/notes/${note.file.id}/attachments`, {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'image/png',
          'X-File-Name': 'tiny-web.png',
          'Idempotency-Key': `note-web-${crypto.randomUUID()}`,
        },
        body: TINY_PNG,
      });
      expect(noteUpWeb.status).toBe(201);
      const noteAttWeb = (await noteUpWeb.json()) as { id: string };
      const noteDlWeb = await app.request(
        `${API_ORIGIN}/api/notes/${note.file.id}/attachments/${noteAttWeb.id}`,
        { headers: { Cookie: adminCookie } }
      );
      expect(noteDlWeb.status).toBe(200);

      const noteUpOltp = await app.request(
        `${API_ORIGIN}/v1/oltp/notes/${note.file.id}/attachments`,
        {
          method: 'POST',
          headers: {
            Cookie: adminCookie,
            Origin: APP_ORIGIN,
            'Content-Type': 'image/png',
            'X-File-Name': 'tiny-oltp.png',
            'Idempotency-Key': `note-oltp-${crypto.randomUUID()}`,
          },
          body: TINY_PNG,
        }
      );
      expect(noteUpOltp.status).toBe(201);
      const noteAttOltp = (await noteUpOltp.json()) as { id: string };
      const noteDlOltp = await app.request(
        `${API_ORIGIN}/v1/oltp/notes/${note.file.id}/attachments/${noteAttOltp.id}`,
        { headers: { Cookie: adminCookie } }
      );
      expect(noteDlOltp.status).toBe(200);

      // 4. CAS GC drain with a real pending tombstone + physical object
      const gcSeedKey = `tenants/${tenantId}/cas/gc-obs-${crypto.randomUUID()}.bin`;
      const gcSeedBytes = Buffer.from(`gc-obs-${crypto.randomUUID()}`, 'utf8');
      await baseSyncStore.putObject(gcSeedKey, gcSeedBytes);
      await adminPool.query(
        `INSERT INTO storage_blob_deletions (id, tenant_id, store_kind, sha256, object_key, size_bytes, status, attempts)
         VALUES ($1, $2, 'sync', $3, $4, $5, 'pending', 0)`,
        [crypto.randomUUID(), tenantId, sha256Hex(gcSeedBytes), gcSeedKey, String(gcSeedBytes.byteLength)]
      );
      const gcDrained = await drainStorageBlobDeletions(dbHandle.db, spy.syncStore, tenantId, {
        noteAttachmentStore: spy.noteStore,
      });
      expect(gcDrained.deletedCount).toBeGreaterThanOrEqual(1);

      expect(observations.length).toBeGreaterThanOrEqual(9);
      for (const obs of observations) {
        expect(obs.idleCount, `expected 0 idle-in-tx during ${obs.label}`).toBe(0);
      }
      expect(observations.some((o) => o.label === 'sync.putChunk')).toBe(true);
      expect(observations.some((o) => o.label === 'sync.getChunk')).toBe(true);
      expect(observations.some((o) => o.label === 'sync.putObject')).toBe(true);
      expect(observations.some((o) => o.label === 'sync.deleteObject')).toBe(true);
      expect(observations.some((o) => o.label === 'note.putObject')).toBe(true);
      expect(observations.some((o) => o.label === 'note.getObject')).toBe(true);
    });

    it('keeps same-tenant sharing unblocked while putChunk / getChunk / putObject / note.putObject stall', async () => {
      const shareViaHttp = async (app: ReturnType<typeof createOltpApp>, adminCookie: string) => {
        const shareFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          createFolder(tx, {
            tenantId,
            actorId: adminId,
            actorEmail: adminUser.email,
            parentId: null,
            name: `txiso-share-other-${crypto.randomUUID().slice(0, 6)}`,
            classification: 'internal',
          })
        );
        const t0 = Date.now();
        const shareRes = await app.request(`${API_ORIGIN}/api/permissions`, {
          method: 'POST',
          headers: {
            Cookie: adminCookie,
            Origin: APP_ORIGIN,
            'Content-Type': 'application/json',
            'Idempotency-Key': `share-unblocked-${crypto.randomUUID()}`,
          },
          body: JSON.stringify({
            targetType: 'folder',
            targetId: shareFolder.folderId,
            granteeType: 'user',
            granteeId: peerId,
            role: 'viewer',
          }),
        });
        expect(shareRes.status).toBe(201);
        expect(Date.now() - t0).toBeLessThan(2000);
      };

      for (const targetLabel of [
        'sync.putChunk',
        'sync.getChunk',
        'sync.putObject',
        'note.putObject',
      ] as const) {
        const stalledGate = createDeferred();
        let enteredStall: (() => void) | null = null;
        const entered = new Promise<void>((res) => {
          enteredStall = res;
        });
        const spy = createSpyStores(async (label) => {
          if (label === targetLabel && enteredStall) {
            const notify = enteredStall;
            enteredStall = null;
            notify();
            await stalledGate.promise;
          }
        });
        const { app, adminCookie } = await makeAuthedApp(spy.syncStore, spy.noteStore);

        if (targetLabel === 'note.putObject') {
          const note = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
            createFilesNote(tx, adminUser, {
              folderId: rootFolderId,
              name: `stall-note-${crypto.randomUUID().slice(0, 6)}.nobita.json`,
            })
          );
          if ('denied' in note) throw new Error('unexpected note denial');
          const opPromise = uploadNoteAttachmentWithStore(dbHandle.db, spy.noteStore, adminUser, {
            fileId: note.file.id,
            fileName: 'stall.png',
            declaredMimeType: 'image/png',
            bytes: TINY_PNG,
            idempotencyKey: `stall-att-${crypto.randomUUID()}`,
            requireIdempotencyKey: true,
          });
          await entered;
          await shareViaHttp(app, adminCookie);
          stalledGate.resolve();
          const att = await opPromise;
          expect('denied' in att).toBe(false);
          continue;
        }

        const syncPayload = Buffer.from(`stall-${targetLabel}-${crypto.randomUUID()}`, 'utf8');
        const syncSha = sha256Hex(syncPayload);
        const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          initSyncUpload(tx, adminUser, {
            folderId: rootFolderId,
            relativePath: `stall-${crypto.randomUUID().slice(0, 6)}.txt`,
            expectedSha256: syncSha,
            totalSizeBytes: syncPayload.byteLength,
            chunkSizeBytes: 4096,
            chunkCount: 1,
          })
        );
        if (init.status !== 'open') throw new Error('expected open');

        if (targetLabel === 'sync.putChunk') {
          const opPromise = uploadSyncChunk(dbHandle.db, adminUser, spy.syncStore, {
            sessionId: init.sessionId,
            chunkIndex: 0,
            bytes: syncPayload,
            chunkSha256: syncSha,
          });
          await entered;
          await shareViaHttp(app, adminCookie);
          stalledGate.resolve();
          await expect(opPromise).rejects.toMatchObject({
            code: 'AUTHZ_EPOCH_STALE',
            status: 409,
          });
        } else {
          await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
            sessionId: init.sessionId,
            chunkIndex: 0,
            bytes: syncPayload,
            chunkSha256: syncSha,
          });
          const commitPromise = commitSyncUpload(dbHandle.db, adminUser, spy.syncStore, undefined, {
            sessionId: init.sessionId,
          });
          await entered;
          await shareViaHttp(app, adminCookie);
          stalledGate.resolve();
          await expect(commitPromise).rejects.toMatchObject({
            code: 'AUTHZ_EPOCH_STALE',
            status: 409,
          });
        }
      }
    });

    it('re-verifies revoked permissions in Phase 3, cleans up orphans, and queues failed deletes for GC', async () => {
      // Create a separate folder so we can revoke editor's grant mid-upload.
      const subFolder = await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        const f = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `revoke-mid-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'internal',
        });
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: f.folderId,
            grantee_type: 'user',
            grantee_id: editorId,
            role: 'editor',
            granted_by: adminId,
          })
          .execute();
        return f;
      });

      const gate = createDeferred();
      let notifyEntered!: () => void;
      const entered = new Promise<void>((res) => {
        notifyEntered = res;
      });
      const spy = createSpyStores(async (label) => {
        if (label === 'sync.putObject') {
          notifyEntered();
          await gate.promise;
        }
      });
      spy.setFailDelete(true);

      const payload = Buffer.from(`mid-revoke-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, editorUser, {
          folderId: subFolder.folderId,
          relativePath: 'revoked.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, editorUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      const commitPromise = commitSyncUpload(dbHandle.db, editorUser, spy.syncStore, undefined, {
        sessionId: init.sessionId,
      }).then(
        () => ({ ok: true as const }),
        (err) => ({ ok: false as const, err })
      );
      await entered;

      // Revoke editor's folder permission while putObject is paused outside tx.
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .deleteFrom('permissions')
          .where('tenant_id', '=', tenantId)
          .where('target_type', '=', 'folder')
          .where('target_id', '=', subFolder.folderId)
          .where('grantee_id', '=', editorId)
          .execute();
        await tx
          .updateTable('tenants')
          .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: new Date() })
          .where('id', '=', tenantId)
          .execute();
      });

      gate.resolve();
      const outcome = await commitPromise;
      expect(outcome.ok).toBe(false);
      if (!outcome.ok) {
        expect((outcome.err as { status?: number }).status).toBe(409);
      }
      expect(spy.writtenSyncKeys).toHaveLength(1);
      const orphanKey = spy.writtenSyncKeys[0]!;

      // Because deleteObject failed, tombstone must be reverted to 'pending' for GC recovery.
      const pendingTombstone = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('storage_blob_deletions')
          .select(['status', 'lease_token'])
          .where('tenant_id', '=', tenantId)
          .where('object_key', '=', orphanKey)
          .executeTakeFirst()
      );
      expect(pendingTombstone?.status).toBe('pending');
      expect(pendingTombstone?.lease_token).toBeNull();

      // Now GC sweeps the orphan cleanly.
      const drained = await drainStorageBlobDeletions(dbHandle.db, baseSyncStore, tenantId);
      expect(drained.deletedCount).toBeGreaterThanOrEqual(1);
      expect(await baseSyncStore.getObjectSlice(orphanKey, 0, 1)).toBeNull();
    });

    it('rejects expired pre-write lease in Phase 3 for both sync commit and note attachment upload', async () => {
      // 1. Sync commit expired pre-write lease
      const payload = Buffer.from(`exp-lease-sync-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `exp-lease-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      const syncSpy = createSpyStores(async (label, key) => {
        if (label === 'sync.putObject' && key) {
          await adminPool.query(
            `UPDATE storage_blob_deletions
                SET lease_expires_at = now() - interval '10 seconds'
              WHERE tenant_id = $1 AND object_key = $2`,
            [tenantId, key]
          );
        }
      });

      await expect(
        commitSyncUpload(dbHandle.db, adminUser, syncSpy.syncStore, undefined, {
          sessionId: init.sessionId,
        })
      ).rejects.toMatchObject({ status: 409, code: 'UPLOAD_PREWRITE_EXPIRED' });

      // 2. Note attachment expired pre-write lease
      const note = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFilesNote(tx, adminUser, {
          folderId: rootFolderId,
          name: `exp-note-${crypto.randomUUID().slice(0, 6)}.nobita.json`,
        })
      );
      if ('denied' in note) throw new Error('unexpected note denial');
      const noteSpy = createSpyStores(async (label, key) => {
        if (label === 'note.putObject' && key) {
          await adminPool.query(
            `UPDATE storage_blob_deletions
                SET lease_expires_at = now() - interval '10 seconds'
              WHERE tenant_id = $1 AND object_key = $2`,
            [tenantId, key]
          );
        }
      });

      await expect(
        uploadNoteAttachmentWithStore(dbHandle.db, noteSpy.noteStore, adminUser, {
          fileId: note.file.id,
          fileName: 'exp.png',
          declaredMimeType: 'image/png',
          bytes: TINY_PNG,
          idempotencyKey: `exp-att-${crypto.randomUUID()}`,
          requireIdempotencyKey: true,
        })
      ).rejects.toMatchObject({ status: 409, code: 'ATTACHMENT_PREWRITE_EXPIRED' });
    });

    it('converges 5 concurrent duplicate commits to exactly 1 version, 1 audit log, and 0 leaked orphans', async () => {
      const payload = Buffer.from(`dup-commit-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `dup-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      const spy = createSpyStores(() => undefined);
      const results = await Promise.allSettled(
        Array.from({ length: 5 }, () =>
          commitSyncUpload(dbHandle.db, adminUser, spy.syncStore, undefined, {
            sessionId: init.sessionId,
          })
        )
      );
      const succeeded = results.filter(
        (r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof commitSyncUpload>>> =>
          r.status === 'fulfilled' && r.value.result.status === 'committed'
      );
      expect(succeeded).toHaveLength(1);
      const fileId =
        succeeded[0]!.value.result.status === 'committed'
          ? succeeded[0]!.value.result.fileId
          : '';

      const audits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', tenantId)
          .where('action', '=', 'sync.upload.committed')
          .where('target_id', '=', fileId)
          .execute()
      );
      expect(audits).toHaveLength(1);

      const activeDeletions = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('storage_blob_deletions')
          .select('id')
          .where('tenant_id', '=', tenantId)
          .where('status', 'in', ['pending', 'processing'])
          .execute()
      );
      expect(activeDeletions).toHaveLength(0);

      // P3-02: Verify exactly 1 file_objects row and losers failed cleanly.
      const fileObjRows = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('file_objects')
          .select(['version_id', 'blob_sha256'])
          .where('tenant_id', '=', tenantId)
          .where('file_id', '=', fileId)
          .execute()
      );
      expect(fileObjRows).toHaveLength(1);
      expect(fileObjRows[0]?.blob_sha256).toBe(sha);
      const losers = results.filter(
        (r) => !(r.status === 'fulfilled' && r.value.result.status === 'committed')
      );
      expect(losers).toHaveLength(4);
      for (const loser of losers) {
        expect(loser.status).toBe('rejected');
      }
    });

    it('preserves adopted chunk on ambiguous COMMIT and allows subsequent commit (P1-01)', async () => {
      const payload = Buffer.from(`ambig-chunk-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `ambig-chunk-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');

      // Proxy db handle whose COMMIT succeeds on PG but throws a synthetic lost-ack error.
      let injectedLostAck = false;
      const realTxFn = dbHandle.db.transaction.bind(dbHandle.db);
      const flakyDb = new Proxy(dbHandle.db, {
        get(target, prop, receiver) {
          if (prop === 'transaction') {
            return () => {
              const builder = realTxFn();
              const wrapBuilder = (b: typeof builder): typeof builder =>
                new Proxy(b, {
                  get(bt, bp, br) {
                    if (bp === 'setIsolationLevel') {
                      return (...args: unknown[]) =>
                        wrapBuilder(
                          (bt.setIsolationLevel as (...a: unknown[]) => typeof builder)(...args)
                        );
                    }
                    if (bp === 'execute') {
                      return async (fn: (tx: unknown) => Promise<unknown>) => {
                        let sawUpdate = false;
                        const res = await bt.execute(async (tx) => {
                          const wrappedTx = new Proxy(tx, {
                            get(tt, tp, tr) {
                              if (tp === 'updateTable') {
                                return (...args: unknown[]) => {
                                  if (args[0] === 'sync_upload_sessions') sawUpdate = true;
                                  return (tt.updateTable as (...a: unknown[]) => unknown)(...args);
                                };
                              }
                              const v = Reflect.get(tt, tp, tr);
                              return typeof v === 'function' ? v.bind(tt) : v;
                            },
                          });
                          return fn(wrappedTx);
                        });
                        if (sawUpdate && !injectedLostAck) {
                          injectedLostAck = true;
                          throw new Error('simulated lost COMMIT response');
                        }
                        return res;
                      };
                    }
                    const v = Reflect.get(bt, bp, br);
                    return typeof v === 'function' ? v.bind(bt) : v;
                  },
                });
              return wrapBuilder(builder);
            };
          }
          const v = Reflect.get(target, prop, receiver);
          return typeof v === 'function' ? v.bind(target) : v;
        },
      }) as typeof dbHandle.db;

      await expect(
        uploadSyncChunk(flakyDb, adminUser, baseSyncStore, {
          sessionId: init.sessionId,
          chunkIndex: 0,
          bytes: payload,
          chunkSha256: sha,
        })
      ).rejects.toThrow(/lost COMMIT/);
      expect(injectedLostAck).toBe(true);

      // Re-uploading same chunk succeeds as idempotent replay and commit succeeds (not MISSING_CHUNK).
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const committed = await commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, {
        sessionId: init.sessionId,
      });
      expect(committed.result.status).toBe('committed');
    });

    const toTokenUser = (apiToken: Awaited<ReturnType<typeof createApiToken>>['apiToken']): OltpAuthUser => ({
      ...adminUser,
      apiToken: {
        id: apiToken.id,
        tokenPrefix: apiToken.tokenPrefix,
        scopes: [...apiToken.scopes],
        folderIds: [...apiToken.folderIds],
        includeSubfolders: apiToken.includeSubfolders,
        expiresAt: apiToken.expiresAt,
      },
    });

    const insertLinkedUploadOp = async (params: {
      opId: string;
      sessionId: string;
      folderId: string;
      fileName: string;
      sha: string;
      sizeBytes: number;
    }) => {
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .updateTable('sync_upload_sessions')
          .set({ operation_id: params.opId })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', params.sessionId)
          .execute();
        await tx
          .insertInto('upload_operations')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            actor_id: adminId,
            operation_id: params.opId,
            request_fingerprint: params.sha,
            folder_id: params.folderId,
            target_file_id: null,
            file_name: params.fileName,
            mime_type: 'text/plain',
            size_bytes: String(params.sizeBytes),
            requested_classification: null,
            conflict_policy: 'rename',
            expected_base_version_id: null,
            expected_sha256: params.sha,
            session_id: params.sessionId,
            status: 'pending',
            retryable: true,
            failure_code: null,
            expires_at: new Date(Date.now() + 3600_000),
            retention_until: new Date(Date.now() + 86400_000),
          })
          .execute();
      });
    };

    it('rejects same-token stale epoch on upload-complete while allowing distinct token rotation (P1-02)', async () => {
      const folder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `p102-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'internal',
        })
      );
      const tokA = await createApiToken(
        dbHandle.db,
        adminUser,
        {
          name: `tokA-${crypto.randomUUID().slice(0, 6)}`,
          scopes: ['files:create'],
          folderIds: [folder.folderId],
          includeSubfolders: true,
          expiresInDays: 30,
        },
        { ipAddress: '127.0.0.1', correlationId: crypto.randomUUID(), idempotencyKey: `tokA-${crypto.randomUUID()}` }
      );
      const tokB = await createApiToken(
        dbHandle.db,
        adminUser,
        {
          name: `tokB-${crypto.randomUUID().slice(0, 6)}`,
          scopes: ['files:create'],
          folderIds: [folder.folderId],
          includeSubfolders: true,
          expiresInDays: 30,
        },
        { ipAddress: '127.0.0.1', correlationId: crypto.randomUUID(), idempotencyKey: `tokB-${crypto.randomUUID()}` }
      );
      const userWithTokA = toTokenUser(tokA.apiToken);
      const userWithTokB = toTokenUser(tokB.apiToken);

      const payload = Buffer.from(`p102-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const opId = crypto.randomUUID();
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, userWithTokA, {
          folderId: folder.folderId,
          relativePath: 'p102.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await insertLinkedUploadOp({
        opId,
        sessionId: init.sessionId,
        folderId: folder.folderId,
        fileName: 'p102.txt',
        sha,
        sizeBytes: payload.byteLength,
      });
      await uploadSyncChunk(dbHandle.db, userWithTokA, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      // Bump authz_epoch mid-upload.
      await adminPool.query(
        `UPDATE tenants SET authz_epoch = authz_epoch + 1 WHERE id = $1`,
        [tenantId]
      );

      // Same API token A MUST be rejected with 409 AUTHZ_EPOCH_STALE.
      await expect(
        completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
          user: userWithTokA,
          displayName: 'Admin',
          correlationId: crypto.randomUUID(),
          ipAddress: '127.0.0.1',
          sessionId: init.sessionId,
          operationId: opId,
        })
      ).rejects.toMatchObject({ status: 409, code: 'AUTHZ_EPOCH_STALE' });

      // Rotating to a distinct valid token B succeeds cleanly.
      const opId2 = crypto.randomUUID();
      const init2 = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, userWithTokA, {
          folderId: folder.folderId,
          relativePath: 'p102-rot.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init2.status !== 'open') throw new Error('expected open');
      await insertLinkedUploadOp({
        opId: opId2,
        sessionId: init2.sessionId,
        folderId: folder.folderId,
        fileName: 'p102-rot.txt',
        sha,
        sizeBytes: payload.byteLength,
      });
      await uploadSyncChunk(dbHandle.db, userWithTokA, baseSyncStore, {
        sessionId: init2.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      await adminPool.query(
        `UPDATE tenants SET authz_epoch = authz_epoch + 1 WHERE id = $1`,
        [tenantId]
      );
      const rotated = await completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
        user: userWithTokB,
        displayName: 'Admin',
        correlationId: crypto.randomUUID(),
        ipAddress: '127.0.0.1',
        sessionId: init2.sessionId,
        operationId: opId2,
      });
      expect(rotated.status).toBe('committed');
    });

    it('returns atomic commit snapshot when file is moved/deleted during Phase 4 cleanup (P1-03)', async () => {
      const otherFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: null,
          name: `p103-hidden-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'confidential',
        })
      );
      const gate = createDeferred();
      let notifyEntered!: () => void;
      const entered = new Promise<void>((res) => {
        notifyEntered = res;
      });
      const spy = createSpyStores(async (label) => {
        if (label === 'sync.deleteSessionChunks') {
          notifyEntered();
          await gate.promise;
        }
      });
      const payload = Buffer.from(`p103-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `p103-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      const completePromise = completeWebUploadWithStore(dbHandle.db, spy.syncStore, undefined, {
        user: adminUser,
        displayName: 'Admin',
        correlationId: crypto.randomUUID(),
        ipAddress: '127.0.0.1',
        sessionId: init.sessionId,
        operationId: null,
      });
      await entered;

      // Move committed file to another folder and rename it while Phase 4 cleanup is stalled.
      await adminPool.query(
        `UPDATE files SET folder_id = $1, name = 'moved-after-commit.txt'
          WHERE tenant_id = $2 AND id = (SELECT file_id FROM sync_upload_sessions WHERE id = $3)`,
        [otherFolder.folderId, tenantId, init.sessionId]
      );
      gate.resolve();
      const res = await completePromise;
      expect(res.status).toBe('committed');
      if (res.status === 'committed') {
        expect(res.fileRow.folder_id).toBe(rootFolderId);
        expect(res.fileRow.name).not.toBe('moved-after-commit.txt');
      }
    });

    it('re-queues deleted tombstone on late putObject delete failure (P2-03) and returns 404 vs 409 on out-of-scope token mismatch (P2-05)', async () => {
      // P2-03: Simulate GC having already marked row `deleted` before late PUT cleanup runs and fails.
      const lateKey = `tenants/${tenantId}/cas/late-${crypto.randomUUID()}.bin`;
      const lateBytes = Buffer.from(`late-put-${crypto.randomUUID()}`, 'utf8');
      const lateSha = sha256Hex(lateBytes);
      const leaseToken = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        reservePrewriteBlobDeletionInTx(tx, {
          tenantId,
          storeKind: 'sync',
          sha256: lateSha,
          objectKey: lateKey,
          sizeBytes: lateBytes.byteLength,
          leaseToken,
        })
      );
      await adminPool.query(
        `UPDATE storage_blob_deletions
            SET status = 'deleted', lease_token = NULL, lease_expires_at = NULL, deleted_at = now()
          WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, lateKey]
      );
      await baseSyncStore.putObject(lateKey, lateBytes);
      const failingSpy = createSpyStores(() => undefined);
      failingSpy.setFailDelete(true);
      const cleaned = await cleanupPrewrittenOrphanObject(dbHandle.db, {
        tenantId,
        storeKind: 'sync',
        objectKey: lateKey,
        leaseToken,
        syncStore: failingSpy.syncStore,
      });
      expect(cleaned).toBe(false);

      const requeued = await adminPool.query<{ status: string }>(
        `SELECT status FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, lateKey]
      );
      expect(requeued.rows[0]?.status).toBe('pending');
      await drainStorageBlobDeletions(dbHandle.db, baseSyncStore, tenantId);
      expect(await baseSyncStore.getObjectSlice(lateKey, 0, 1)).toBeNull();

      // P1-04: verifyPrewriteOrphanAfterAmbiguousCommit returns true only for live uncommitted lease.
      const liveLeaseKey = `tenants/${tenantId}/cas/ambig-${crypto.randomUUID()}.bin`;
      const liveLeaseTok = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        reservePrewriteBlobDeletionInTx(tx, {
          tenantId,
          storeKind: 'sync',
          sha256: lateSha,
          objectKey: liveLeaseKey,
          sizeBytes: lateBytes.byteLength,
          leaseToken: liveLeaseTok,
        })
      );
      expect(
        await verifyPrewriteOrphanAfterAmbiguousCommit(dbHandle.db, {
          tenantId,
          storeKind: 'sync',
          objectKey: liveLeaseKey,
          leaseToken: liveLeaseTok,
        })
      ).toBe(true);
      expect(
        await verifyPrewriteOrphanAfterAmbiguousCommit(dbHandle.db, {
          tenantId,
          storeKind: 'sync',
          objectKey: liveLeaseKey,
          leaseToken: crypto.randomUUID(),
        })
      ).toBe(false);

      // P2-05: out-of-scope token + mismatched sessionId -> 404; in-scope + mismatched -> 409.
      const scopedFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `p205-a-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'internal',
        })
      );
      const otherFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `p205-b-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'internal',
        })
      );
      const inScopeTok = await createApiToken(
        dbHandle.db,
        adminUser,
        {
          name: `p205-in-${crypto.randomUUID().slice(0, 6)}`,
          scopes: ['files:create'],
          folderIds: [scopedFolder.folderId],
          includeSubfolders: true,
          expiresInDays: 30,
        },
        { ipAddress: '127.0.0.1', correlationId: crypto.randomUUID(), idempotencyKey: `p205-in-${crypto.randomUUID()}` }
      );
      const outScopeTok = await createApiToken(
        dbHandle.db,
        adminUser,
        {
          name: `p205-out-${crypto.randomUUID().slice(0, 6)}`,
          scopes: ['files:create'],
          folderIds: [otherFolder.folderId],
          includeSubfolders: true,
          expiresInDays: 30,
        },
        { ipAddress: '127.0.0.1', correlationId: crypto.randomUUID(), idempotencyKey: `p205-out-${crypto.randomUUID()}` }
      );
      const opId = crypto.randomUUID();
      const sInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: scopedFolder.folderId,
          relativePath: 'p205.txt',
          expectedSha256: lateSha,
          totalSizeBytes: lateBytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (sInit.status !== 'open') throw new Error('expected open');
      await insertLinkedUploadOp({
        opId,
        sessionId: sInit.sessionId,
        folderId: scopedFolder.folderId,
        fileName: 'p205.txt',
        sha: lateSha,
        sizeBytes: lateBytes.byteLength,
      });
      await expect(
        completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
          user: toTokenUser(outScopeTok.apiToken),
          displayName: 'Admin',
          correlationId: crypto.randomUUID(),
          ipAddress: '127.0.0.1',
          sessionId: crypto.randomUUID(),
          operationId: opId,
        })
      ).rejects.toMatchObject({ status: 404, code: 'UPLOAD_OPERATION_NOT_FOUND' });

      await expect(
        completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
          user: toTokenUser(inScopeTok.apiToken),
          displayName: 'Admin',
          correlationId: crypto.randomUUID(),
          ipAddress: '127.0.0.1',
          sessionId: crypto.randomUUID(),
          operationId: opId,
        })
      ).rejects.toMatchObject({ status: 409, code: 'OPERATION_ID_CONFLICT' });
      expect(sInit.sessionId).toBeTruthy();
    });

    it('converges concurrent duplicate upload-complete calls to committed + replayed (P2-04)', async () => {
      const payload = Buffer.from(`p204-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const opId = crypto.randomUUID();
      const sInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `p204-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (sInit.status !== 'open') throw new Error('expected open');
      await insertLinkedUploadOp({
        opId,
        sessionId: sInit.sessionId,
        folderId: rootFolderId,
        fileName: 'p204.txt',
        sha,
        sizeBytes: payload.byteLength,
      });
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: sInit.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      const [r1, r2] = await Promise.all([
        completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
          user: adminUser,
          displayName: 'Admin',
          correlationId: crypto.randomUUID(),
          ipAddress: '127.0.0.1',
          sessionId: sInit.sessionId,
          operationId: opId,
        }),
        completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
          user: adminUser,
          displayName: 'Admin',
          correlationId: crypto.randomUUID(),
          ipAddress: '127.0.0.1',
          sessionId: sInit.sessionId,
          operationId: opId,
        }),
      ]);
      const statuses = [r1.status, r2.status].sort();
      expect(statuses).toEqual(['committed', 'replayed']);
    });

    it('never aborts unrelated session on Phase 0 token scope error (R2-P1-01)', async () => {
      const folder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `r2p101-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'internal',
        })
      );
      const payload = Buffer.from(`r2p101-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      // Session A linked to opA (needs files:version:create)
      const opA = crypto.randomUUID();
      const sA = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: folder.folderId,
          relativePath: 'a.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (sA.status !== 'open') throw new Error('expected open');
      await insertLinkedUploadOp({
        opId: opA,
        sessionId: sA.sessionId,
        folderId: folder.folderId,
        fileName: 'a.txt',
        sha,
        sizeBytes: payload.byteLength,
      });
      // Mark opA as new_version so files:create-only token fails with TOKEN_SCOPE_INSUFFICIENT.
      await adminPool.query(
        `UPDATE upload_operations SET target_file_id = $1, conflict_policy = 'new_version' WHERE tenant_id = $2 AND operation_id = $3`,
        [crypto.randomUUID(), tenantId, opA]
      );
      const createOnlyTok = await createApiToken(
        dbHandle.db,
        adminUser,
        {
          name: `r2p101-${crypto.randomUUID().slice(0, 6)}`,
          scopes: ['files:create'],
          folderIds: [folder.folderId],
          includeSubfolders: true,
          expiresInDays: 30,
        },
        { ipAddress: '127.0.0.1', correlationId: crypto.randomUUID(), idempotencyKey: `r2p101-${crypto.randomUUID()}` }
      );
      const createOnlyUser = toTokenUser(createOnlyTok.apiToken);

      // Unrelated Session B created and populated with the SAME createOnlyTok (R3-P3-01)
      // so the old buggy code (which matched api_token_id) would have aborted Session B.
      const sB = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, createOnlyUser, {
          folderId: folder.folderId,
          relativePath: 'b.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (sB.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, createOnlyUser, baseSyncStore, {
        sessionId: sB.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      await expect(
        completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
          user: createOnlyUser,
          displayName: 'Admin',
          correlationId: crypto.randomUUID(),
          ipAddress: '127.0.0.1',
          sessionId: sB.sessionId,
          operationId: opA,
        })
      ).rejects.toMatchObject({ status: 403, code: 'TOKEN_SCOPE_INSUFFICIENT' });

      // Session B MUST remain open and intact!
      const sBAfter = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, sB.sessionId]
      );
      expect(sBAfter.rows[0]?.status).toBe('open');
      const sBChunks = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, sB.sessionId]
      );
      const bChunkKey = sBChunks.rows[0]?.uploaded_chunks_json?.['0']?.chunkKey;
      expect(bChunkKey).toBeTruthy();
      expect(await baseSyncStore.getChunk(bChunkKey!)).not.toBeNull();
    });

    it('reloads live user status inside MISSING_CHUNK convergence TX (R2-P1-02)', async () => {
      const payload = Buffer.from(`r2p102-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const opId = crypto.randomUUID();
      const sInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `r2p102-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (sInit.status !== 'open') throw new Error('expected open');
      await insertLinkedUploadOp({
        opId,
        sessionId: sInit.sessionId,
        folderId: rootFolderId,
        fileName: 'r2p102.txt',
        sha,
        sizeBytes: payload.byteLength,
      });
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: sInit.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      const gate = createDeferred();
      let notifyEntered!: () => void;
      const entered = new Promise<void>((res) => {
        notifyEntered = res;
      });
      let firstGet = true;
      const spyB = createSpyStores(async (label) => {
        if (label === 'sync.getChunk' && firstGet) {
          firstGet = false;
          notifyEntered();
          await gate.promise;
        }
      });

      const reqB = completeWebUploadWithStore(dbHandle.db, spyB.syncStore, undefined, {
        user: adminUser,
        displayName: 'Admin',
        correlationId: crypto.randomUUID(),
        ipAddress: '127.0.0.1',
        sessionId: sInit.sessionId,
        operationId: opId,
      });
      await entered;

      // Request A commits and deletes chunks while B is stalled before getChunk.
      const reqA = await completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
        user: adminUser,
        displayName: 'Admin',
        correlationId: crypto.randomUUID(),
        ipAddress: '127.0.0.1',
        sessionId: sInit.sessionId,
        operationId: opId,
      });
      expect(reqA.status).toBe('committed');

      // Suspend actor while B is still stalled.
      await adminPool.query(`UPDATE users SET status = 'suspended' WHERE id = $1`, [adminId]);
      try {
        gate.resolve();
        await expect(reqB).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });
      } finally {
        await adminPool.query(`UPDATE users SET status = 'active' WHERE id = $1`, [adminId]);
      }
    });

    it('prevents GC completion UPDATE from overwriting late-PUT requeued tombstone (R2-P2-01) and uses distinct prewrite singletonKeys (R2-P2-03)', async () => {
      // R2-P2-01: GC claims row & pauses inside deleteObject -> late PUT fails delete & resets row -> GC resumes.
      const raceKey = `tenants/${tenantId}/cas/r2p201-${crypto.randomUUID()}.bin`;
      const raceBytes = Buffer.from(`r2p201-${crypto.randomUUID()}`, 'utf8');
      const raceSha = sha256Hex(raceBytes);
      const origLeaseToken = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        reservePrewriteBlobDeletionInTx(tx, {
          tenantId,
          storeKind: 'sync',
          sha256: raceSha,
          objectKey: raceKey,
          sizeBytes: raceBytes.byteLength,
          leaseToken: origLeaseToken,
        })
      );
      await adminPool.query(
        `UPDATE storage_blob_deletions SET lease_expires_at = now() - interval '10 seconds' WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, raceKey]
      );
      await baseSyncStore.putObject(raceKey, raceBytes);

      const gcGate = createDeferred();
      let notifyGcEntered!: () => void;
      const gcEntered = new Promise<void>((res) => {
        notifyGcEntered = res;
      });
      const gcSpy = createSpyStores(async (label, key) => {
        if (label === 'sync.deleteObject' && key === raceKey) {
          notifyGcEntered();
          await gcGate.promise;
        }
      });

      const gcPromise = drainStorageBlobDeletions(dbHandle.db, gcSpy.syncStore, tenantId);
      await gcEntered;

      // Late PUT re-writes object while GC is paused and fails immediate delete.
      await baseSyncStore.putObject(raceKey, raceBytes);
      const failSpy = createSpyStores(() => undefined);
      failSpy.setFailDelete(true);
      await cleanupPrewrittenOrphanObject(dbHandle.db, {
        tenantId,
        storeKind: 'sync',
        objectKey: raceKey,
        leaseToken: origLeaseToken,
        syncStore: failSpy.syncStore,
      });

      const midRow = await adminPool.query<{ status: string; lease_token: string | null }>(
        `SELECT status, lease_token FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, raceKey]
      );
      expect(midRow.rows[0]?.status).toBe('pending');
      expect(midRow.rows[0]?.lease_token).toBeNull();

      // Release GC: its completion UPDATE MUST match 0 rows so the row stays 'pending'.
      gcGate.resolve();
      const firstDrain = await gcPromise;
      expect(firstDrain.deletedCount).toBe(0);

      const afterFirstRow = await adminPool.query<{ status: string }>(
        `SELECT status FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, raceKey]
      );
      expect(afterFirstRow.rows[0]?.status).toBe('pending');

      // Re-write object (if GC deleted before our re-write) and confirm next drain cleans it cleanly.
      await baseSyncStore.putObject(raceKey, raceBytes);
      const secondDrain = await drainStorageBlobDeletions(dbHandle.db, baseSyncStore, tenantId);
      expect(secondDrain.deletedCount).toBeGreaterThanOrEqual(1);
      expect(await baseSyncStore.getObjectSlice(raceKey, 0, 1)).toBeNull();

      // R2-P2-03: verify two reservations emit distinct durable singletonKeys inside the same TX.
      const capturedKeys: string[] = [];
      const mockBoss = {
        async send(_queue: string, _data: unknown, opts?: { singletonKey?: string; db?: unknown }) {
          if (opts?.db && opts.singletonKey) {
            capturedKeys.push(opts.singletonKey);
          }
          return crypto.randomUUID();
        },
      } as unknown as Parameters<typeof reservePrewriteBlobDeletionInTx>[2];
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await reservePrewriteBlobDeletionInTx(
          tx,
          {
            tenantId,
            storeKind: 'sync',
            sha256: raceSha,
            objectKey: `tenants/${tenantId}/cas/sk-1-${crypto.randomUUID()}.bin`,
            sizeBytes: 1,
            leaseToken: crypto.randomUUID(),
          },
          mockBoss
        );
        await reservePrewriteBlobDeletionInTx(
          tx,
          {
            tenantId,
            storeKind: 'sync',
            sha256: raceSha,
            objectKey: `tenants/${tenantId}/cas/sk-2-${crypto.randomUUID()}.bin`,
            sizeBytes: 1,
            leaseToken: crypto.randomUUID(),
          },
          mockBoss
        );
      });
      expect(capturedKeys).toHaveLength(2);
      expect(new Set(capturedKeys).size).toBe(2);
    });

    it('keeps lease active when PUT outcome is unknown (R3-P2-01), requeues dedup hit in standalone CAS helper (R3-P2-02), and durably reclaims orphan chunks (R3-P2-03)', async () => {
      // R3-P2-01: PUT timeout (throws) + immediate DELETE returns ok (404) -> lease stays 'processing',
      // NOT 'deleted', so late PUT completion is swept once lease expires.
      const unkKey = `tenants/${tenantId}/cas/r3p201-${crypto.randomUUID()}.bin`;
      const unkBytes = Buffer.from(`r3p201-${crypto.randomUUID()}`, 'utf8');
      const unkSha = sha256Hex(unkBytes);
      const unkLease = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        reservePrewriteBlobDeletionInTx(tx, {
          tenantId,
          storeKind: 'sync',
          sha256: unkSha,
          objectKey: unkKey,
          sizeBytes: unkBytes.byteLength,
          leaseToken: unkLease,
        })
      );
      await cleanupPrewrittenOrphanObject(dbHandle.db, {
        tenantId,
        storeKind: 'sync',
        objectKey: unkKey,
        leaseToken: unkLease,
        syncStore: baseSyncStore,
        keepLeasePending: true,
      });
      const unkRow = await adminPool.query<{ status: string }>(
        `SELECT status FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, unkKey]
      );
      expect(unkRow.rows[0]?.status).toBe('processing');
      // Simulate late PUT arriving after immediate DELETE returned 404.
      await baseSyncStore.putObject(unkKey, unkBytes);
      await adminPool.query(
        `UPDATE storage_blob_deletions SET lease_expires_at = now() - interval '10 seconds' WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, unkKey]
      );
      await drainStorageBlobDeletions(dbHandle.db, baseSyncStore, tenantId);
      expect(await baseSyncStore.getObjectSlice(unkKey, 0, 1)).toBeNull();

      // R3-P2-02: stageAndRegisterCasBlobWithStore dedup hit with already-'deleted' row + failed immediate DELETE
      // must requeue the candidate tombstone to 'pending' so GC sweeps it.
      const dupBytes = Buffer.from(`r3p202-${crypto.randomUUID()}`, 'utf8');
      const dupSha = sha256Hex(dupBytes);
      const casFailSpy = createSpyStores(() => undefined);
      casFailSpy.setFailDelete(true);
      let stagedKey = '';
      const casStore: SyncObjectStore = {
        ...casFailSpy.syncStore,
        async putObject(objectKey, bytes) {
          stagedKey = objectKey;
          await baseSyncStore.putObject(objectKey, bytes);
          // Simulate lease expiring and GC marking row 'deleted' while another uploader registered same SHA.
          await adminPool.query(
            `UPDATE storage_blob_deletions
                SET status = 'deleted', lease_token = NULL, lease_expires_at = NULL, deleted_at = now()
              WHERE tenant_id = $1 AND object_key = $2`,
            [tenantId, objectKey]
          );
          await adminPool.query(
            `INSERT INTO storage_blobs (tenant_id, sha256, object_key, size_bytes, ref_count)
             VALUES ($1, $2, $3, $4, 1)`,
            [tenantId, dupSha, `tenants/${tenantId}/cas/winner-${crypto.randomUUID()}.bin`, String(dupBytes.byteLength)]
          );
        },
      };
      const dedupRes = await stageAndRegisterCasBlobWithStore(dbHandle.db, casStore, {
        tenantId,
        sha256: dupSha,
        bytes: dupBytes,
      });
      expect(dedupRes.deduplicated).toBe(true);
      const dedupRow = await adminPool.query<{ status: string }>(
        `SELECT status FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, stagedKey]
      );
      expect(dedupRow.rows[0]?.status).toBe('pending');
      await drainStorageBlobDeletions(dbHandle.db, baseSyncStore, tenantId);
      expect(await baseSyncStore.getObjectSlice(stagedKey, 0, 1)).toBeNull();

      // R3-P2-03: late uploadSyncChunk failing after session is already 'committed' + failed immediate delete
      // must leave a 'pending' tombstone in storage_blob_deletions and be deleted by GC.
      const chunkBytes = Buffer.from(`r3p203-${crypto.randomUUID()}`, 'utf8');
      const chunkSha = sha256Hex(chunkBytes);
      const chunkInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `r3p203-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: chunkSha,
          totalSizeBytes: chunkBytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (chunkInit.status !== 'open') throw new Error('expected open');
      let lateChunkKey = '';
      const lateChunkStore: SyncObjectStore = {
        ...baseSyncStore,
        async putChunk(sessionKey, chunkIndex, bytes) {
          lateChunkKey = await baseSyncStore.putChunk(sessionKey, chunkIndex, bytes);
          await adminPool.query(
            `UPDATE sync_upload_sessions SET status = 'committed' WHERE tenant_id = $1 AND id = $2`,
            [tenantId, chunkInit.sessionId]
          );
          return lateChunkKey;
        },
        async deleteObject() {
          throw new Error('simulated chunk delete failure');
        },
        async deleteSessionChunks() {
          throw new Error('simulated session chunk dir delete failure');
        },
      };
      await expect(
        uploadSyncChunk(dbHandle.db, adminUser, lateChunkStore, {
          sessionId: chunkInit.sessionId,
          chunkIndex: 0,
          bytes: chunkBytes,
          chunkSha256: chunkSha,
        })
      ).rejects.toMatchObject({ status: 409, code: 'UPLOAD_SESSION_CLOSED' });

      const chunkTombstone = await adminPool.query<{ status: string }>(
        `SELECT status FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, lateChunkKey]
      );
      expect(chunkTombstone.rows[0]?.status).toBe('pending');
      await drainStorageBlobDeletions(dbHandle.db, baseSyncStore, tenantId);
      expect(await baseSyncStore.getChunk(lateChunkKey)).toBeNull();
    });

    it('re-leases GC-claimed row on unknown PUT outcome (R4-P2-01), fails op after rotated Phase 2 chunk mismatch (R4-P2-02), and durably reclaims committed chunks (R4-P2-04)', async () => {
      // R4-P2-01: GC claims expired lease and pauses in deleteObject -> keepLeasePending rotates lease_token
      // so GC completion UPDATE affects 0 rows and late PUT is swept on next expired GC cycle.
      const r4Key = `tenants/${tenantId}/cas/r4p201-${crypto.randomUUID()}.bin`;
      const r4Bytes = Buffer.from(`r4p201-${crypto.randomUUID()}`, 'utf8');
      const r4Sha = sha256Hex(r4Bytes);
      const origLease = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        reservePrewriteBlobDeletionInTx(tx, {
          tenantId,
          storeKind: 'sync',
          sha256: r4Sha,
          objectKey: r4Key,
          sizeBytes: r4Bytes.byteLength,
          leaseToken: origLease,
        })
      );
      await adminPool.query(
        `UPDATE storage_blob_deletions SET lease_expires_at = now() - interval '10 seconds' WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, r4Key]
      );
      await baseSyncStore.putObject(r4Key, r4Bytes);

      const gcGate = createDeferred();
      let notifyGc!: () => void;
      const gcEntered = new Promise<void>((res) => {
        notifyGc = res;
      });
      const gcSpy = createSpyStores(async (label, key) => {
        if (label === 'sync.deleteObject' && key === r4Key) {
          notifyGc();
          await gcGate.promise;
        }
      });
      const gcRun = drainStorageBlobDeletions(dbHandle.db, gcSpy.syncStore, tenantId);
      await gcEntered;

      await cleanupPrewrittenOrphanObject(dbHandle.db, {
        tenantId,
        storeKind: 'sync',
        objectKey: r4Key,
        leaseToken: origLease,
        syncStore: baseSyncStore,
        keepLeasePending: true,
      });

      gcGate.resolve();
      const firstDrain = await gcRun;
      expect(firstDrain.deletedCount).toBe(0);

      const rowAfterGc = await adminPool.query<{ status: string; lease_token: string | null }>(
        `SELECT status, lease_token FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, r4Key]
      );
      expect(rowAfterGc.rows[0]?.status).toBe('processing');
      expect(rowAfterGc.rows[0]?.lease_token).not.toBeNull();
      expect(rowAfterGc.rows[0]?.lease_token).not.toBe(origLease);

      // Late PUT lands -> lease expires -> next GC deletes resurrected object.
      await baseSyncStore.putObject(r4Key, r4Bytes);
      await adminPool.query(
        `UPDATE storage_blob_deletions SET lease_expires_at = now() - interval '10 seconds' WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, r4Key]
      );
      await drainStorageBlobDeletions(dbHandle.db, baseSyncStore, tenantId);
      expect(await baseSyncStore.getObjectSlice(r4Key, 0, 1)).toBeNull();

      // R4-P2-02: Token A uploads chunk -> chunk corrupted on disk -> Token B hits CHUNK_HASH_MISMATCH
      // in Phase 2 -> operation MUST become failed/retryable and session MUST be aborted.
      const folder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `r4p202-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'internal',
        })
      );
      const tokA = await createApiToken(
        dbHandle.db,
        adminUser,
        {
          name: `r4a-${crypto.randomUUID().slice(0, 6)}`,
          scopes: ['files:create'],
          folderIds: [folder.folderId],
          includeSubfolders: true,
          expiresInDays: 30,
        },
        { ipAddress: '127.0.0.1', correlationId: crypto.randomUUID(), idempotencyKey: `r4a-${crypto.randomUUID()}` }
      );
      const tokB = await createApiToken(
        dbHandle.db,
        adminUser,
        {
          name: `r4b-${crypto.randomUUID().slice(0, 6)}`,
          scopes: ['files:create'],
          folderIds: [folder.folderId],
          includeSubfolders: true,
          expiresInDays: 30,
        },
        { ipAddress: '127.0.0.1', correlationId: crypto.randomUUID(), idempotencyKey: `r4b-${crypto.randomUUID()}` }
      );
      const payload = Buffer.from(`r4p202-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const opId = crypto.randomUUID();
      const sInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, toTokenUser(tokA.apiToken), {
          folderId: folder.folderId,
          relativePath: 'r4p202.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (sInit.status !== 'open') throw new Error('expected open');
      await insertLinkedUploadOp({
        opId,
        sessionId: sInit.sessionId,
        folderId: folder.folderId,
        fileName: 'r4p202.txt',
        sha,
        sizeBytes: payload.byteLength,
      });
      await uploadSyncChunk(dbHandle.db, toTokenUser(tokA.apiToken), baseSyncStore, {
        sessionId: sInit.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const sessRow = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, sInit.sessionId]
      );
      const storedChunkKey = sessRow.rows[0]!.uploaded_chunks_json['0']!.chunkKey;
      // Corrupt chunk bytes on disk before Token B completes.
      await baseSyncStore.putObject(storedChunkKey, Buffer.from('corrupted', 'utf8'));

      await expect(
        completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
          user: toTokenUser(tokB.apiToken),
          displayName: 'Admin',
          correlationId: crypto.randomUUID(),
          ipAddress: '127.0.0.1',
          sessionId: sInit.sessionId,
          operationId: opId,
        })
      ).rejects.toMatchObject({ status: 422, code: 'CHUNK_HASH_MISMATCH' });

      const opAfter = await adminPool.query<{ status: string; retryable: boolean; failure_code: string | null }>(
        `SELECT status, retryable, failure_code FROM upload_operations WHERE tenant_id = $1 AND operation_id = $2`,
        [tenantId, opId]
      );
      expect(opAfter.rows[0]).toMatchObject({
        status: 'failed',
        retryable: true,
        failure_code: 'CHUNK_HASH_MISMATCH',
      });
      const sessAfter = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, sInit.sessionId]
      );
      expect(sessAfter.rows[0]?.status).toBe('aborted');

      // R4-P2-04: commitSyncUpload succeeds while Phase 4 chunk deletes fail -> adopted chunk key
      // MUST have a 'pending' tombstone in storage_blob_deletions and GC deletes it cleanly.
      const cBytes = Buffer.from(`r4p204-${crypto.randomUUID()}`, 'utf8');
      const cSha = sha256Hex(cBytes);
      const cInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `r4p204-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: cSha,
          totalSizeBytes: cBytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (cInit.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: cInit.sessionId,
        chunkIndex: 0,
        bytes: cBytes,
        chunkSha256: cSha,
      });
      const cRow = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, cInit.sessionId]
      );
      const adoptedChunkKey = cRow.rows[0]!.uploaded_chunks_json['0']!.chunkKey;
      const failChunkCleanupStore: SyncObjectStore = {
        ...baseSyncStore,
        async deleteObject(key) {
          if (key === adoptedChunkKey) {
            throw new Error('simulated adopted chunk delete failure');
          }
          return baseSyncStore.deleteObject(key);
        },
        async deleteSessionChunks() {
          throw new Error('simulated session dir delete failure');
        },
      };
      const cDone = await commitSyncUpload(dbHandle.db, adminUser, failChunkCleanupStore, undefined, {
        sessionId: cInit.sessionId,
      });
      expect(cDone.result.status).toBe('committed');
      const pendingChunkRow = await adminPool.query<{ status: string }>(
        `SELECT status FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, adoptedChunkKey]
      );
      expect(pendingChunkRow.rows[0]?.status).toBe('pending');
      await drainStorageBlobDeletions(dbHandle.db, baseSyncStore, tenantId);
      expect(await baseSyncStore.getChunk(adoptedChunkKey)).toBeNull();
    });

    it('fails op on Cookie->token rotation Phase 2 mismatch (R5-P2-01) and schedules GC job on expired session cleanup (R5-P2-02)', async () => {
      // R5-P2-01: Cookie-created session (api_token_id = NULL) completed with API token B
      // when chunk is corrupted MUST transition op to failed/retryable and abort session.
      const folder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `r5p201-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'internal',
        })
      );
      const tokB = await createApiToken(
        dbHandle.db,
        adminUser,
        {
          name: `r5b-${crypto.randomUUID().slice(0, 6)}`,
          scopes: ['files:create'],
          folderIds: [folder.folderId],
          includeSubfolders: true,
          expiresInDays: 30,
        },
        { ipAddress: '127.0.0.1', correlationId: crypto.randomUUID(), idempotencyKey: `r5b-${crypto.randomUUID()}` }
      );
      const payload = Buffer.from(`r5p201-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const opId = crypto.randomUUID();
      const sInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: folder.folderId,
          relativePath: 'r5p201.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (sInit.status !== 'open') throw new Error('expected open');
      await insertLinkedUploadOp({
        opId,
        sessionId: sInit.sessionId,
        folderId: folder.folderId,
        fileName: 'r5p201.txt',
        sha,
        sizeBytes: payload.byteLength,
      });
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: sInit.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const sessRow = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, sInit.sessionId]
      );
      const chunkKey = sessRow.rows[0]!.uploaded_chunks_json['0']!.chunkKey;
      await baseSyncStore.putObject(chunkKey, Buffer.from('corrupted-cookie-to-token', 'utf8'));

      await expect(
        completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
          user: toTokenUser(tokB.apiToken),
          displayName: 'Admin',
          correlationId: crypto.randomUUID(),
          ipAddress: '127.0.0.1',
          sessionId: sInit.sessionId,
          operationId: opId,
        })
      ).rejects.toMatchObject({ status: 422, code: 'CHUNK_HASH_MISMATCH' });

      const opAfter = await adminPool.query<{ status: string; retryable: boolean; failure_code: string | null }>(
        `SELECT status, retryable, failure_code FROM upload_operations WHERE tenant_id = $1 AND operation_id = $2`,
        [tenantId, opId]
      );
      expect(opAfter.rows[0]).toMatchObject({
        status: 'failed',
        retryable: true,
        failure_code: 'CHUNK_HASH_MISMATCH',
      });
      const sessAfter = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, sInit.sessionId]
      );
      expect(sessAfter.rows[0]?.status).toBe('aborted');

      // R5-P2-02: cleanupExpiredSyncUploadSessions forwards boss and outputs queued chunk keys.
      const expPayload = Buffer.from(`r5p202-${crypto.randomUUID()}`, 'utf8');
      const expSha = sha256Hex(expPayload);
      const expInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: folder.folderId,
          relativePath: 'r5p202.txt',
          expectedSha256: expSha,
          totalSizeBytes: expPayload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (expInit.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: expInit.sessionId,
        chunkIndex: 0,
        bytes: expPayload,
        chunkSha256: expSha,
      });
      await adminPool.query(
        `UPDATE sync_upload_sessions SET expires_at = now() - interval '10 minutes' WHERE tenant_id = $1 AND id = $2`,
        [tenantId, expInit.sessionId]
      );
      let gcJobsEnqueued = 0;
      const mockBoss = {
        async send(_q: string, _d: unknown, opts?: { db?: unknown }) {
          if (opts?.db) gcJobsEnqueued += 1;
          return crypto.randomUUID();
        },
      } as unknown as Parameters<typeof reservePrewriteBlobDeletionInTx>[2];
      const outChunkKeys: string[] = [];
      await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        cleanupExpiredSyncUploadSessions(tx, tenantId, 32, undefined, {
          boss: mockBoss,
          outChunkKeys,
        })
      );
      expect(gcJobsEnqueued).toBe(1);
      expect(outChunkKeys.length).toBeGreaterThanOrEqual(1);
      const expRow = await adminPool.query<{ status: string }>(
        `SELECT status FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, outChunkKeys[0]!]
      );
      expect(expRow.rows[0]?.status).toBe('pending');
      await drainStorageBlobDeletions(dbHandle.db, baseSyncStore, tenantId);
      expect(await baseSyncStore.getChunk(outChunkKeys[0]!)).toBeNull();

      // R6-P2-01 & R6-P2-02: if boss.send() fails inside expired-session reclamation TX,
      // the TX MUST roll back (session remains 'open', 0 tombstones inserted) AND
      // handleSyncChunkUploadError MUST NOT delete the chunk object on disk.
      const rbPayload = Buffer.from(`r6rb-${crypto.randomUUID()}`, 'utf8');
      const rbSha = sha256Hex(rbPayload);
      const rbInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: folder.folderId,
          relativePath: 'r6rb.txt',
          expectedSha256: rbSha,
          totalSizeBytes: rbPayload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (rbInit.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: rbInit.sessionId,
        chunkIndex: 0,
        bytes: rbPayload,
        chunkSha256: rbSha,
      });
      const rbSessBefore = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, rbInit.sessionId]
      );
      const rbChunkKey = rbSessBefore.rows[0]!.uploaded_chunks_json['0']!.chunkKey;
      await adminPool.query(
        `UPDATE sync_upload_sessions SET expires_at = now() - interval '10 minutes' WHERE tenant_id = $1 AND id = $2`,
        [tenantId, rbInit.sessionId]
      );
      const failingBoss = {
        async send() {
          throw new Error('simulated pg-boss enqueue failure');
        },
      } as unknown as Parameters<typeof reservePrewriteBlobDeletionInTx>[2];
      await handleSyncChunkUploadError(
        dbHandle.db,
        baseSyncStore,
        adminUser,
        rbInit.sessionId,
        new (await import('../../src/repositories/folder-repository.js')).OltpDomainError(
          'UPLOAD_SESSION_EXPIRED',
          409,
          'expired'
        ),
        failingBoss
      );
      const rbSessAfter = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, rbInit.sessionId]
      );
      expect(rbSessAfter.rows[0]?.status).toBe('open');
      const rbTombstones = await adminPool.query<{ id: string }>(
        `SELECT id FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, rbChunkKey]
      );
      expect(rbTombstones.rows).toHaveLength(0);
      expect(await baseSyncStore.getChunk(rbChunkKey)).not.toBeNull();

      // R7-P2-01: classification rejection audit MUST persist even if GC enqueue fails in handleSyncCommitError.
      const failingGcBoss = {
        async send(queue: string) {
          if (queue === 'oltp.cas.gc') {
            throw new Error('simulated CAS GC queue enqueue failure');
          }
          return crypto.randomUUID();
        },
      } as unknown as Parameters<typeof reservePrewriteBlobDeletionInTx>[2];
      const clsErr = new UploadClassificationRejectedError({
        code: 'CLASSIFICATION_REQUIRED',
        status: 422,
        message: 'classification required',
        folderId: folder.folderId,
        policyVersion: '1',
        decisionReason: 'missing_label',
      });
      await handleSyncCommitError(dbHandle.db, baseSyncStore, failingGcBoss, {
        user: adminUser,
        sessionId: rbInit.sessionId,
        err: clsErr,
        actorIp: '127.0.0.1',
        correlationId: crypto.randomUUID(),
      });
      const clsAudits = await adminPool.query<{ id: string }>(
        `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'upload.classification_rejected' AND target_id = $2`,
        [tenantId, folder.folderId]
      );
      expect(clsAudits.rows).toHaveLength(1);
      const rbSessStillOpen = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, rbInit.sessionId]
      );
      expect(rbSessStillOpen.rows[0]?.status).toBe('open');
      expect(await baseSyncStore.getChunk(rbChunkKey)).not.toBeNull();

      // R7-P3-01: post-collection COMMIT ack-loss in handleSyncChunkUploadError MUST result in 0 deletes.
      let postCollectDeletes = 0;
      const countingStore: SyncObjectStore = {
        ...baseSyncStore,
        async deleteObject(key) {
          postCollectDeletes += 1;
          return baseSyncStore.deleteObject(key);
        },
        async deleteSessionChunks(key) {
          postCollectDeletes += 1;
          return baseSyncStore.deleteSessionChunks(key);
        },
      };
      const realTxFn = dbHandle.db.transaction.bind(dbHandle.db);
      const commitFailDb = new Proxy(dbHandle.db, {
        get(target, prop, receiver) {
          if (prop === 'transaction') {
            return () => {
              const builder = realTxFn();
              return new Proxy(builder, {
                get(bt, bp, br) {
                  if (bp === 'execute') {
                    return async (fn: (tx: unknown) => Promise<unknown>) => {
                      await bt.execute(fn);
                      throw new Error('simulated post-collection COMMIT ack loss');
                    };
                  }
                  const v = Reflect.get(bt, bp, br);
                  return typeof v === 'function' ? v.bind(bt) : v;
                },
              });
            };
          }
          const v = Reflect.get(target, prop, receiver);
          return typeof v === 'function' ? v.bind(target) : v;
        },
      }) as typeof dbHandle.db;
      await handleSyncChunkUploadError(
        commitFailDb,
        countingStore,
        adminUser,
        rbInit.sessionId,
        new OltpDomainError('UPLOAD_SESSION_EXPIRED', 409, 'expired')
      );
      expect(postCollectDeletes).toBe(0);
    });

    it('R8-P3-01: pre-COMMIT rollback after chunk key collection leaves session open, 0 tombstones, and 0 deletes', async () => {
      const folder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `r8-precommit-${crypto.randomUUID().slice(0, 6)}`,
        })
      );
      const payload = Buffer.from(`r8pre-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: folder.folderId,
          relativePath: 'r8pre.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const sessBefore = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, init.sessionId]
      );
      const chunkKey = sessBefore.rows[0]!.uploaded_chunks_json['0']!.chunkKey;
      await adminPool.query(
        `UPDATE sync_upload_sessions SET expires_at = now() - interval '10 minutes' WHERE tenant_id = $1 AND id = $2`,
        [tenantId, init.sessionId]
      );

      let physicalDeletes = 0;
      const countingStore: SyncObjectStore = {
        ...baseSyncStore,
        async deleteObject(key) {
          physicalDeletes += 1;
          return baseSyncStore.deleteObject(key);
        },
        async deleteSessionChunks(key) {
          physicalDeletes += 1;
          return baseSyncStore.deleteSessionChunks(key);
        },
      };
      const collectedKeys: string[] = [];
      const realTxFn = dbHandle.db.transaction.bind(dbHandle.db);
      const preCommitRollbackDb = new Proxy(dbHandle.db, {
        get(target, prop, receiver) {
          if (prop === 'transaction') {
            return () => {
              const builder = realTxFn();
              return new Proxy(builder, {
                get(bt, bp, br) {
                  if (bp === 'execute') {
                    return async (fn: (tx: unknown) => Promise<unknown>) =>
                      bt.execute(async (tx: unknown) => {
                        const res = (await fn(tx)) as { chunkKeys?: string[] } | undefined;
                        if (Array.isArray(res?.chunkKeys)) {
                          collectedKeys.push(...res.chunkKeys);
                        }
                        throw new Error('simulated pre-COMMIT rollback after key collection');
                      });
                  }
                  const v = Reflect.get(bt, bp, br);
                  return typeof v === 'function' ? v.bind(bt) : v;
                },
              });
            };
          }
          const v = Reflect.get(target, prop, receiver);
          return typeof v === 'function' ? v.bind(target) : v;
        },
      }) as typeof dbHandle.db;

      await handleSyncChunkUploadError(
        preCommitRollbackDb,
        countingStore,
        adminUser,
        init.sessionId,
        new OltpDomainError('UPLOAD_SESSION_EXPIRED', 409, 'expired')
      );
      expect(collectedKeys).toContain(chunkKey);
      expect(physicalDeletes).toBe(0);
      const sessAfter = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, init.sessionId]
      );
      expect(sessAfter.rows[0]?.status).toBe('open');
      const tombstones = await adminPool.query<{ id: string }>(
        `SELECT id FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, chunkKey]
      );
      expect(tombstones.rows).toHaveLength(0);
      expect(await baseSyncStore.getChunk(chunkKey)).not.toBeNull();
    });

    it('R8-P2-01: Outbox-only failure in handleSyncCommitError skips session abort and chunk deletion', async () => {
      const folder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `r8-outbox-fail-${crypto.randomUUID().slice(0, 6)}`,
        })
      );
      const payload = Buffer.from(`r8outbox-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: folder.folderId,
          relativePath: 'r8outbox.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const sessBefore = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, init.sessionId]
      );
      const chunkKey = sessBefore.rows[0]!.uploaded_chunks_json['0']!.chunkKey;

      let physicalDeletes = 0;
      const countingStore: SyncObjectStore = {
        ...baseSyncStore,
        async deleteObject(key) {
          physicalDeletes += 1;
          return baseSyncStore.deleteObject(key);
        },
        async deleteSessionChunks(key) {
          physicalDeletes += 1;
          return baseSyncStore.deleteSessionChunks(key);
        },
      };
      const failingOutboxBoss = {
        async send(queue: string) {
          if (queue === 'oltp.outbox.dispatch') {
            throw new Error('simulated outbox queue enqueue failure');
          }
          return crypto.randomUUID();
        },
      } as unknown as Parameters<typeof reservePrewriteBlobDeletionInTx>[2];

      await handleSyncCommitError(dbHandle.db, countingStore, failingOutboxBoss, {
        user: adminUser,
        sessionId: init.sessionId,
        err: new UploadClassificationRejectedError({
          code: 'CLASSIFICATION_REQUIRED',
          status: 422,
          message: 'classification required',
          folderId: folder.folderId,
          policyVersion: '1',
          decisionReason: 'missing_label',
        }),
        actorIp: '127.0.0.1',
        correlationId: crypto.randomUUID(),
      });

      const audits = await adminPool.query<{ id: string }>(
        `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'upload.classification_rejected' AND target_id = $2`,
        [tenantId, folder.folderId]
      );
      expect(audits.rows).toHaveLength(0);
      const outboxRows = await adminPool.query<{ id: string }>(
        `SELECT id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'upload.classification_rejected' AND scope_snapshot_json->>'targetId' = $2`,
        [tenantId, folder.folderId]
      );
      expect(outboxRows.rows).toHaveLength(0);
      const sessAfter = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, init.sessionId]
      );
      expect(sessAfter.rows[0]?.status).toBe('open');
      const tombstones = await adminPool.query<{ id: string }>(
        `SELECT id FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, chunkKey]
      );
      expect(tombstones.rows).toHaveLength(0);
      expect(physicalDeletes).toBe(0);
      expect(await baseSyncStore.getChunk(chunkKey)).not.toBeNull();
    });

    it('R8-P3-02 (Sync): classification rejection persists matching audit + outbox even when GC enqueue fails', async () => {
      const failingGcBoss = {
        async send(queue: string) {
          if (queue === 'oltp.cas.gc') {
            throw new Error('simulated CAS GC queue enqueue failure');
          }
          return crypto.randomUUID();
        },
      } as unknown as Parameters<typeof reservePrewriteBlobDeletionInTx>[2];

      const syncFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `r8-sync-cls-${crypto.randomUUID().slice(0, 6)}`,
        })
      );
      const syncPayload = Buffer.from(`r8sync-${crypto.randomUUID()}`, 'utf8');
      const syncSha = sha256Hex(syncPayload);
      const syncInit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: syncFolder.folderId,
          relativePath: 'r8sync.txt',
          expectedSha256: syncSha,
          totalSizeBytes: syncPayload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (syncInit.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: syncInit.sessionId,
        chunkIndex: 0,
        bytes: syncPayload,
        chunkSha256: syncSha,
      });
      const syncSessBefore = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, syncInit.sessionId]
      );
      const syncChunkKey = syncSessBefore.rows[0]!.uploaded_chunks_json['0']!.chunkKey;
      let syncDeletes = 0;
      const syncCountingStore: SyncObjectStore = {
        ...baseSyncStore,
        async deleteObject(key) {
          syncDeletes += 1;
          return baseSyncStore.deleteObject(key);
        },
        async deleteSessionChunks(key) {
          syncDeletes += 1;
          return baseSyncStore.deleteSessionChunks(key);
        },
      };
      await handleSyncCommitError(dbHandle.db, syncCountingStore, failingGcBoss, {
        user: adminUser,
        sessionId: syncInit.sessionId,
        err: new UploadClassificationRejectedError({
          code: 'CLASSIFICATION_REQUIRED',
          status: 422,
          message: 'classification required',
          folderId: syncFolder.folderId,
          policyVersion: '1',
          decisionReason: 'missing_label',
        }),
        actorIp: '127.0.0.1',
        correlationId: crypto.randomUUID(),
      });
      const syncAudits = await adminPool.query<{ operation_id: string }>(
        `SELECT operation_id FROM audit_logs WHERE tenant_id = $1 AND action = 'upload.classification_rejected' AND target_id = $2`,
        [tenantId, syncFolder.folderId]
      );
      expect(syncAudits.rows).toHaveLength(1);
      const syncOutbox = await adminPool.query<{ operation_id: string }>(
        `SELECT operation_id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'upload.classification_rejected' AND operation_id = $2`,
        [tenantId, syncAudits.rows[0]!.operation_id]
      );
      expect(syncOutbox.rows).toHaveLength(1);
      const syncTombstones = await adminPool.query<{ id: string }>(
        `SELECT id FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, syncChunkKey]
      );
      expect(syncTombstones.rows).toHaveLength(0);
      expect(syncDeletes).toBe(0);
      const syncSessAfter = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, syncInit.sessionId]
      );
      expect(syncSessAfter.rows[0]?.status).toBe('open');
      expect(await baseSyncStore.getChunk(syncChunkKey)).not.toBeNull();
    });

    it('R8-P3-02 (Web): completeWebUploadWithStore classification rejection persists matching audit + outbox even when chunk GC enqueue fails', async () => {
      let chunkGcAttempted = false;
      const failingChunkGcBoss = {
        async send(
          queue: string,
          _data?: unknown,
          opts?: { singletonKey?: string }
        ) {
          if (
            queue === 'oltp.cas.gc' &&
            typeof opts?.singletonKey === 'string' &&
            opts.singletonKey.startsWith('cas-gc-chunks:')
          ) {
            chunkGcAttempted = true;
            throw new Error('simulated CAS chunk GC queue enqueue failure');
          }
          return crypto.randomUUID();
        },
      } as unknown as Parameters<typeof reservePrewriteBlobDeletionInTx>[2];

      const webFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `r8-web-cls-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'unset',
        })
      );
      const { app, adminCookie } = await makeAuthedApp(baseSyncStore, baseNoteStore);
      const webOpId = crypto.randomUUID();
      const webPayload = Buffer.from(`r8web-${crypto.randomUUID()}`, 'utf8');
      const webSha = sha256Hex(webPayload);
      const webInitRes = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: {
          cookie: adminCookie,
          origin: APP_ORIGIN,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId: webFolder.folderId,
          fileName: 'r8web.txt',
          mimeType: 'text/plain',
          sizeBytes: webPayload.byteLength,
          expectedSha256: webSha,
          operationId: webOpId,
        }),
      });
      expect(webInitRes.status).toBe(200);
      const webInitJson = (await webInitRes.json()) as { versionId: string };
      const webSessionId = webInitJson.versionId;
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: webSessionId,
        chunkIndex: 0,
        bytes: webPayload,
        chunkSha256: webSha,
      });
      const policyRes = await app.request(
        `${API_ORIGIN}/api/admin/folder-ai-policies/${webFolder.folderId}`,
        {
          method: 'PUT',
          headers: {
            cookie: adminCookie,
            origin: APP_ORIGIN,
            'idempotency-key': crypto.randomUUID(),
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            expectedVersion: 0,
            classificationRequirement: 'explicit_required',
            unsetFallbackAction: 'reject',
            aiMode: 'disabled',
            autoEnqueueOnUpload: false,
          }),
        }
      );
      expect(policyRes.status).toBe(200);
      const webSessBefore = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, webSessionId]
      );
      const webChunkKey = webSessBefore.rows[0]!.uploaded_chunks_json['0']!.chunkKey;
      let webChunkDeletes = 0;
      const webCountingStore: SyncObjectStore = {
        ...baseSyncStore,
        async deleteObject(key) {
          if (key === webChunkKey) {
            webChunkDeletes += 1;
          }
          return baseSyncStore.deleteObject(key);
        },
        async deleteSessionChunks(key) {
          webChunkDeletes += 1;
          return baseSyncStore.deleteSessionChunks(key);
        },
      };

      await expect(
        completeWebUploadWithStore(dbHandle.db, webCountingStore, failingChunkGcBoss, {
          user: adminUser,
          ipAddress: '127.0.0.1',
          correlationId: crypto.randomUUID(),
          sessionId: webSessionId,
          operationId: webOpId,
        })
      ).rejects.toMatchObject({ status: 422, code: 'CLASSIFICATION_REQUIRED' });

      expect(chunkGcAttempted).toBe(true);

      const webClsAudits = await adminPool.query<{ operation_id: string }>(
        `SELECT operation_id FROM audit_logs WHERE tenant_id = $1 AND action = 'upload.classification_rejected' AND target_id = $2`,
        [tenantId, webFolder.folderId]
      );
      expect(webClsAudits.rows).toHaveLength(1);
      const webClsOutbox = await adminPool.query<{ operation_id: string }>(
        `SELECT operation_id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'upload.classification_rejected' AND operation_id = $2`,
        [tenantId, webClsAudits.rows[0]!.operation_id]
      );
      expect(webClsOutbox.rows).toHaveLength(1);

      const webFailAudits = await adminPool.query<{ operation_id: string }>(
        `SELECT operation_id FROM audit_logs WHERE tenant_id = $1 AND action = 'upload_operation.failed' AND target_id = $2`,
        [tenantId, webOpId]
      );
      expect(webFailAudits.rows).toHaveLength(1);
      const webFailOutbox = await adminPool.query<{ operation_id: string }>(
        `SELECT operation_id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'upload_operation.failed' AND operation_id = $2`,
        [tenantId, webFailAudits.rows[0]!.operation_id]
      );
      expect(webFailOutbox.rows).toHaveLength(1);

      const webOpRow = await adminPool.query<{ status: string; failure_code: string }>(
        `SELECT status, failure_code FROM upload_operations WHERE tenant_id = $1 AND operation_id = $2`,
        [tenantId, webOpId]
      );
      expect(webOpRow.rows[0]).toEqual({
        status: 'failed',
        failure_code: 'CLASSIFICATION_REQUIRED',
      });
      const webSessAfter = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, webSessionId]
      );
      expect(webSessAfter.rows[0]?.status).toBe('open');
      const webTombstones = await adminPool.query<{ id: string }>(
        `SELECT id FROM storage_blob_deletions WHERE tenant_id = $1 AND object_key = $2`,
        [tenantId, webChunkKey]
      );
      expect(webTombstones.rows).toHaveLength(0);
      expect(webChunkDeletes).toBe(0);
      expect(await baseSyncStore.getChunk(webChunkKey)).not.toBeNull();
    });

    it('R8-P1-01: stale session commit cannot complete a failed or re-initialized upload operation', async () => {
      const folder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `r8-stale-op-${crypto.randomUUID().slice(0, 6)}`,
        })
      );
      const { app, adminCookie } = await makeAuthedApp(baseSyncStore, baseNoteStore);
      const opId = crypto.randomUUID();
      const payload = Buffer.from(`r8stale-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);

      const init1Res = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: {
          cookie: adminCookie,
          origin: APP_ORIGIN,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId: folder.folderId,
          fileName: 'r8stale.txt',
          mimeType: 'text/plain',
          sizeBytes: payload.byteLength,
          expectedSha256: sha,
          operationId: opId,
        }),
      });
      expect(init1Res.status).toBe(200);
      const init1Json = (await init1Res.json()) as { versionId: string };
      const s1 = init1Json.versionId;
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: s1,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      // Simulate TX 1 committing operation=failed(retryable=true) while TX 2 GC failed leaving S1 open.
      const marked = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        markUploadOperationFailedInTx(tx, {
          tenantId,
          actorId: adminId,
          operationId: opId,
          sessionId: s1,
          failureCode: 'CHUNK_HASH_MISMATCH',
          retryable: true,
        })
      );
      expect(marked).toBe(true);

      // 1) Direct stale commit on S1 while O is 'failed' MUST reject with 409 UPLOAD_SESSION_CLOSED.
      await expect(
        commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, { sessionId: s1 })
      ).rejects.toMatchObject({ status: 409, code: 'UPLOAD_SESSION_CLOSED' });
      const opAfterFailedReject = await adminPool.query<{
        session_id: string;
        status: string;
        file_id: string | null;
      }>(
        `SELECT session_id, status, file_id FROM upload_operations WHERE tenant_id = $1 AND operation_id = $2`,
        [tenantId, opId]
      );
      expect(opAfterFailedReject.rows[0]).toEqual({
        session_id: s1,
        status: 'failed',
        file_id: null,
      });

      // 2) Re-init the same operationId -> O now points to S2 with status='pending'.
      const init2Res = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: {
          cookie: adminCookie,
          origin: APP_ORIGIN,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId: folder.folderId,
          fileName: 'r8stale.txt',
          mimeType: 'text/plain',
          sizeBytes: payload.byteLength,
          expectedSha256: sha,
          operationId: opId,
        }),
      });
      expect(init2Res.status).toBe(200);
      const init2Json = (await init2Res.json()) as { versionId: string };
      const s2 = init2Json.versionId;
      expect(s2).not.toBe(s1);

      // 3) Stale commit on S1 MUST still reject with 409 UPLOAD_SESSION_CLOSED and NOT touch O/S2.
      await expect(
        commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, { sessionId: s1 })
      ).rejects.toMatchObject({ status: 409, code: 'UPLOAD_SESSION_CLOSED' });
      const opAfterReinitReject = await adminPool.query<{
        session_id: string;
        status: string;
        file_id: string | null;
      }>(
        `SELECT session_id, status, file_id FROM upload_operations WHERE tenant_id = $1 AND operation_id = $2`,
        [tenantId, opId]
      );
      expect(opAfterReinitReject.rows[0]).toEqual({
        session_id: s2,
        status: 'pending',
        file_id: null,
      });
      const s1After = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, s1]
      );
      expect(s1After.rows[0]?.status).not.toBe('committed');
    });

    it('C-12d L3946: completeWebUploadWithStore catch does not abort a Cookie-created session on mismatched API token', async () => {
      const folder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: adminUser.email,
          parentId: rootFolderId,
          name: `c12d-l3946-${crypto.randomUUID().slice(0, 6)}`,
        })
      );
      const payload = Buffer.from(`l3946-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: folder.folderId,
          relativePath: 'l3946.txt',
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const sessBefore = await adminPool.query<{ uploaded_chunks_json: Record<string, { chunkKey: string }> }>(
        `SELECT uploaded_chunks_json FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, init.sessionId]
      );
      const chunkKey = sessBefore.rows[0]!.uploaded_chunks_json['0']!.chunkKey;

      const minted = await createApiToken(
        dbHandle.db,
        adminUser,
        {
          name: `l3946-tok-${crypto.randomUUID().slice(0, 6)}`,
          scopes: ['files:create', 'files:metadata:read'],
          folderIds: [folder.folderId],
          includeSubfolders: false,
          expiresInDays: 7,
        },
        {}
      );
      const tokenBUser: OltpAuthUser = {
        ...adminUser,
        apiToken: {
          id: minted.apiToken.id,
          tokenPrefix: minted.token.slice(0, 12),
          scopes: ['files:create', 'files:metadata:read'],
          folderIds: [folder.folderId],
          includeSubfolders: false,
          expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
        },
      };

      await expect(
        completeWebUploadWithStore(dbHandle.db, baseSyncStore, undefined, {
          user: tokenBUser,
          ipAddress: '127.0.0.1',
          correlationId: crypto.randomUUID(),
          sessionId: init.sessionId,
          operationId: null,
        })
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

      const sessAfter = await adminPool.query<{ status: string }>(
        `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
        [tenantId, init.sessionId]
      );
      expect(sessAfter.rows[0]?.status).toBe('open');
      expect(await baseSyncStore.getChunk(chunkKey)).not.toBeNull();
    });

    it('fails closed on AUDIT_CAPACITY_HALT with zero committed rows and cleaned orphan', async () => {
      const payload = Buffer.from(`halt-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `halt-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });

      const spy = createSpyStores(() => undefined);
      await expect(
        commitSyncUpload(dbHandle.db, adminUser, spy.syncStore, undefined, {
          sessionId: init.sessionId,
          auditCapacityPolicy: { maxPendingCount: 0, enforceWriteHalt: true },
        })
      ).rejects.toMatchObject({ status: 503, code: 'AUDIT_CAPACITY_HALT' });
      expect(spy.writtenSyncKeys).toHaveLength(0);

      const note = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFilesNote(tx, adminUser, {
          folderId: rootFolderId,
          name: `halt-note-${crypto.randomUUID().slice(0, 6)}.nobita.json`,
        })
      );
      if ('denied' in note) throw new Error('unexpected note denial');
      await expect(
        uploadNoteAttachmentWithStore(dbHandle.db, spy.noteStore, adminUser, {
          fileId: note.file.id,
          fileName: 'halt.png',
          declaredMimeType: 'image/png',
          bytes: TINY_PNG,
          idempotencyKey: `halt-att-${crypto.randomUUID()}`,
          requireIdempotencyKey: true,
          auditCapacityPolicy: { maxPendingCount: 0, enforceWriteHalt: true },
        })
      ).rejects.toMatchObject({ status: 503, code: 'AUDIT_CAPACITY_HALT' });
      expect(spy.writtenNoteKeys).toHaveLength(0);
    });

    it('PR 2/2: rejects fs.sync.getObjectSlice inside withTenantTransaction', async () => {
      await expect(
        withTenantTransaction(dbHandle.db, tenantId, async () => {
          await baseSyncStore.getObjectSlice('tenants/any/object', 0, 4);
        })
      ).rejects.toBeInstanceOf(StorageIoInsideTransactionError);
    });

    it('PR 2/2: observes zero idle-in-transaction DB sessions during stalled downloadSyncChunk and Web /api/files/:fileId/content', async () => {
      const payload = Buffer.from(`dl-iso-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `dl-iso-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const committed = await commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, {
        sessionId: init.sessionId,
      });
      if (committed.result.status !== 'committed') throw new Error('expected committed');
      const fileId = committed.result.fileId;

      // 1) downloadSyncChunk stalled inside getObjectSlice
      const syncSliceEntered = createDeferred();
      const syncSliceRelease = createDeferred();
      const stallingSyncStore: SyncObjectStore = {
        ...baseSyncStore,
        async getObjectSlice(key, offset, length, opts) {
          syncSliceEntered.resolve();
          await syncSliceRelease.promise;
          return baseSyncStore.getObjectSlice(key, offset, length, opts);
        },
      };
      const syncDlPromise = downloadSyncChunk(dbHandle.db, adminUser, stallingSyncStore, {
        fileId,
        offset: 0,
        length: payload.byteLength,
      });
      await syncSliceEntered.promise;
      expect(await countIdleInTransaction()).toBe(0);
      syncSliceRelease.resolve();
      const syncRes = await syncDlPromise;
      expect(Buffer.from(syncRes.bytes).toString('utf8')).toBe(payload.toString('utf8'));

      // 2) downloadSyncChunk stalled inside inspect + Web BFF /api/files/:fileId/content stalled inside getObjectSlice + inspect
      const syncInspectEntered = createDeferred();
      const syncInspectRelease = createDeferred();
      const webSliceEntered = createDeferred();
      const webSliceRelease = createDeferred();
      const webInspectEntered = createDeferred();
      const webInspectRelease = createDeferred();
      const stallingWebStore: SyncObjectStore = {
        ...baseSyncStore,
        async getObjectSlice(key, offset, length, opts) {
          webSliceEntered.resolve();
          await webSliceRelease.promise;
          return baseSyncStore.getObjectSlice(key, offset, length, opts);
        },
      };
      const syncBlockingInspector: SyncContentInspector = {
        async inspect() {
          syncInspectEntered.resolve();
          await syncInspectRelease.promise;
          return { allowed: true };
        },
      };
      const blockingInspector: SyncContentInspector = {
        async inspect() {
          webInspectEntered.resolve();
          await webInspectRelease.promise;
          return { allowed: true };
        },
      };
      const dlpRuleId = crypto.randomUUID();
      await adminPool.query(
        `INSERT INTO dlp_rules (id, tenant_id, name, pattern, action, severity, enabled, owner_id)
         VALUES ($1, $2, 'iso-rule', 'SECRET_NEVER_MATCH_XYZ', 'block', 'high', true, $3)`,
        [dlpRuleId, tenantId, adminId]
      );
      try {
        const syncInspectPromise = downloadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
          fileId,
          offset: 0,
          length: payload.byteLength,
          contentInspector: syncBlockingInspector,
        });
        await syncInspectEntered.promise;
        expect(await countIdleInTransaction()).toBe(0);
        syncInspectRelease.resolve();
        const syncInspectRes = await syncInspectPromise;
        expect(Buffer.from(syncInspectRes.bytes).toString('utf8')).toBe(payload.toString('utf8'));

        const app = createOltpApp({
          db: dbHandle.db,
          syncObjectStore: stallingWebStore,
          noteAttachmentStore: baseNoteStore,
          syncContentInspector: blockingInspector,
          allowDevAuth: true,
          devAuthTenantId: tenantId,
          oidc: {
            appOrigin: APP_ORIGIN,
            stateCookieKey: crypto.randomBytes(32).toString('base64'),
            allowInsecureLocalCookies: true,
            providers: [],
          },
        });
        const loginAdmin = await app.request(`${API_ORIGIN}/auth/dev-login`, {
          method: 'POST',
          headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId: adminId }),
        });
        const adminCookie = `files_session_local=${encodeURIComponent(extractCookie(loginAdmin, 'files_session_local')!)}`;

        const webPromise = app.request(`${API_ORIGIN}/api/files/${fileId}/content?intent=download`, {
          method: 'GET',
          headers: { cookie: adminCookie, origin: APP_ORIGIN },
        });
        await webSliceEntered.promise;
        expect(await countIdleInTransaction()).toBe(0);
        webSliceRelease.resolve();

        await webInspectEntered.promise;
        expect(await countIdleInTransaction()).toBe(0);
        webInspectRelease.resolve();

        const webRes = await webPromise;
        expect(webRes.status).toBe(200);
        expect(await webRes.text()).toBe(payload.toString('utf8'));
      } finally {
        await adminPool.query(`DELETE FROM dlp_rules WHERE tenant_id = $1 AND id = $2`, [
          tenantId,
          dlpRuleId,
        ]);
      }
    });

    it('PR 2/2: re-authorizes in Phase 3 for downloadSyncChunk and Web /api/files/:fileId/content on mid-flight revocation, quarantine, DLP change, and object swap', async () => {
      const makeCommittedFile = async (tag: string) => {
        const payload = Buffer.from(`${tag}-${crypto.randomUUID()}`, 'utf8');
        const sha = sha256Hex(payload);
        const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          initSyncUpload(tx, adminUser, {
            folderId: rootFolderId,
            relativePath: `${tag}-${crypto.randomUUID().slice(0, 6)}.txt`,
            expectedSha256: sha,
            totalSizeBytes: payload.byteLength,
            chunkSizeBytes: 4096,
            chunkCount: 1,
          })
        );
        if (init.status !== 'open') throw new Error('expected open');
        await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
          sessionId: init.sessionId,
          chunkIndex: 0,
          bytes: payload,
          chunkSha256: sha,
        });
        const committed = await commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, {
          sessionId: init.sessionId,
        });
        if (committed.result.status !== 'committed') throw new Error('expected committed');
        return { fileId: committed.result.fileId, payload };
      };

      const runWithPause = async (
        fn: (store: SyncObjectStore) => Promise<void>,
        mutateMidFlight: () => Promise<void>
      ) => {
        const entered = createDeferred();
        const release = createDeferred();
        const pausedStore: SyncObjectStore = {
          ...baseSyncStore,
          async getObjectSlice(key, offset, length, opts) {
            const bytes = await baseSyncStore.getObjectSlice(key, offset, length, opts);
            entered.resolve();
            await release.promise;
            return bytes;
          },
        };
        const p = fn(pausedStore);
        await entered.promise;
        await mutateMidFlight();
        release.resolve();
        await p;
      };

      // A) downloadSyncChunk: API token revoked mid-flight -> 401, 0 allowed audits
      {
        const { fileId, payload } = await makeCommittedFile('sync-mid-tok');
        const minted = await createApiToken(
          dbHandle.db,
          adminUser,
          {
            name: `mid-dl-${crypto.randomUUID().slice(0, 6)}`,
            scopes: ['files:content:read'],
            folderIds: [rootFolderId],
            includeSubfolders: true,
            expiresInDays: 7,
          },
          {}
        );
        const tokUser: OltpAuthUser = {
          ...adminUser,
          apiToken: {
            id: minted.apiToken.id,
            tokenPrefix: minted.token.slice(0, 12),
            scopes: ['files:content:read'],
            folderIds: [rootFolderId],
            includeSubfolders: true,
            expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
          },
        };
        await runWithPause(
          async (pausedStore) => {
            await expect(
              downloadSyncChunk(dbHandle.db, tokUser, pausedStore, {
                fileId,
                offset: 0,
                length: payload.byteLength,
              })
            ).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED_OR_REVOKED' });
          },
          async () => {
            await adminPool.query(
              `UPDATE api_tokens SET revoked_at = now() WHERE tenant_id = $1 AND id = $2`,
              [tenantId, minted.apiToken.id]
            );
          }
        );
        const audits = await adminPool.query<{ id: string }>(
          `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'sync.download.allowed' AND target_id = $2`,
          [tenantId, fileId]
        );
        expect(audits.rows).toHaveLength(0);
      }

      // B) downloadSyncChunk: object SHA changed mid-flight -> 409 FILE_VERSION_MISMATCH, 0 audits, 0 outbox
      {
        const { fileId, payload } = await makeCommittedFile('sync-mid-sha');
        await runWithPause(
          async (pausedStore) => {
            await expect(
              downloadSyncChunk(dbHandle.db, adminUser, pausedStore, {
                fileId,
                offset: 0,
                length: payload.byteLength,
              })
            ).rejects.toMatchObject({ status: 409, code: 'FILE_VERSION_MISMATCH' });
          },
          async () => {
            await adminPool.query(
              `UPDATE file_objects SET content_sha256 = $3 WHERE tenant_id = $1 AND file_id = $2`,
              [tenantId, fileId, 'f'.repeat(64)]
            );
          }
        );
        const audits = await adminPool.query<{ id: string }>(
          `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'sync.download.allowed' AND target_id = $2`,
          [tenantId, fileId]
        );
        expect(audits.rows).toHaveLength(0);
        const outbox = await adminPool.query<{ id: string }>(
          `SELECT id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'sync.file.downloaded' AND scope_snapshot_json->>'targetId' = $2`,
          [tenantId, fileId]
        );
        expect(outbox.rows).toHaveLength(0);
      }

      // C) downloadSyncChunk: blocking DLP rule added mid-flight -> 409 OBJECT_VERSION_CHANGED
      {
        const { fileId, payload } = await makeCommittedFile('sync-mid-dlp');
        const ruleId = crypto.randomUUID();
        try {
          await runWithPause(
            async (pausedStore) => {
              await expect(
                downloadSyncChunk(dbHandle.db, adminUser, pausedStore, {
                  fileId,
                  offset: 0,
                  length: payload.byteLength,
                  contentInspector: { async inspect() { return { allowed: true }; } },
                })
              ).rejects.toMatchObject({ status: 409, code: 'OBJECT_VERSION_CHANGED' });
            },
            async () => {
              await adminPool.query(
                `INSERT INTO dlp_rules (id, tenant_id, name, pattern, action, severity, enabled, owner_id)
                 VALUES ($1, $2, 'mid-sync-dlp', 'BLOCK_ME', 'block', 'high', true, $3)`,
                [ruleId, tenantId, adminId]
              );
            }
          );
          const audits = await adminPool.query<{ id: string }>(
            `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'sync.download.allowed' AND target_id = $2`,
            [tenantId, fileId]
          );
          expect(audits.rows).toHaveLength(0);
        } finally {
          await adminPool.query(`DELETE FROM dlp_rules WHERE tenant_id = $1 AND id = $2`, [
            tenantId,
            ruleId,
          ]);
        }
      }

      // C2) downloadSyncChunk: blocking DLP rule removed (required -> not required) mid-flight -> 409 OBJECT_VERSION_CHANGED
      {
        const { fileId, payload } = await makeCommittedFile('sync-mid-dlp-drop');
        const ruleId = crypto.randomUUID();
        await adminPool.query(
          `INSERT INTO dlp_rules (id, tenant_id, name, pattern, action, severity, enabled, owner_id)
           VALUES ($1, $2, 'mid-sync-dlp-drop', 'BLOCK_ME', 'block', 'high', true, $3)`,
          [ruleId, tenantId, adminId]
        );
        try {
          await runWithPause(
            async (pausedStore) => {
              await expect(
                downloadSyncChunk(dbHandle.db, adminUser, pausedStore, {
                  fileId,
                  offset: 0,
                  length: payload.byteLength,
                  contentInspector: { async inspect() { return { allowed: true }; } },
                })
              ).rejects.toMatchObject({ status: 409, code: 'OBJECT_VERSION_CHANGED' });
            },
            async () => {
              await adminPool.query(
                `UPDATE dlp_rules SET enabled = false WHERE tenant_id = $1 AND id = $2`,
                [tenantId, ruleId]
              );
            }
          );
          const audits = await adminPool.query<{ id: string }>(
            `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'sync.download.allowed' AND target_id = $2`,
            [tenantId, fileId]
          );
          expect(audits.rows).toHaveLength(0);
          const outbox = await adminPool.query<{ id: string }>(
            `SELECT id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'sync.file.downloaded' AND scope_snapshot_json->>'targetId' = $2`,
            [tenantId, fileId]
          );
          expect(outbox.rows).toHaveLength(0);
        } finally {
          await adminPool.query(`DELETE FROM dlp_rules WHERE tenant_id = $1 AND id = $2`, [
            tenantId,
            ruleId,
          ]);
        }
      }

      // C3) downloadSyncChunk: object size_bytes changed mid-flight -> 409 FILE_VERSION_MISMATCH
      {
        const { fileId, payload } = await makeCommittedFile('sync-mid-size');
        await runWithPause(
          async (pausedStore) => {
            await expect(
              downloadSyncChunk(dbHandle.db, adminUser, pausedStore, {
                fileId,
                offset: 0,
                length: payload.byteLength,
              })
            ).rejects.toMatchObject({ status: 409, code: 'FILE_VERSION_MISMATCH' });
          },
          async () => {
            await adminPool.query(
              `UPDATE file_objects SET size_bytes = $3 WHERE tenant_id = $1 AND file_id = $2`,
              [tenantId, fileId, String(payload.byteLength + 1)]
            );
          }
        );
        const audits = await adminPool.query<{ id: string }>(
          `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'sync.download.allowed' AND target_id = $2`,
          [tenantId, fileId]
        );
        expect(audits.rows).toHaveLength(0);
        const outbox = await adminPool.query<{ id: string }>(
          `SELECT id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'sync.file.downloaded' AND scope_snapshot_json->>'targetId' = $2`,
          [tenantId, fileId]
        );
        expect(outbox.rows).toHaveLength(0);
      }

      // D) Web BFF /api/files/:fileId/content: quarantine, object swap, and DLP added mid-flight
      const makeWebAppForStore = async (store: SyncObjectStore, inspector?: SyncContentInspector) => {
        const app = createOltpApp({
          db: dbHandle.db,
          syncObjectStore: store,
          noteAttachmentStore: baseNoteStore,
          syncContentInspector: inspector,
          allowDevAuth: true,
          devAuthTenantId: tenantId,
          oidc: {
            appOrigin: APP_ORIGIN,
            stateCookieKey: crypto.randomBytes(32).toString('base64'),
            allowInsecureLocalCookies: true,
            providers: [],
          },
        });
        const loginAdmin = await app.request(`${API_ORIGIN}/auth/dev-login`, {
          method: 'POST',
          headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId: adminId }),
        });
        const adminCookie = `files_session_local=${encodeURIComponent(extractCookie(loginAdmin, 'files_session_local')!)}`;
        return { app, adminCookie };
      };

      // D1) Quarantine mid-flight -> 403 FILE_QUARANTINED, 0 bytes, 0 allowed audits
      {
        const { fileId } = await makeCommittedFile('web-mid-quar');
        await runWithPause(
          async (pausedStore) => {
            const { app, adminCookie } = await makeWebAppForStore(pausedStore);
            const res = await app.request(`${API_ORIGIN}/api/files/${fileId}/content?intent=download`, {
              method: 'GET',
              headers: { cookie: adminCookie, origin: APP_ORIGIN },
            });
            expect(res.status).toBe(403);
            expect((await res.json()) as { code: string }).toMatchObject({ code: 'FILE_QUARANTINED' });
          },
          async () => {
            await adminPool.query(
              `INSERT INTO file_tags (tenant_id, file_id, tag, applied_by) VALUES ($1, $2, 'quarantined', $3)`,
              [tenantId, fileId, adminId]
            );
          }
        );
        const audits = await adminPool.query<{ id: string }>(
          `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'file.downloaded' AND target_id = $2`,
          [tenantId, fileId]
        );
        expect(audits.rows).toHaveLength(0);
      }

      // D2) Object version_id swapped mid-flight -> 409 FILE_VERSION_CHANGED, 0 audits, 0 outbox
      {
        const { fileId } = await makeCommittedFile('web-mid-ver');
        await runWithPause(
          async (pausedStore) => {
            const { app, adminCookie } = await makeWebAppForStore(pausedStore);
            const res = await app.request(`${API_ORIGIN}/api/files/${fileId}/content?intent=download`, {
              method: 'GET',
              headers: { cookie: adminCookie, origin: APP_ORIGIN },
            });
            expect(res.status).toBe(409);
            expect((await res.json()) as { code: string }).toMatchObject({ code: 'FILE_VERSION_CHANGED' });
          },
          async () => {
            await adminPool.query(
              `UPDATE file_objects SET version_id = $3 WHERE tenant_id = $1 AND file_id = $2`,
              [tenantId, fileId, crypto.randomUUID()]
            );
          }
        );
        const audits = await adminPool.query<{ id: string }>(
          `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'file.downloaded' AND target_id = $2`,
          [tenantId, fileId]
        );
        expect(audits.rows).toHaveLength(0);
        const outbox = await adminPool.query<{ id: string }>(
          `SELECT id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'file.downloaded' AND scope_snapshot_json->>'targetId' = $2`,
          [tenantId, fileId]
        );
        expect(outbox.rows).toHaveLength(0);
      }

      // D3) Blocking DLP rule added mid-flight -> 409 OBJECT_VERSION_CHANGED
      {
        const { fileId } = await makeCommittedFile('web-mid-dlp');
        const ruleId = crypto.randomUUID();
        try {
          await runWithPause(
            async (pausedStore) => {
              const { app, adminCookie } = await makeWebAppForStore(pausedStore, {
                async inspect() {
                  return { allowed: true };
                },
              });
              const res = await app.request(`${API_ORIGIN}/api/files/${fileId}/content?intent=download`, {
                method: 'GET',
                headers: { cookie: adminCookie, origin: APP_ORIGIN },
              });
              expect(res.status).toBe(409);
              expect((await res.json()) as { code: string }).toMatchObject({
                code: 'OBJECT_VERSION_CHANGED',
              });
            },
            async () => {
              await adminPool.query(
                `INSERT INTO dlp_rules (id, tenant_id, name, pattern, action, severity, enabled, owner_id)
                 VALUES ($1, $2, 'mid-web-dlp', 'BLOCK_ME', 'block', 'high', true, $3)`,
                [ruleId, tenantId, adminId]
              );
            }
          );
          const audits = await adminPool.query<{ id: string }>(
            `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'file.downloaded' AND target_id = $2`,
            [tenantId, fileId]
          );
          expect(audits.rows).toHaveLength(0);
        } finally {
          await adminPool.query(`DELETE FROM dlp_rules WHERE tenant_id = $1 AND id = $2`, [
            tenantId,
            ruleId,
          ]);
        }
      }

      // D4) Web BFF pinned-version route: file renamed mid-flight (P2-02) -> 409 OBJECT_VERSION_CHANGED, 0 audits, 0 outbox
      {
        const { fileId } = await makeCommittedFile('web-mid-pinned-rename');
        const verRow = await adminPool.query<{ version_id: string }>(
          `SELECT version_id FROM file_objects WHERE tenant_id = $1 AND file_id = $2`,
          [tenantId, fileId]
        );
        const versionId = verRow.rows[0]!.version_id;
        const ruleId = crypto.randomUUID();
        await adminPool.query(
          `INSERT INTO dlp_rules (id, tenant_id, name, pattern, action, severity, enabled, owner_id)
           VALUES ($1, $2, 'mid-web-pinned-rename-dlp', 'BLOCK_ME', 'block', 'high', true, $3)`,
          [ruleId, tenantId, adminId]
        );
        try {
          await runWithPause(
            async (pausedStore) => {
              const { app, adminCookie } = await makeWebAppForStore(pausedStore, {
                async inspect() {
                  return { allowed: true };
                },
              });
              const res = await app.request(
                `${API_ORIGIN}/api/files/${fileId}/versions/${versionId}/content?intent=download`,
                {
                  method: 'GET',
                  headers: { cookie: adminCookie, origin: APP_ORIGIN },
                }
              );
              expect(res.status).toBe(409);
              expect((await res.json()) as { code: string }).toMatchObject({
                code: 'OBJECT_VERSION_CHANGED',
              });
            },
            async () => {
              await adminPool.query(
                `UPDATE files SET name = 'renamed-mid-flight.exe' WHERE tenant_id = $1 AND id = $2`,
                [tenantId, fileId]
              );
            }
          );
          const audits = await adminPool.query<{ id: string }>(
            `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'file.downloaded' AND target_id = $2`,
            [tenantId, fileId]
          );
          expect(audits.rows).toHaveLength(0);
          const outbox = await adminPool.query<{ id: string }>(
            `SELECT id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'file.downloaded' AND scope_snapshot_json->>'targetId' = $2`,
            [tenantId, fileId]
          );
          expect(outbox.rows).toHaveLength(0);
        } finally {
          await adminPool.query(`DELETE FROM dlp_rules WHERE tenant_id = $1 AND id = $2`, [
            tenantId,
            ruleId,
          ]);
        }
      }

      // D5) Web BFF: blocking DLP rule removed (required -> not required) mid-flight -> 409 OBJECT_VERSION_CHANGED
      {
        const { fileId } = await makeCommittedFile('web-mid-dlp-drop');
        const ruleId = crypto.randomUUID();
        await adminPool.query(
          `INSERT INTO dlp_rules (id, tenant_id, name, pattern, action, severity, enabled, owner_id)
           VALUES ($1, $2, 'mid-web-dlp-drop', 'BLOCK_ME', 'block', 'high', true, $3)`,
          [ruleId, tenantId, adminId]
        );
        try {
          await runWithPause(
            async (pausedStore) => {
              const { app, adminCookie } = await makeWebAppForStore(pausedStore, {
                async inspect() {
                  return { allowed: true };
                },
              });
              const res = await app.request(`${API_ORIGIN}/api/files/${fileId}/content?intent=download`, {
                method: 'GET',
                headers: { cookie: adminCookie, origin: APP_ORIGIN },
              });
              expect(res.status).toBe(409);
              expect((await res.json()) as { code: string }).toMatchObject({
                code: 'OBJECT_VERSION_CHANGED',
              });
            },
            async () => {
              await adminPool.query(
                `UPDATE dlp_rules SET enabled = false WHERE tenant_id = $1 AND id = $2`,
                [tenantId, ruleId]
              );
            }
          );
          const audits = await adminPool.query<{ id: string }>(
            `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'file.downloaded' AND target_id = $2`,
            [tenantId, fileId]
          );
          expect(audits.rows).toHaveLength(0);
          const outbox = await adminPool.query<{ id: string }>(
            `SELECT id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'file.downloaded' AND scope_snapshot_json->>'targetId' = $2`,
            [tenantId, fileId]
          );
          expect(outbox.rows).toHaveLength(0);
        } finally {
          await adminPool.query(`DELETE FROM dlp_rules WHERE tenant_id = $1 AND id = $2`, [
            tenantId,
            ruleId,
          ]);
        }
      }
    });

    it('PR 2/2: fails closed on AUDIT_CAPACITY_HALT in Phase 1 with 0 getObjectSlice and 0 inspect calls', async () => {
      const payload = Buffer.from(`dl-halt-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `dl-halt-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const committed = await commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, {
        sessionId: init.sessionId,
      });
      if (committed.result.status !== 'committed') throw new Error('expected committed');
      const fileId = committed.result.fileId;

      let sliceCalls = 0;
      let inspectCalls = 0;
      const countingStore: SyncObjectStore = {
        ...baseSyncStore,
        async getObjectSlice(key, offset, length, opts) {
          sliceCalls += 1;
          return baseSyncStore.getObjectSlice(key, offset, length, opts);
        },
      };
      const countingInspector: SyncContentInspector = {
        async inspect() {
          inspectCalls += 1;
          return { allowed: true };
        },
      };

      const dlpRuleId = crypto.randomUUID();
      await adminPool.query(
        `INSERT INTO dlp_rules (id, tenant_id, name, pattern, action, severity, enabled, owner_id)
         VALUES ($1, $2, 'dl-halt-dlp', 'SECRET_NEVER_MATCH_XYZ', 'block', 'high', true, $3)`,
        [dlpRuleId, tenantId, adminId]
      );
      try {
        // P3-R2-02: Obtain session cookie without hitting download (cold inspection cache),
        // then run halted Sync & Web calls FIRST so cached verdicts cannot mask Phase 1 gating.
        const normalApp = createOltpApp({
          db: dbHandle.db,
          syncObjectStore: countingStore,
          noteAttachmentStore: baseNoteStore,
          syncContentInspector: countingInspector,
          allowDevAuth: true,
          devAuthTenantId: tenantId,
          oidc: {
            appOrigin: APP_ORIGIN,
            stateCookieKey: crypto.randomBytes(32).toString('base64'),
            allowInsecureLocalCookies: true,
            providers: [],
          },
        });
        const loginAdmin = await normalApp.request(`${API_ORIGIN}/auth/dev-login`, {
          method: 'POST',
          headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId: adminId }),
        });
        const adminCookie = `files_session_local=${encodeURIComponent(extractCookie(loginAdmin, 'files_session_local')!)}`;

        await expect(
          downloadSyncChunk(dbHandle.db, adminUser, countingStore, {
            fileId,
            offset: 0,
            length: payload.byteLength,
            contentInspector: countingInspector,
            auditCapacityPolicy: { maxPendingCount: 0, enforceWriteHalt: true },
          })
        ).rejects.toMatchObject({ status: 503, code: 'AUDIT_CAPACITY_HALT' });
        expect(sliceCalls).toBe(0);
        expect(inspectCalls).toBe(0);

        const app = createOltpApp({
          db: dbHandle.db,
          syncObjectStore: countingStore,
          noteAttachmentStore: baseNoteStore,
          syncContentInspector: countingInspector,
          auditCapacityPolicy: { maxPendingCount: 0, enforceWriteHalt: true },
          allowDevAuth: true,
          devAuthTenantId: tenantId,
          oidc: {
            appOrigin: APP_ORIGIN,
            stateCookieKey: crypto.randomBytes(32).toString('base64'),
            allowInsecureLocalCookies: true,
            providers: [],
          },
        });
        const webRes = await app.request(`${API_ORIGIN}/api/files/${fileId}/content?intent=download`, {
          method: 'GET',
          headers: { cookie: adminCookie, origin: APP_ORIGIN },
        });
        expect(webRes.status).toBe(503);
        expect((await webRes.json()) as { code: string }).toMatchObject({ code: 'AUDIT_CAPACITY_HALT' });
        expect(sliceCalls).toBe(0);
        expect(inspectCalls).toBe(0);

        // Positive control without audit halt: prove inspection is actually active for both Sync & Web.
        const normalSync = await downloadSyncChunk(dbHandle.db, adminUser, countingStore, {
          fileId,
          offset: 0,
          length: payload.byteLength,
          contentInspector: countingInspector,
        });
        expect(Buffer.from(normalSync.bytes).toString('utf8')).toBe(payload.toString('utf8'));
        expect(inspectCalls).toBe(1);

        const normalWebRes = await normalApp.request(
          `${API_ORIGIN}/api/files/${fileId}/content?intent=download`,
          {
            method: 'GET',
            headers: { cookie: adminCookie, origin: APP_ORIGIN },
          }
        );
        expect(normalWebRes.status).toBe(200);
        expect(inspectCalls).toBe(2);
      } finally {
        await adminPool.query(`DELETE FROM dlp_rules WHERE tenant_id = $1 AND id = $2`, [
          tenantId,
          dlpRuleId,
        ]);
      }
    });

    it('PR 2/2 (C-12d L5147): Web /api/files/:fileId/content rejects non-active upload_state with 404', async () => {
      const payload = Buffer.from(`nonactive-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `nonactive-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const committed = await commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, {
        sessionId: init.sessionId,
      });
      if (committed.result.status !== 'committed') throw new Error('expected committed');
      const fileId = committed.result.fileId;

      await adminPool.query(
        `UPDATE files SET upload_state = 'pending' WHERE tenant_id = $1 AND id = $2`,
        [tenantId, fileId]
      );
      const { app, adminCookie } = await makeAuthedApp(baseSyncStore, baseNoteStore);
      const res = await app.request(`${API_ORIGIN}/api/files/${fileId}/content?intent=download`, {
        method: 'GET',
        headers: { cookie: adminCookie, origin: APP_ORIGIN },
      });
      expect(res.status).toBe(404);
      expect((await res.json()) as { code: string }).toMatchObject({ code: 'NOT_FOUND' });
    });

    it('P2-R2-01: records exactly 1 denial audit on mid-flight API token revocation (HTTP 401) for both Sync and Web routes', async () => {
      const makeCommittedFile = async (tag: string) => {
        const payload = Buffer.from(`${tag}-${crypto.randomUUID()}`, 'utf8');
        const sha = sha256Hex(payload);
        const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          initSyncUpload(tx, adminUser, {
            folderId: rootFolderId,
            relativePath: `${tag}-${crypto.randomUUID().slice(0, 6)}.txt`,
            expectedSha256: sha,
            totalSizeBytes: payload.byteLength,
            chunkSizeBytes: 4096,
            chunkCount: 1,
          })
        );
        if (init.status !== 'open') throw new Error('expected open');
        await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
          sessionId: init.sessionId,
          chunkIndex: 0,
          bytes: payload,
          chunkSha256: sha,
        });
        const committed = await commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, {
          sessionId: init.sessionId,
        });
        if (committed.result.status !== 'committed') throw new Error('expected committed');
        return { fileId: committed.result.fileId, payload };
      };

      const runCase = async (
        tag: string,
        pathFor: (fileId: string, payloadLen: number) => string,
        allowedAction: string,
        outboxEventType: string
      ) => {
        const { fileId, payload } = await makeCommittedFile(tag);
        const minted = await createApiToken(
          dbHandle.db,
          adminUser,
          {
            name: `${tag}-tok-${crypto.randomUUID().slice(0, 6)}`,
            scopes: ['files:content:read'],
            folderIds: [rootFolderId],
            includeSubfolders: true,
            expiresInDays: 7,
          },
          {}
        );

        const entered = createDeferred();
        const release = createDeferred();
        const pausedStore: SyncObjectStore = {
          ...baseSyncStore,
          async getObjectSlice(key, offset, length, opts) {
            const bytes = await baseSyncStore.getObjectSlice(key, offset, length, opts);
            entered.resolve();
            await release.promise;
            return bytes;
          },
        };
        const app = createOltpApp({
          db: dbHandle.db,
          syncObjectStore: pausedStore,
          noteAttachmentStore: baseNoteStore,
          allowDevAuth: true,
          devAuthTenantId: tenantId,
          oidc: {
            appOrigin: APP_ORIGIN,
            stateCookieKey: crypto.randomBytes(32).toString('base64'),
            allowInsecureLocalCookies: true,
            providers: [],
          },
        });

        const reqPromise = app.request(`${API_ORIGIN}${pathFor(fileId, payload.byteLength)}`, {
          method: 'GET',
          headers: { Authorization: `Bearer ${minted.token}` },
        });
        await entered.promise;
        await adminPool.query(
          `UPDATE api_tokens SET revoked_at = now() WHERE tenant_id = $1 AND id = $2`,
          [tenantId, minted.apiToken.id]
        );
        release.resolve();

        const res = await reqPromise;
        expect(res.status).toBe(401);
        expect((await res.json()) as { code: string }).toMatchObject({
          code: 'TOKEN_EXPIRED_OR_REVOKED',
        });

        const deniedAudits = await adminPool.query<{ id: string }>(
          `SELECT id FROM audit_logs
            WHERE tenant_id = $1
              AND status = 'blocked'
              AND target_id = $2
              AND metadata_json->>'reason' = 'TOKEN_EXPIRED_OR_REVOKED'`,
          [tenantId, fileId]
        );
        expect(deniedAudits.rows).toHaveLength(1);

        const allowedAudits = await adminPool.query<{ id: string }>(
          `SELECT id FROM audit_logs
            WHERE tenant_id = $1
              AND action = $2
              AND target_id = $3`,
          [tenantId, allowedAction, fileId]
        );
        expect(allowedAudits.rows).toHaveLength(0);

        const outbox = await adminPool.query<{ id: string }>(
          `SELECT id FROM outbox_events
            WHERE tenant_id = $1
              AND event_type = $2
              AND scope_snapshot_json->>'targetId' = $3`,
          [tenantId, outboxEventType, fileId]
        );
        expect(outbox.rows).toHaveLength(0);
      };

      await runCase(
        'r2-401-sync',
        (fileId, len) => `/v1/oltp/sync/files/${fileId}/chunks?offset=0&length=${len}`,
        'sync.download.allowed',
        'sync.file.downloaded'
      );
      await runCase(
        'r2-401-web',
        (fileId) => `/api/files/${fileId}/content?intent=download`,
        'file.downloaded',
        'file.downloaded'
      );
    });

    it('P2-R2-02: bounds concurrent outside-TX delivery reads via DeliveryIoLimiter while keeping unrelated DB requests responsive', async () => {
      const payload = Buffer.from(`limit-${crypto.randomUUID()}`, 'utf8');
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `limit-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const committed = await commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, {
        sessionId: init.sessionId,
      });
      if (committed.result.status !== 'committed') throw new Error('expected committed');
      const fileId = committed.result.fileId;

      let activeSlices = 0;
      let maxObservedSlices = 0;
      let enteredCount = 0;
      const twoEntered = createDeferred();
      const releaseSlices = createDeferred();
      const boundedStore: SyncObjectStore = {
        ...baseSyncStore,
        async getObjectSlice(key, offset, length, opts) {
          activeSlices += 1;
          enteredCount += 1;
          maxObservedSlices = Math.max(maxObservedSlices, activeSlices);
          if (enteredCount === 2) twoEntered.resolve();
          try {
            await releaseSlices.promise;
            return await baseSyncStore.getObjectSlice(key, offset, length, opts);
          } finally {
            activeSlices -= 1;
          }
        },
      };
      // Sub-case A (Overflow + unrelated DB responsiveness): long acquire timeout guarantees
      // web4 fails deterministically from queue overflow while sync3 stays queued.
      const overflowLimiter = new DeliveryIoLimiter({
        maxConcurrent: 2,
        maxInFlightBytes: 1024 * 1024,
        maxQueued: 1,
        acquireTimeoutMs: 5_000,
      });
      const overflowApp = createOltpApp({
        db: dbHandle.db,
        syncObjectStore: boundedStore,
        noteAttachmentStore: baseNoteStore,
        deliveryIoLimiter: overflowLimiter,
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        oidc: {
          appOrigin: APP_ORIGIN,
          stateCookieKey: crypto.randomBytes(32).toString('base64'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
      });
      const loginAdmin = await overflowApp.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: adminId }),
      });
      const adminCookie = `files_session_local=${encodeURIComponent(extractCookie(loginAdmin, 'files_session_local')!)}`;

      // Start 2 active deliveries (1 Sync + 1 Web) and wait until both hold permits & stall in Phase 2.
      const sync1 = overflowApp.request(
        `${API_ORIGIN}/v1/oltp/sync/files/${fileId}/chunks?offset=0&length=${payload.byteLength}`,
        { method: 'GET', headers: { cookie: adminCookie } }
      );
      const web1 = overflowApp.request(`${API_ORIGIN}/api/files/${fileId}/content?intent=download`, {
        method: 'GET',
        headers: { cookie: adminCookie, origin: APP_ORIGIN },
      });
      await twoEntered.promise;
      expect(maxObservedSlices).toBe(2);
      expect(await countIdleInTransaction()).toBe(0);

      // 3rd request queues (maxQueued=1); wait until queued so 4th deterministically overflows with 503.
      const sync3 = overflowApp.request(
        `${API_ORIGIN}/v1/oltp/sync/files/${fileId}/chunks?offset=0&length=${payload.byteLength}`,
        { method: 'GET', headers: { cookie: adminCookie } }
      );
      const waitDeadline = Date.now() + 2_000;
      while (overflowLimiter.getStats().queued < 1 && Date.now() < waitDeadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(overflowLimiter.getStats().queued).toBe(1);
      const web4 = await overflowApp.request(`${API_ORIGIN}/api/files/${fileId}/content?intent=download`, {
        method: 'GET',
        headers: { cookie: adminCookie, origin: APP_ORIGIN },
      });
      expect(web4.status).toBe(503);
      expect((await web4.json()) as { code: string }).toMatchObject({
        code: 'DELIVERY_CAPACITY_EXCEEDED',
      });
      // P3-R3-02: prove sync3 is still queued (so web4 failed via overflow, not timeout).
      expect(overflowLimiter.getStats().queued).toBe(1);

      // Unrelated DB request remains immediately responsive while deliveries stall.
      const rootsT0 = Date.now();
      const rootsRes = await overflowApp.request(`${API_ORIGIN}/api/folders/roots`, {
        method: 'GET',
        headers: { cookie: adminCookie },
      });
      expect(rootsRes.status).toBe(200);
      expect(Date.now() - rootsT0).toBeLessThan(1_000);

      releaseSlices.resolve();
      const [res1, res2, res3] = await Promise.all([sync1, web1, sync3]);
      expect(res1.status).toBe(200);
      expect(res2.status).toBe(200);
      expect(res3.status).toBe(200);
      expect(maxObservedSlices).toBe(2);
      expect(overflowLimiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });

      // Sub-case B (Acquire timeout): separate short-timeout limiter proves queued waiter expires with 503.
      const timeoutEntered = createDeferred();
      const timeoutRelease = createDeferred();
      const timeoutStore: SyncObjectStore = {
        ...baseSyncStore,
        async getObjectSlice(key, offset, length, opts) {
          timeoutEntered.resolve();
          await timeoutRelease.promise;
          return baseSyncStore.getObjectSlice(key, offset, length, opts);
        },
      };
      const timeoutLimiter = new DeliveryIoLimiter({
        maxConcurrent: 1,
        maxInFlightBytes: 1024 * 1024,
        maxQueued: 1,
        acquireTimeoutMs: 120,
      });
      const timeoutApp = createOltpApp({
        db: dbHandle.db,
        syncObjectStore: timeoutStore,
        noteAttachmentStore: baseNoteStore,
        deliveryIoLimiter: timeoutLimiter,
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        oidc: {
          appOrigin: APP_ORIGIN,
          stateCookieKey: crypto.randomBytes(32).toString('base64'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
      });
      const activeReq = timeoutApp.request(
        `${API_ORIGIN}/v1/oltp/sync/files/${fileId}/chunks?offset=0&length=${payload.byteLength}`,
        { method: 'GET', headers: { cookie: adminCookie } }
      );
      await timeoutEntered.promise;
      // P3-R4-01: prove the 2nd request actually enters the queue before expiring with 503.
      const timedOutReq = timeoutApp.request(
        `${API_ORIGIN}/api/files/${fileId}/content?intent=download`,
        { method: 'GET', headers: { cookie: adminCookie, origin: APP_ORIGIN } }
      );
      const timeoutQueueDeadline = Date.now() + 2_000;
      while (timeoutLimiter.getStats().queued < 1 && Date.now() < timeoutQueueDeadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(timeoutLimiter.getStats().queued).toBe(1);
      const timedOutRes = await timedOutReq;
      expect(timedOutRes.status).toBe(503);
      expect((await timedOutRes.json()) as { code: string }).toMatchObject({
        code: 'DELIVERY_CAPACITY_EXCEEDED',
      });
      expect(timeoutLimiter.getStats()).toEqual({
        active: 1,
        inFlightBytes: payload.byteLength,
        queued: 0,
      });
      timeoutRelease.resolve();
      const activeRes = await activeReq;
      expect(activeRes.status).toBe(200);
      expect(timeoutLimiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
    });

    it('P3-R2-01: downloadSyncChunk returns 409 FILE_VERSION_MISMATCH when object shrinks below requested offset mid-flight', async () => {
      const payload = Buffer.from('0123456789abcdef', 'utf8'); // 16 bytes
      const sha = sha256Hex(payload);
      const init = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        initSyncUpload(tx, adminUser, {
          folderId: rootFolderId,
          relativePath: `shrink-${crypto.randomUUID().slice(0, 6)}.txt`,
          expectedSha256: sha,
          totalSizeBytes: payload.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      if (init.status !== 'open') throw new Error('expected open');
      await uploadSyncChunk(dbHandle.db, adminUser, baseSyncStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes: payload,
        chunkSha256: sha,
      });
      const committed = await commitSyncUpload(dbHandle.db, adminUser, baseSyncStore, undefined, {
        sessionId: init.sessionId,
      });
      if (committed.result.status !== 'committed') throw new Error('expected committed');
      const fileId = committed.result.fileId;

      const entered = createDeferred();
      const release = createDeferred();
      const pausedStore: SyncObjectStore = {
        ...baseSyncStore,
        async getObjectSlice(key, offset, length, opts) {
          const bytes = await baseSyncStore.getObjectSlice(key, offset, length, opts);
          entered.resolve();
          await release.promise;
          return bytes;
        },
      };
      const dlPromise = downloadSyncChunk(dbHandle.db, adminUser, pausedStore, {
        fileId,
        offset: 8,
        length: 8,
      });
      await entered.promise;
      await adminPool.query(
        `UPDATE file_objects SET size_bytes = '7' WHERE tenant_id = $1 AND file_id = $2`,
        [tenantId, fileId]
      );
      release.resolve();

      await expect(dlPromise).rejects.toMatchObject({
        status: 409,
        code: 'FILE_VERSION_MISMATCH',
      });
      const audits = await adminPool.query<{ id: string }>(
        `SELECT id FROM audit_logs WHERE tenant_id = $1 AND action = 'sync.download.allowed' AND target_id = $2`,
        [tenantId, fileId]
      );
      expect(audits.rows).toHaveLength(0);
      const outbox = await adminPool.query<{ id: string }>(
        `SELECT id FROM outbox_events WHERE tenant_id = $1 AND event_type = 'sync.file.downloaded' AND scope_snapshot_json->>'targetId' = $2`,
        [tenantId, fileId]
      );
      expect(outbox.rows).toHaveLength(0);
    });
  }
);
