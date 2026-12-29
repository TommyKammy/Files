import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sql } from 'kysely';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import type { OltpAuthUser } from '../../src/repositories/authorization-repository.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import {
  createFsSyncObjectStore,
  type SyncObjectStore,
} from '../../src/repositories/sync-object-store.js';
import {
  cleanupExpiredUploadOperations,
  getUploadOperation,
} from '../../src/repositories/upload-operation-repository.js';

function sha256Hex(data: Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_uploadop';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const APP_ORIGIN = 'http://localhost:5173';
const API_ORIGIN = 'http://localhost:8787';

function extractCookie(res: Response, name: string): string | null {
  const header = res.headers.get('set-cookie');
  if (!header) return null;
  const re = new RegExp(`(?:^|,\\s*)${name}=([^;]+)`);
  const match = header.match(re);
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

describe.skipIf(!ADMIN_URL)(
  'Issue #2: Idempotent upload_operations, server SHA-256, and immutable versionId (0017_upload_operations, FORCE RLS 43 tables)',
  () => {
    let adminPool: Pool;
    let dbHandle: OltpDbHandle;
    let tempDir: string;
    let syncStore: SyncObjectStore;
    let app: ReturnType<typeof createOltpApp>;

    const tenantA = `tenant-upop-a-${crypto.randomUUID().slice(0, 8)}`;
    const userAdminA: OltpAuthUser = {
      id: `admin-a-${crypto.randomUUID().slice(0, 6)}`,
      tenantId: tenantA,
      email: 'admin-a@uploadop.test',
      role: 'sys_admin',
      userType: 'member',
      status: 'active',
    };
    const userEditorA: OltpAuthUser = {
      id: `editor-a-${crypto.randomUUID().slice(0, 6)}`,
      tenantId: tenantA,
      email: 'editor-a@uploadop.test',
      role: 'member',
      userType: 'member',
      status: 'active',
    };
    const userPeerA: OltpAuthUser = {
      id: `peer-a-${crypto.randomUUID().slice(0, 6)}`,
      tenantId: tenantA,
      email: 'peer-a@uploadop.test',
      role: 'member',
      userType: 'member',
      status: 'active',
    };

    let folderId = '';
    const cookieByUser = new Map<string, string>();

    function testHeaderAuth(user: OltpAuthUser): Record<string, string> {
      return {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': user.tenantId,
        'X-Oltp-User-Id': user.id,
      };
    }

    function sessionHeaders(user: OltpAuthUser, contentType?: string): Record<string, string> {
      const cookie = cookieByUser.get(user.id);
      if (!cookie) {
        throw new Error(`No dev session cookie seeded for ${user.id}`);
      }
      return {
        Cookie: cookie,
        Origin: APP_ORIGIN,
        ...(contentType ? { 'Content-Type': contentType } : {}),
      };
    }

    function sessionJsonHeaders(user: OltpAuthUser): Record<string, string> {
      return sessionHeaders(user, 'application/json');
    }

    function bffUrl(pathname: string): string {
      return pathname.startsWith('http') ? pathname : `${API_ORIGIN}${pathname}`;
    }

    async function apiReq(pathname: string, init?: RequestInit): Promise<Response> {
      return app.request(bffUrl(pathname), init);
    }

    async function loginAs(userId: string): Promise<string> {
      const res = await apiReq('/auth/dev-login', {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(res.status).toBe(200);
      const token = extractCookie(res, 'files_session_local');
      expect(token).toBeTruthy();
      return `files_session_local=${encodeURIComponent(token!)}`;
    }

    function bearerHeaders(rawToken: string, extra?: Record<string, string>): Record<string, string> {
      return {
        Authorization: `Bearer ${rawToken}`,
        ...extra,
      };
    }

    async function mintToken(
      owner: OltpAuthUser,
      scopes: string[],
      folderIds: string[]
    ): Promise<{ id: string; token: string }> {
      const res = await apiReq('/v1/oltp/api-tokens', {
        method: 'POST',
        headers: { ...testHeaderAuth(owner), 'Idempotency-Key': `tok-${crypto.randomUUID()}` },
        body: JSON.stringify({
          name: `tok-${crypto.randomUUID().slice(0, 6)}`,
          scopes,
          folderIds,
          includeSubfolders: false,
          expiresInDays: 7,
        }),
      });
      expect(res.status).toBe(201);
      const body = (await res.json()) as { token: string; apiToken: { id: string } };
      return { id: body.apiToken.id, token: body.token };
    }

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_URL });
      await runOltpMigrations(adminPool);
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });

      dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD));
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-uploadop-'));
      syncStore = createFsSyncObjectStore(tempDir);
      app = createOltpApp({
        db: dbHandle.db,
        allowTestHeaderAuth: true,
        allowDevAuth: true,
        devAuthTenantId: tenantA,
        syncObjectStore: syncStore,
        oidc: {
          appOrigin: APP_ORIGIN,
          stateCookieKey: crypto.randomBytes(32).toString('base64'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
      });

      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantA, name: 'UploadOp Org A', slug: tenantA })
          .execute();
        for (const u of [userAdminA, userEditorA, userPeerA]) {
          await tx
            .insertInto('users')
            .values({
              id: u.id,
              tenant_id: tenantA,
              email: u.email,
              display_name: u.email,
              role: u.role,
              user_type: u.userType,
              status: 'active',
            })
            .execute();
        }
        const f = await createFolder(tx, {
          tenantId: tenantA,
          actorId: userAdminA.id,
          name: 'UploadOp Root',
          parentId: null,
          idempotencyKey: `upop-root-${crypto.randomUUID()}`,
        });
        folderId = f.folderId;
        await tx
          .updateTable('folders')
          .set({ classification: 'internal' })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', folderId)
          .execute();
        for (const u of [userEditorA, userPeerA]) {
          await tx
            .insertInto('permissions')
            .values({
              id: crypto.randomUUID(),
              tenant_id: tenantA,
              target_type: 'folder',
              target_id: folderId,
              grantee_type: 'user',
              grantee_id: u.id,
              role: 'editor',
              granted_by: userAdminA.id,
            })
            .execute();
        }
      });

      for (const u of [userAdminA, userEditorA, userPeerA]) {
        cookieByUser.set(u.id, await loginAs(u.id));
      }
    });

    afterAll(async () => {
      if (dbHandle) await dbHandle.close();
      if (adminPool) {
        await adminPool.query('DELETE FROM upload_operations WHERE tenant_id = $1', [tenantA]);
        await adminPool.query('DELETE FROM sync_upload_sessions WHERE tenant_id = $1', [tenantA]);
        await adminPool.query('DELETE FROM file_objects WHERE tenant_id = $1', [tenantA]);
        await adminPool.query('DELETE FROM files WHERE tenant_id = $1', [tenantA]);
        await adminPool.query('DELETE FROM tenants WHERE id = $1', [tenantA]);
        await adminPool.end();
      }
      if (tempDir && fs.existsSync(tempDir)) {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('Scenario 1: converges 10 concurrent identical upload-inits, rejects 409 mismatch, and survives API token rotation', async () => {
      const tokA = await mintToken(userEditorA, ['files:create', 'files:content:read'], [folderId]);
      const tokB = await mintToken(userEditorA, ['files:create', 'files:content:read'], [folderId]);
      const opId = crypto.randomUUID();
      const bytes = Buffer.from('scenario-1 concurrent init payload');
      const sha = sha256Hex(bytes);

      const payload = {
        folderId,
        fileName: 'concurrent.txt',
        mimeType: 'text/plain',
        sizeBytes: bytes.byteLength,
        expectedSha256: sha,
        conflictPolicy: 'fail',
        operationId: opId,
      };

      // Fire 10 concurrent identical upload-init calls
      const responses = await Promise.all(
        Array.from({ length: 10 }, () =>
          app.request('/api/files/upload-init', {
            method: 'POST',
            headers: bearerHeaders(tokA.token, { 'Content-Type': 'application/json' }),
            body: JSON.stringify(payload),
          })
        )
      );
      for (const r of responses) {
        expect(r.status).toBe(200);
      }
      const jsons = (await Promise.all(responses.map((r) => r.json()))) as Array<{
        versionId: string;
        operationId: string;
        uploadUrl: string;
        replayed: boolean;
      }>;
      const distinctSessionIds = new Set(jsons.map((j) => j.versionId));
      expect(distinctSessionIds.size).toBe(1);
      expect(jsons.filter((j) => !j.replayed).length).toBe(1);

      const dbCounts = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const ops = await tx
          .selectFrom('upload_operations')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('actor_id', '=', userEditorA.id)
          .where('operation_id', '=', opId)
          .execute();
        const sessions = await tx
          .selectFrom('sync_upload_sessions')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('operation_id', '=', opId)
          .execute();
        return { ops: ops.length, sessions: sessions.length };
      });
      expect(dbCounts).toEqual({ ops: 1, sessions: 1 });

      // Same operationId with different payload -> 409 OPERATION_ID_CONFLICT
      const conflictRes = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: bearerHeaders(tokA.token, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ ...payload, sizeBytes: bytes.byteLength + 1 }),
      });
      expect(conflictRes.status).toBe(409);
      expect(await conflictRes.json()).toMatchObject({ code: 'OPERATION_ID_CONFLICT' });

      const conflictAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'metadata_json'])
          .where('tenant_id', '=', tenantA)
          .where('action', '=', 'upload_operation.failed')
          .where('target_id', '=', opId)
          .execute()
      );
      expect(
        conflictAudit.some(
          (r) =>
            r.status === 'blocked' &&
            (r.metadata_json as { failureCode?: string } | null)?.failureCode === 'OPERATION_ID_CONFLICT'
        )
      ).toBe(true);

      // Token rotation: same actor replays upload-init with tokB -> succeeds & re-binds session
      const rotatedInit = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: bearerHeaders(tokB.token, { 'Content-Type': 'application/json' }),
        body: JSON.stringify(payload),
      });
      expect(rotatedInit.status).toBe(200);
      const rotatedJson = (await rotatedInit.json()) as {
        versionId: string;
        uploadUrl: string;
        replayed: boolean;
      };
      expect(rotatedJson.replayed).toBe(true);
      expect(rotatedJson.versionId).toBe(jsons[0]!.versionId);

      // Finish PUT + complete with rotated token tokB
      const putRes = await app.request(rotatedJson.uploadUrl, {
        method: 'PUT',
        headers: bearerHeaders(tokB.token, { 'Content-Type': 'text/plain' }),
        body: bytes,
      });
      expect(putRes.status).toBe(200);

      const completeRes = await app.request('/api/files/upload-complete', {
        method: 'POST',
        headers: bearerHeaders(tokB.token, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ operationId: opId }),
      });
      expect(completeRes.status).toBe(201);
      const completedJson = (await completeRes.json()) as {
        file: { id: string; classification: string };
        operation: { status: string; result: { versionId: string; sha256: string } };
      };
      expect(completedJson.operation.status).toBe('completed');
      expect(completedJson.operation.result.sha256).toBe(sha);
    });

    it('Scenario 2: survives verifying state and replays upload-complete with zero duplicates', async () => {
      const opId = crypto.randomUUID();
      const bytes = Buffer.from('scenario-2 idempotent complete payload');
      const sha = sha256Hex(bytes);

      const initRes = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          fileName: 'replay.txt',
          mimeType: 'text/plain',
          sizeBytes: bytes.byteLength,
          expectedSha256: sha,
          classification: 'public', // below folder floor 'internal' -> must elevate
          operationId: opId,
        }),
      });
      expect(initRes.status).toBe(200);
      const initJson = (await initRes.json()) as { uploadUrl: string; versionId: string };

      const putRes = await app.request(initJson.uploadUrl, {
        method: 'PUT',
        headers: sessionHeaders(userEditorA, 'text/plain'),
        body: bytes,
      });
      expect(putRes.status).toBe(200);

      // Re-query shows verifying state before complete
      const queryVerifying = await app.request(`/api/upload-operations/${opId}`, {
        headers: sessionHeaders(userEditorA),
      });
      expect(queryVerifying.status).toBe(200);
      const qvJson = (await queryVerifying.json()) as { operation: { status: string } };
      expect(qvJson.operation.status).toBe('verifying');

      const complete1 = await app.request('/api/files/upload-complete', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({ operationId: opId, versionId: initJson.versionId }),
      });
      expect(complete1.status).toBe(201);
      const c1Json = (await complete1.json()) as {
        file: { id: string; classification: string };
        operation: { result: { versionId: string; classification: string } };
        replayed: boolean;
      };
      expect(c1Json.replayed).toBe(false);
      // Folder floor 'internal' wins over requested 'public'
      expect(c1Json.file.classification).toBe('internal');
      expect(c1Json.operation.result.classification).toBe('internal');

      const statsBefore = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const objects = await tx
          .selectFrom('file_objects')
          .select('version_id')
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', c1Json.file.id)
          .execute();
        const audits = await tx
          .selectFrom('audit_logs')
          .select(['id', 'operation_id', 'actor_id', 'target_type', 'target_id', 'status', 'metadata_json'])
          .where('tenant_id', '=', tenantA)
          .where('target_id', '=', c1Json.file.id)
          .where('action', '=', 'sync.upload.committed')
          .execute();
        expect(audits).toHaveLength(1);
        const audit = audits[0]!;
        expect(audit.actor_id).toBe(userEditorA.id);
        expect(audit.target_type).toBe('file');
        expect(audit.target_id).toBe(c1Json.file.id);
        expect(audit.status).toBe('allowed');
        expect(audit.operation_id).toBeTruthy();
        expect(audit.metadata_json).toMatchObject({
          uploadOperationId: opId,
          version: '1',
          versionId: c1Json.operation.result.versionId,
        });
        const outbox = await tx
          .selectFrom('outbox_events')
          .select(['id', 'operation_id', 'sink', 'event_type', 'payload_json'])
          .where('tenant_id', '=', tenantA)
          .where('operation_id', '=', audit.operation_id!)
          .where('sink', '=', 'retraced')
          .execute();
        expect(outbox).toHaveLength(1);
        expect(outbox[0]!.event_type).toBe('sync.file.uploaded');
        expect(outbox[0]!.payload_json).toMatchObject({
          actorId: userEditorA.id,
          fileId: c1Json.file.id,
          uploadOperationId: opId,
          version: '1',
          versionId: c1Json.operation.result.versionId,
        });
        const fileOutboxAll = await tx
          .selectFrom('outbox_events')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('sink', '=', 'retraced')
          .where('event_type', '=', 'sync.file.uploaded')
          .where(sql<string>`payload_json->>'fileId'`, '=', c1Json.file.id)
          .execute();
        expect(fileOutboxAll).toHaveLength(1);
        const changes = await tx
          .selectFrom('sync_changes')
          .select('seq')
          .where('tenant_id', '=', tenantA)
          .where('entity_id', '=', c1Json.file.id)
          .execute();
        const tenantStats = await tx
          .selectFrom('tenant_storage_stats')
          .select(['active_bytes', 'active_file_count'])
          .where('tenant_id', '=', tenantA)
          .where('classification', '=', 'internal')
          .executeTakeFirst();
        return {
          objects: objects.length,
          audits: audits.length,
          auditOperationId: audit.operation_id,
          outbox: outbox.length,
          changes: changes.length,
          activeBytes: tenantStats?.active_bytes,
          activeFileCount: tenantStats?.active_file_count,
        };
      });

      // Replay upload-complete twice -> 200 OK with replayed: true and ZERO duplicate side effects
      const complete2 = await app.request('/api/files/upload-complete', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({ operationId: opId }),
      });
      expect(complete2.status).toBe(200);
      const c2Json = (await complete2.json()) as {
        file: { id: string };
        operation: { result: { versionId: string } };
        replayed: boolean;
      };
      expect(c2Json.replayed).toBe(true);
      expect(c2Json.file.id).toBe(c1Json.file.id);
      expect(c2Json.operation.result.versionId).toBe(c1Json.operation.result.versionId);

      const statsAfter = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const objects = await tx
          .selectFrom('file_objects')
          .select('version_id')
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', c1Json.file.id)
          .execute();
        const audits = await tx
          .selectFrom('audit_logs')
          .select(['id', 'operation_id'])
          .where('tenant_id', '=', tenantA)
          .where('target_id', '=', c1Json.file.id)
          .where('action', '=', 'sync.upload.committed')
          .execute();
        expect(audits).toHaveLength(1);
        expect(audits[0]!.operation_id).toBe(statsBefore.auditOperationId);
        const outbox = await tx
          .selectFrom('outbox_events')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('operation_id', '=', statsBefore.auditOperationId!)
          .where('sink', '=', 'retraced')
          .execute();
        expect(outbox).toHaveLength(1);
        const fileOutboxAll = await tx
          .selectFrom('outbox_events')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('sink', '=', 'retraced')
          .where('event_type', '=', 'sync.file.uploaded')
          .where(sql<string>`payload_json->>'fileId'`, '=', c1Json.file.id)
          .execute();
        expect(fileOutboxAll).toHaveLength(1);
        const changes = await tx
          .selectFrom('sync_changes')
          .select('seq')
          .where('tenant_id', '=', tenantA)
          .where('entity_id', '=', c1Json.file.id)
          .execute();
        const tenantStats = await tx
          .selectFrom('tenant_storage_stats')
          .select(['active_bytes', 'active_file_count'])
          .where('tenant_id', '=', tenantA)
          .where('classification', '=', 'internal')
          .executeTakeFirst();
        return {
          objects: objects.length,
          audits: audits.length,
          auditOperationId: audits[0]!.operation_id,
          outbox: outbox.length,
          changes: changes.length,
          activeBytes: tenantStats?.active_bytes,
          activeFileCount: tenantStats?.active_file_count,
        };
      });
      expect(statsAfter).toEqual(statsBefore);

      // Verify v2 (new_version) upload also records exactly one commit audit + matching Retraced outbox event
      const v2Payload = Buffer.from('idempotent-upload-payload-v2');
      const v2OpId = crypto.randomUUID();
      const v2Init = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          targetFileId: c1Json.file.id,
          fileName: 'idempotent.txt',
          mimeType: 'text/plain',
          sizeBytes: v2Payload.byteLength,
          expectedSha256: sha256Hex(v2Payload),
          expectedBaseVersionId: c1Json.operation.result.versionId,
          conflictPolicy: 'new_version',
          operationId: v2OpId,
        }),
      });
      expect(v2Init.status).toBe(200);
      const v2InitJson = (await v2Init.json()) as { uploadUrl: string };
      expect(
        (
          await app.request(v2InitJson.uploadUrl, {
            method: 'PUT',
            headers: sessionHeaders(userEditorA, 'text/plain'),
            body: v2Payload,
          })
        ).status
      ).toBe(200);
      const v2Complete = await app.request('/api/files/upload-complete', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({ operationId: v2OpId }),
      });
      expect(v2Complete.status).toBe(201);
      const v2Json = (await v2Complete.json()) as {
        operation: { result: { versionId: string } };
      };
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const audits = await tx
          .selectFrom('audit_logs')
          .select(['operation_id', 'actor_id', 'target_type', 'target_id', 'status', 'metadata_json'])
          .where('tenant_id', '=', tenantA)
          .where('target_id', '=', c1Json.file.id)
          .where('action', '=', 'sync.upload.committed')
          .orderBy('created_at', 'asc')
          .execute();
        expect(audits).toHaveLength(2);
        const v2Audit = audits.find(
          (a) =>
            (a.metadata_json as Record<string, unknown> | null)?.versionId ===
            v2Json.operation.result.versionId
        );
        expect(v2Audit).toBeDefined();
        expect(v2Audit!.actor_id).toBe(userEditorA.id);
        expect(v2Audit!.target_type).toBe('file');
        expect(v2Audit!.target_id).toBe(c1Json.file.id);
        expect(v2Audit!.status).toBe('allowed');
        expect(v2Audit!.metadata_json).toMatchObject({
          uploadOperationId: v2OpId,
          version: '2',
          versionId: v2Json.operation.result.versionId,
        });
        const v2Outbox = await tx
          .selectFrom('outbox_events')
          .select(['event_type', 'payload_json'])
          .where('tenant_id', '=', tenantA)
          .where('operation_id', '=', v2Audit!.operation_id!)
          .where('sink', '=', 'retraced')
          .execute();
        expect(v2Outbox).toHaveLength(1);
        expect(v2Outbox[0]!.event_type).toBe('sync.file.uploaded');
        expect(v2Outbox[0]!.payload_json).toMatchObject({
          actorId: userEditorA.id,
          fileId: c1Json.file.id,
          uploadOperationId: v2OpId,
          version: '2',
          versionId: v2Json.operation.result.versionId,
        });
      });
    });

    it('Scenario 3: rejects same-size wrong-content bytes (422 FILE_HASH_MISMATCH) and stale expectedBaseVersionId (409 BASE_VERSION_CONFLICT)', async () => {
      const v1Bytes = Buffer.from('AAAA-version-1');
      const v1Sha = sha256Hex(v1Bytes);
      const op1 = crypto.randomUUID();

      const init1 = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          fileName: 'integrity.txt',
          mimeType: 'text/plain',
          sizeBytes: v1Bytes.byteLength,
          expectedSha256: v1Sha,
          operationId: op1,
        }),
      });
      expect(init1.status).toBe(200);
      const init1Json = (await init1.json()) as { uploadUrl: string };
      expect(
        (
          await app.request(init1Json.uploadUrl, {
            method: 'PUT',
            headers: sessionHeaders(userEditorA, 'text/plain'),
            body: v1Bytes,
          })
        ).status
      ).toBe(200);
      const c1 = await app.request('/api/files/upload-complete', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({ operationId: op1 }),
      });
      expect(c1.status).toBe(201);
      const c1Json = (await c1.json()) as {
        file: { id: string };
        operation: { result: { versionId: string } };
      };
      const fileId = c1Json.file.id;
      const v1VersionId = c1Json.operation.result.versionId;

      // Same-size different content -> 422 FILE_HASH_MISMATCH, prior version stays latest
      const intendedV2 = Buffer.from('BBBB-version-2');
      const wrongSameSize = Buffer.from('CCCC-version-2');
      expect(wrongSameSize.byteLength).toBe(intendedV2.byteLength);
      const opBadHash = crypto.randomUUID();

      const initBad = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          targetFileId: fileId,
          fileName: 'integrity.txt',
          mimeType: 'text/plain',
          sizeBytes: intendedV2.byteLength,
          expectedSha256: sha256Hex(intendedV2),
          expectedBaseVersionId: v1VersionId,
          conflictPolicy: 'new_version',
          operationId: opBadHash,
        }),
      });
      expect(initBad.status).toBe(200);
      const initBadJson = (await initBad.json()) as { uploadUrl: string };
      const badPut = await app.request(initBadJson.uploadUrl, {
        method: 'PUT',
        headers: sessionHeaders(userEditorA, 'text/plain'),
        body: wrongSameSize,
      });
      expect(badPut.status).toBe(422);
      expect(await badPut.json()).toMatchObject({ code: 'FILE_HASH_MISMATCH' });

      const opBadState = await app.request(`/api/upload-operations/${opBadHash}`, {
        headers: sessionHeaders(userEditorA),
      });
      expect(opBadState.status).toBe(200);
      const opBadJson = (await opBadState.json()) as { operation: Record<string, unknown> };
      expect(opBadJson.operation).toMatchObject({
        status: 'failed',
        retryable: true,
        failureCode: 'FILE_HASH_MISMATCH',
      });

      // Stale expectedBaseVersionId -> 409 BASE_VERSION_CONFLICT
      const staleInit = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          targetFileId: fileId,
          fileName: 'integrity.txt',
          mimeType: 'text/plain',
          sizeBytes: intendedV2.byteLength,
          expectedSha256: sha256Hex(intendedV2),
          expectedBaseVersionId: 'stale-version-id',
          conflictPolicy: 'new_version',
          operationId: crypto.randomUUID(),
        }),
      });
      expect(staleInit.status).toBe(409);
      expect(await staleInit.json()).toMatchObject({ code: 'BASE_VERSION_CONFLICT' });

      // Latest content is still v1
      const latestRes = await app.request(`/api/files/${fileId}/content?intent=download`, {
        headers: sessionHeaders(userEditorA),
      });
      expect(latestRes.status).toBe(200);
      expect(Buffer.from(await latestRes.arrayBuffer()).toString('utf8')).toBe('AAAA-version-1');
    });

    it('Scenario 4: retrieves immutable historical v1 bytes by versionId after v2 commit and returns 404 on missing versionId', async () => {
      const v1Bytes = Buffer.from('historical-v1-exact-bytes');
      const v2Bytes = Buffer.from('latest-v2-different-bytes');
      const op1 = crypto.randomUUID();
      const op2 = crypto.randomUUID();

      const i1 = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionHeaders(userEditorA),
          body: JSON.stringify({
            folderId,
            fileName: 'versioned.txt',
            mimeType: 'text/plain',
            sizeBytes: v1Bytes.byteLength,
            expectedSha256: sha256Hex(v1Bytes),
            operationId: op1,
          }),
        })
      ).json()) as { uploadUrl: string };
      await app.request(i1.uploadUrl, {
        method: 'PUT',
        headers: sessionHeaders(userEditorA, 'text/plain'),
        body: v1Bytes,
      });
      const c1 = (await (
        await app.request('/api/files/upload-complete', {
          method: 'POST',
          headers: sessionHeaders(userEditorA),
          body: JSON.stringify({ operationId: op1 }),
        })
      ).json()) as { file: { id: string }; operation: { result: { versionId: string } } };
      const fileId = c1.file.id;
      const v1VersionId = c1.operation.result.versionId;

      const i2 = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionHeaders(userEditorA),
          body: JSON.stringify({
            folderId,
            targetFileId: fileId,
            fileName: 'versioned.txt',
            mimeType: 'text/plain',
            sizeBytes: v2Bytes.byteLength,
            expectedSha256: sha256Hex(v2Bytes),
            expectedBaseVersionId: v1VersionId,
            conflictPolicy: 'new_version',
            operationId: op2,
          }),
        })
      ).json()) as { uploadUrl: string };
      await app.request(i2.uploadUrl, {
        method: 'PUT',
        headers: sessionHeaders(userEditorA, 'text/plain'),
        body: v2Bytes,
      });
      const c2 = (await (
        await app.request('/api/files/upload-complete', {
          method: 'POST',
          headers: sessionHeaders(userEditorA),
          body: JSON.stringify({ operationId: op2 }),
        })
      ).json()) as { operation: { result: { versionId: string } } };
      const v2VersionId = c2.operation.result.versionId;
      expect(v2VersionId).not.toBe(v1VersionId);

      // List versions returns both immutable versionIds and currentVersionId === v2VersionId
      const listRes = await app.request(`/api/files/${fileId}/versions`, {
        headers: sessionHeaders(userEditorA),
      });
      expect(listRes.status).toBe(200);
      const listJson = (await listRes.json()) as {
        currentVersion: number;
        currentVersionId: string;
        versions: Array<{
          versionId: string;
          versionNum: number;
          sizeBytes: number;
          contentSha256: string;
          createdBy: string;
          createdAt: string;
        }>;
      };
      expect(listJson.currentVersion).toBe(2);
      expect(listJson.currentVersionId).toBe(v2VersionId);
      // Assert descending order and exact DTO fields
      expect(listJson.versions.map((v) => v.versionId)).toEqual([v2VersionId, v1VersionId]);
      expect(listJson.versions.map((v) => v.versionNum)).toEqual([2, 1]);
      expect(listJson.versions[1]?.contentSha256).toBe(sha256Hex(v1Bytes));
      expect(listJson.versions[0]?.contentSha256).toBe(sha256Hex(v2Bytes));

      // Content URL & bytes for historical v1 return exact v1 payload
      const urlV1 = await app.request(
        `/api/files/${fileId}/versions/${v1VersionId}/content-url?intent=download`,
        { headers: sessionHeaders(userEditorA) }
      );
      expect(urlV1.status).toBe(200);
      const bytesV1Res = await app.request(
        `/api/files/${fileId}/versions/${v1VersionId}/content?intent=download`,
        { headers: sessionHeaders(userEditorA) }
      );
      expect(bytesV1Res.status).toBe(200);
      expect(sha256Hex(Buffer.from(await bytesV1Res.arrayBuffer()))).toBe(sha256Hex(v1Bytes));

      // Unknown versionId -> 404 FILE_VERSION_NOT_FOUND (never falls back to latest v2)
      const missingId = crypto.randomUUID();
      const missingUrl = await app.request(
        `/api/files/${fileId}/versions/${missingId}/content-url?intent=download`,
        { headers: sessionHeaders(userEditorA) }
      );
      expect(missingUrl.status).toBe(404);
      const missingBytes = await app.request(
        `/api/files/${fileId}/versions/${missingId}/content?intent=download`,
        { headers: sessionHeaders(userEditorA) }
      );
      expect(missingBytes.status).toBe(404);
      expect(await missingBytes.json()).toMatchObject({ code: 'FILE_VERSION_NOT_FOUND' });
    });

    it('Scenario 5: hides operation from other actors and admins (404), omits signedUrl/objectKey, and denies after permission revocation', async () => {
      const opId = crypto.randomUUID();
      const bytes = Buffer.from('private-op-payload');
      const initRes = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          fileName: 'private-op.txt',
          mimeType: 'text/plain',
          sizeBytes: bytes.byteLength,
          operationId: opId,
        }),
      });
      expect(initRes.status).toBe(200);
      const initJson = (await initRes.json()) as { operation: Record<string, unknown> };
      expect(initJson.operation.signedUrl).toBeUndefined();
      expect(initJson.operation.objectKey).toBeUndefined();

      // Another editor -> 404
      expect(
        (
          await app.request(`/api/upload-operations/${opId}`, {
            headers: sessionHeaders(userPeerA),
          })
        ).status
      ).toBe(404);
      // Even sys_admin -> 404 (owner-only)
      expect(
        (
          await app.request(`/v1/oltp/upload-operations/${opId}`, {
            headers: testHeaderAuth(userAdminA),
          })
        ).status
      ).toBe(404);

      // Revoke userEditorA permission on folder -> GET returns 403
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await tx
          .deleteFrom('permissions')
          .where('tenant_id', '=', tenantA)
          .where('target_id', '=', folderId)
          .where('grantee_id', '=', userEditorA.id)
          .execute();
      });
      try {
        const revokedRes = await app.request(`/api/upload-operations/${opId}`, {
          headers: sessionHeaders(userEditorA),
        });
        expect(revokedRes.status).toBe(403);
      } finally {
        await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
          await tx
            .insertInto('permissions')
            .values({
              id: crypto.randomUUID(),
              tenant_id: tenantA,
              target_type: 'folder',
              target_id: folderId,
              grantee_type: 'user',
              grantee_id: userEditorA.id,
              role: 'editor',
              granted_by: userAdminA.id,
            })
            .execute();
        });
      }
    });

    it('Scenario 6: retries expired operation with the same operationId and deletes rows past retention_until', async () => {
      const opId = crypto.randomUUID();
      const bytes = Buffer.from('retry-after-expiry-bytes');
      const payload = {
        folderId,
        fileName: 'expiring.txt',
        mimeType: 'text/plain',
        sizeBytes: bytes.byteLength,
        expectedSha256: sha256Hex(bytes),
        operationId: opId,
      };

      const init1 = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionHeaders(userEditorA),
          body: JSON.stringify(payload),
        })
      ).json()) as { versionId: string };

      // Force session and operation to be expired in DB
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const past = new Date(Date.now() - 60_000);
        await tx
          .updateTable('sync_upload_sessions')
          .set({ expires_at: past })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', init1.versionId)
          .execute();
        await tx
          .updateTable('upload_operations')
          .set({ expires_at: past })
          .where('tenant_id', '=', tenantA)
          .where('operation_id', '=', opId)
          .execute();
        const cleaned = await cleanupExpiredUploadOperations(tx, tenantA);
        expect(cleaned.expiredCount).toBeGreaterThanOrEqual(1);
      });

      const qExpired = await app.request(`/api/upload-operations/${opId}`, {
        headers: sessionHeaders(userEditorA),
      });
      expect(qExpired.status).toBe(200);
      const qExpiredJson = (await qExpired.json()) as { operation: Record<string, unknown> };
      expect(qExpiredJson.operation).toMatchObject({
        status: 'expired',
        retryable: true,
      });

      // Retry with exact same operationId -> allocates new session and succeeds
      const init2 = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionHeaders(userEditorA),
          body: JSON.stringify(payload),
        })
      ).json()) as { versionId: string; uploadUrl: string; replayed: boolean };
      expect(init2.replayed).toBe(false);
      expect(init2.versionId).not.toBe(init1.versionId);

      expect(
        (
          await app.request(init2.uploadUrl, {
            method: 'PUT',
            headers: sessionHeaders(userEditorA, 'text/plain'),
            body: bytes,
          })
        ).status
      ).toBe(200);
      expect(
        (
          await app.request('/api/files/upload-complete', {
            method: 'POST',
            headers: sessionHeaders(userEditorA),
            body: JSON.stringify({ operationId: opId }),
          })
        ).status
      ).toBe(201);

      // Verify retention cleanup removes records past retention_until
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const past = new Date(Date.now() - 1000);
        await tx
          .updateTable('upload_operations')
          .set({ expires_at: past, retention_until: past })
          .where('tenant_id', '=', tenantA)
          .where('operation_id', '=', opId)
          .execute();
        const cleaned = await cleanupExpiredUploadOperations(tx, tenantA);
        expect(cleaned.deletedCount).toBe(1);
        const remaining = await sql<{ count: string }>`
          SELECT count(*)::text AS count FROM upload_operations
          WHERE tenant_id = ${tenantA} AND operation_id = ${opId}
        `.execute(tx);
        expect(Number(remaining.rows[0]?.count ?? '0')).toBe(0);
      });
    });

    it('Scenario 7 (Independent Review Regressions): C-1 deadlock-free, C-2 rotate before complete, H-1/H-2 rename current_version_id, H-3 replay privacy/purge, H-4/M-3 oracles, H-7 classification/authz, M-2 historical MIME & cross-file 404', async () => {
      // Create a second folder (out of scope for single-folder tokens)
      let otherFolderId = '';
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const f2 = await createFolder(tx, {
          tenantId: tenantA,
          actorId: userAdminA.id,
          name: `OtherFolder-${crypto.randomUUID().slice(0, 6)}`,
          parentId: null,
          idempotencyKey: `other-${crypto.randomUUID()}`,
        });
        otherFolderId = f2.folderId;
      });

      // C-2: Real API token rotation AFTER upload-put (`verifying`) and BEFORE upload-complete
      const rotTok1 = await mintToken(userEditorA, ['files:create', 'files:content:read'], [folderId]);
      const opRot = crypto.randomUUID();
      const rotBytes = Buffer.from('token-rotate-between-put-and-complete');
      const rotInit = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: bearerHeaders(rotTok1.token, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          folderId,
          fileName: 'rot-after-put.txt',
          mimeType: 'text/plain',
          sizeBytes: rotBytes.byteLength,
          expectedSha256: sha256Hex(rotBytes),
          operationId: opRot,
        }),
      });
      expect(rotInit.status).toBe(200);
      const rotInitJson = (await rotInit.json()) as { uploadUrl: string };
      expect(
        (
          await app.request(rotInitJson.uploadUrl, {
            method: 'PUT',
            headers: bearerHeaders(rotTok1.token, { 'Content-Type': 'text/plain' }),
            body: rotBytes,
          })
        ).status
      ).toBe(200);
      const rotateRes = await app.request(`/v1/oltp/api-tokens/${rotTok1.id}/rotate`, {
        method: 'POST',
        headers: testHeaderAuth(userEditorA),
      });
      expect(rotateRes.status).toBe(200);
      const rotatedToken = ((await rotateRes.json()) as { token: string }).token;
      const rotComplete = await app.request('/api/files/upload-complete', {
        method: 'POST',
        headers: bearerHeaders(rotatedToken, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ operationId: opRot }),
      });
      expect(rotComplete.status).toBe(201);
      const rotFileId = ((await rotComplete.json()) as { file: { id: string } }).file.id;

      // H-3: Move completed file into out-of-scope otherFolderId & rename -> replay MUST return file: null (no leak!)
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await tx
          .updateTable('files')
          .set({ folder_id: otherFolderId, name: 'moved-secret.txt' })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', rotFileId)
          .execute();
      });
      const replayMoved = await app.request('/api/files/upload-complete', {
        method: 'POST',
        headers: bearerHeaders(rotatedToken, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ operationId: opRot }),
      });
      expect(replayMoved.status).toBe(200);
      const replayMovedJson = (await replayMoved.json()) as { file: unknown; replayed: boolean };
      expect(replayMovedJson.replayed).toBe(true);
      expect(replayMovedJson.file).toBeNull();

      // H-3: Permanently purge file -> replay returns 200 with file: null (never 500!)
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await tx.deleteFrom('file_objects').where('tenant_id', '=', tenantA).where('file_id', '=', rotFileId).execute();
        await tx.deleteFrom('files').where('tenant_id', '=', tenantA).where('id', '=', rotFileId).execute();
      });
      const replayPurged = await app.request('/api/files/upload-complete', {
        method: 'POST',
        headers: bearerHeaders(rotatedToken, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ operationId: opRot }),
      });
      expect(replayPurged.status).toBe(200);
      expect(((await replayPurged.json()) as { file: unknown }).file).toBeNull();

      // H-4 & M-3: `files:create`-only token probing targetFileId gets uniform 403 TOKEN_SCOPE_INSUFFICIENT;
      // out-of-scope token gets 404 on GET /api/upload-operations/:opId
      const createOnlyTok = await mintToken(userEditorA, ['files:create'], [folderId]);
      const probeMissing = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: bearerHeaders(createOnlyTok.token, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          folderId,
          targetFileId: crypto.randomUUID(),
          fileName: 'probe.txt',
          mimeType: 'text/plain',
          sizeBytes: 1,
          conflictPolicy: 'new_version',
        }),
      });
      expect(probeMissing.status).toBe(403);
      expect(await probeMissing.json()).toMatchObject({ code: 'TOKEN_SCOPE_INSUFFICIENT' });

      const otherFolderTok = await mintToken(userAdminA, ['files:create'], [otherFolderId]);
      const oosGet = await app.request(`/api/upload-operations/${opRot}`, {
        headers: bearerHeaders(otherFolderTok.token),
      });
      expect(oosGet.status).toBe(404);

      // C-1: Concurrent upload-put + upload-init replay produces zero 500/40P01 deadlocks
      const opRace = crypto.randomUUID();
      const raceBytes = Buffer.from('deadlock-regression-payload');
      const racePayload = {
        folderId,
        fileName: 'race.txt',
        mimeType: 'text/plain',
        sizeBytes: raceBytes.byteLength,
        expectedSha256: sha256Hex(raceBytes),
        operationId: opRace,
      };
      const raceInit = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionJsonHeaders(userEditorA),
          body: JSON.stringify(racePayload),
        })
      ).json()) as { uploadUrl: string };
      const [putR, replayR] = await Promise.all([
        app.request(raceInit.uploadUrl, {
          method: 'PUT',
          headers: sessionHeaders(userEditorA, 'text/plain'),
          body: raceBytes,
        }),
        app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionJsonHeaders(userEditorA),
          body: JSON.stringify(racePayload),
        }),
      ]);
      expect(putR.status).toBe(200);
      expect(replayR.status).toBe(200);

      // H-2 & M-2 & H-7 & cross-file versionId:
      // Upload v1 as application/pdf -> rename (increments version & current_version_id) ->
      // verify stale v1 rejected (409), new currentVersionId accepted -> upload v2 as text/plain ->
      // verify historical v1 retains application/pdf & cross-file versionId returns 404!
      const pdfBytes = Buffer.from('%PDF-1.4\nhistorical-pdf');
      const opPdf1 = crypto.randomUUID();
      const pdfInit1 = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionJsonHeaders(userEditorA),
          body: JSON.stringify({
            folderId,
            fileName: 'mime-hist-v1.pdf',
            mimeType: 'application/pdf',
            sizeBytes: pdfBytes.byteLength,
            expectedSha256: sha256Hex(pdfBytes),
            operationId: opPdf1,
          }),
        })
      ).json()) as { uploadUrl: string };
      expect(
        (
          await app.request(pdfInit1.uploadUrl, {
            method: 'PUT',
            headers: sessionHeaders(userEditorA, 'application/pdf'),
            body: pdfBytes,
          })
        ).status
      ).toBe(200);
      const pdfC1 = (await (
        await app.request('/api/files/upload-complete', {
          method: 'POST',
          headers: sessionJsonHeaders(userEditorA),
          body: JSON.stringify({ operationId: opPdf1 }),
        })
      ).json()) as { file: { id: string }; operation: { result: { versionId: string } } };
      const pdfFileId = pdfC1.file.id;
      const pdfV1Id = pdfC1.operation.result.versionId;

      // Rename via PATCH /api/files/:fileId -> must advance files.current_version_id!
      const renameRes = await app.request(`/api/files/${pdfFileId}`, {
        method: 'PATCH',
        headers: sessionJsonHeaders(userEditorA),
        body: JSON.stringify({ name: 'mime-hist-renamed.pdf', expectedVersion: 1 }),
      });
      expect(renameRes.status).toBe(200);
      const afterRenameVers = (await (
        await app.request(`/api/files/${pdfFileId}/versions`, {
          headers: sessionHeaders(userEditorA),
        })
      ).json()) as { currentVersion: number; currentVersionId: string };
      expect(afterRenameVers.currentVersion).toBe(2);
      expect(afterRenameVers.currentVersionId).not.toBe(pdfV1Id);

      // Stale v1 baseVersionId fails 409 BASE_VERSION_CONFLICT
      const staleAfterRename = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionJsonHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          targetFileId: pdfFileId,
          fileName: 'mime-hist-renamed.pdf',
          mimeType: 'text/plain',
          sizeBytes: 5,
          expectedBaseVersionId: pdfV1Id,
          conflictPolicy: 'new_version',
        }),
      });
      expect(staleAfterRename.status).toBe(409);

      // H-7: Changing classification via new_version fails closed (400)
      const badClsRes = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionJsonHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          targetFileId: pdfFileId,
          fileName: 'mime-hist-renamed.pdf',
          mimeType: 'text/plain',
          sizeBytes: 5,
          classification: 'confidential',
          expectedBaseVersionId: afterRenameVers.currentVersionId,
          conflictPolicy: 'new_version',
        }),
      });
      expect(badClsRes.status).toBe(400);
      expect(await badClsRes.json()).toMatchObject({
        code: 'CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION',
      });

      // Upload v3 as text/plain using new currentVersionId from after rename
      const txtBytes = Buffer.from('hello');
      const opPdf3 = crypto.randomUUID();
      const pdfInit3 = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionJsonHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          targetFileId: pdfFileId,
          fileName: 'mime-hist-renamed.pdf',
          mimeType: 'text/plain',
          sizeBytes: txtBytes.byteLength,
          expectedSha256: sha256Hex(txtBytes),
          expectedBaseVersionId: afterRenameVers.currentVersionId,
          conflictPolicy: 'new_version',
          operationId: opPdf3,
        }),
      });
      expect(pdfInit3.status).toBe(200);
      const pdfInit3Json = (await pdfInit3.json()) as { uploadUrl: string };
      expect(
        (
          await app.request(pdfInit3Json.uploadUrl, {
            method: 'PUT',
            headers: sessionHeaders(userEditorA, 'text/plain'),
            body: txtBytes,
          })
        ).status
      ).toBe(200);
      expect(
        (
          await app.request('/api/files/upload-complete', {
            method: 'POST',
            headers: sessionJsonHeaders(userEditorA),
            body: JSON.stringify({ operationId: opPdf3 }),
          })
        ).status
      ).toBe(201);

      // M-2: Historical v1 still serves Content-Type: application/pdf!
      const histPdfRes = await app.request(
        `/api/files/${pdfFileId}/versions/${pdfV1Id}/content?intent=download`,
        { headers: sessionHeaders(userEditorA) }
      );
      expect(histPdfRes.status).toBe(200);
      expect(histPdfRes.headers.get('content-type')).toBe('application/pdf');
      expect(sha256Hex(Buffer.from(await histPdfRes.arrayBuffer()))).toBe(sha256Hex(pdfBytes));

      // Cross-file versionId check: pdfV1Id requested on a different file -> 404 FILE_VERSION_NOT_FOUND
      const otherFileOp = crypto.randomUUID();
      const otherFileInit = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionJsonHeaders(userEditorA),
          body: JSON.stringify({
            folderId,
            fileName: 'other-file.txt',
            mimeType: 'text/plain',
            sizeBytes: 3,
            operationId: otherFileOp,
          }),
        })
      ).json()) as { uploadUrl: string };
      await app.request(otherFileInit.uploadUrl, {
        method: 'PUT',
        headers: sessionHeaders(userEditorA, 'text/plain'),
        body: Buffer.from('xyz'),
      });
      const otherFileId = (
        (await (
          await app.request('/api/files/upload-complete', {
            method: 'POST',
            headers: sessionJsonHeaders(userEditorA),
            body: JSON.stringify({ operationId: otherFileOp }),
          })
        ).json()) as { file: { id: string } }
      ).file.id;
      const crossFileRes = await app.request(
        `/api/files/${otherFileId}/versions/${pdfV1Id}/content?intent=download`,
        { headers: sessionHeaders(userEditorA) }
      );
      expect(crossFileRes.status).toBe(404);
      expect(await crossFileRes.json()).toMatchObject({ code: 'FILE_VERSION_NOT_FOUND' });

      // H-7: Authz failure in upload-put transitions operation to failed (retryable: false), NOT expired!
      const opAuthzFail = crypto.randomUUID();
      const authzInit = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionJsonHeaders(userEditorA),
          body: JSON.stringify({
            folderId,
            fileName: 'authz-fail-put.txt',
            mimeType: 'text/plain',
            sizeBytes: 4,
            operationId: opAuthzFail,
          }),
        })
      ).json()) as { uploadUrl: string };
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await tx
          .deleteFrom('permissions')
          .where('tenant_id', '=', tenantA)
          .where('target_id', '=', folderId)
          .where('grantee_id', '=', userEditorA.id)
          .execute();
      });
      try {
        const failPut = await app.request(authzInit.uploadUrl, {
          method: 'PUT',
          headers: sessionHeaders(userEditorA, 'text/plain'),
          body: Buffer.from('data'),
        });
        expect(failPut.status).toBe(403);
      } finally {
        await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
          await tx
            .insertInto('permissions')
            .values({
              id: crypto.randomUUID(),
              tenant_id: tenantA,
              target_type: 'folder',
              target_id: folderId,
              grantee_type: 'user',
              grantee_id: userEditorA.id,
              role: 'editor',
              granted_by: userAdminA.id,
            })
            .execute();
        });
      }
      const afterAuthzFail = await app.request(`/api/upload-operations/${opAuthzFail}`, {
        headers: sessionHeaders(userEditorA),
      });
      expect(afterAuthzFail.status).toBe(200);
      const afterAuthzJson = (await afterAuthzFail.json()) as { operation: Record<string, unknown> };
      expect(afterAuthzJson.operation).toMatchObject({
        status: 'failed',
        retryable: false,
        failureCode: 'FORBIDDEN',
      });
    });

    it('Scenario 8 (Codex PR #43 regressions): outbox enqueue, credential-rebind cleanup fence, long-ext rename, retention enforcement, and historical inspector MIME', async () => {
      // 1. P1 5046635056: transactional outbox_events created for upload_operation.created & upload_operation.failed
      const opOutbox = crypto.randomUUID();
      const initOutboxRes = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionJsonHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          fileName: 'outbox-check.txt',
          mimeType: 'text/plain',
          sizeBytes: 4,
          expectedSha256: sha256Hex(Buffer.from('good')),
          operationId: opOutbox,
        }),
      });
      expect(initOutboxRes.status).toBe(200);
      const initOutboxJson = (await initOutboxRes.json()) as { uploadUrl: string };
      const badPutOutbox = await app.request(initOutboxJson.uploadUrl, {
        method: 'PUT',
        headers: sessionHeaders(userEditorA, 'text/plain'),
        body: Buffer.from('bad!'),
      });
      expect(badPutOutbox.status).toBe(422);
      const outboxEvents = await withTenantTransaction(dbHandle.db, tenantA, async (tx) =>
        tx
          .selectFrom('outbox_events')
          .select(['event_type', 'sink', 'payload_json'])
          .where('tenant_id', '=', tenantA)
          .where(sql<boolean>`payload_json->>'uploadOperationId' = ${opOutbox}`)
          .execute()
      );
      expect(outboxEvents.map((e) => e.event_type)).toEqual(
        expect.arrayContaining(['upload_operation.created', 'upload_operation.failed'])
      );
      expect(outboxEvents.every((e) => e.sink === 'retraced')).toBe(true);

      const opAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'metadata_json'])
          .where('tenant_id', '=', tenantA)
          .where(sql<boolean>`metadata_json->>'uploadOperationId' = ${opOutbox}`)
          .execute()
      );
      const opActions = new Set(opAudits.map((r) => r.action));
      expect(opActions.has('upload_operation.created')).toBe(true);
      expect(opActions.has('upload_operation.failed')).toBe(true);
      expect(
        opAudits.some(
          (r) =>
            r.action === 'upload_operation.failed' &&
            (r.metadata_json as { failureCode?: string } | null)?.failureCode === 'FILE_HASH_MISMATCH'
        )
      ).toBe(true);

      // 2. P2 5046635012: stale token PUT after upload-init replay rebind does NOT abort replacement token's session
      const tokOld = await mintToken(userEditorA, ['files:create'], [folderId]);
      const tokNew = await mintToken(userEditorA, ['files:create'], [folderId]);
      const opFence = crypto.randomUUID();
      const fenceBytes = Buffer.from('fenced-bytes');
      const fencePayload = {
        folderId,
        fileName: 'fence-rebind.txt',
        mimeType: 'text/plain',
        sizeBytes: fenceBytes.byteLength,
        expectedSha256: sha256Hex(fenceBytes),
        operationId: opFence,
      };
      const fenceInit1 = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: bearerHeaders(tokOld.token, { 'Content-Type': 'application/json' }),
          body: JSON.stringify(fencePayload),
        })
      ).json()) as { uploadUrl: string };
      // Rebind session to tokNew via replay
      const fenceInit2 = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: bearerHeaders(tokNew.token, { 'Content-Type': 'application/json' }),
        body: JSON.stringify(fencePayload),
      });
      expect(fenceInit2.status).toBe(200);
      // Stale PUT with tokOld fails 403 but MUST NOT abort tokNew's session or fail opFence
      const stalePut = await app.request(fenceInit1.uploadUrl, {
        method: 'PUT',
        headers: bearerHeaders(tokOld.token, { 'Content-Type': 'text/plain' }),
        body: fenceBytes,
      });
      expect(stalePut.status).toBe(403);
      const opAfterStale = (await (
        await app.request(`/api/upload-operations/${opFence}`, {
          headers: bearerHeaders(tokNew.token),
        })
      ).json()) as { operation: { status: string } };
      expect(opAfterStale.operation.status).toBe('pending');
      // Replacement token tokNew completes cleanly!
      expect(
        (
          await app.request(fenceInit1.uploadUrl, {
            method: 'PUT',
            headers: bearerHeaders(tokNew.token, { 'Content-Type': 'text/plain' }),
            body: fenceBytes,
          })
        ).status
      ).toBe(200);
      expect(
        (
          await app.request('/api/files/upload-complete', {
            method: 'POST',
            headers: bearerHeaders(tokNew.token, { 'Content-Type': 'application/json' }),
            body: JSON.stringify({ operationId: opFence }),
          })
        ).status
      ).toBe(201);

      // 3. P2 5046635046: long-extension conflict-rename stays <= 255 chars and returns 200
      const longName = `a.${'x'.repeat(253)}`;
      const opLong1 = crypto.randomUUID();
      const lInit1 = (await (
        await app.request('/api/files/upload-init', {
          method: 'POST',
          headers: sessionJsonHeaders(userEditorA),
          body: JSON.stringify({
            folderId,
            fileName: longName,
            mimeType: 'text/plain',
            sizeBytes: 2,
            operationId: opLong1,
          }),
        })
      ).json()) as { uploadUrl: string };
      await app.request(lInit1.uploadUrl, {
        method: 'PUT',
        headers: sessionHeaders(userEditorA, 'text/plain'),
        body: Buffer.from('ok'),
      });
      expect(
        (
          await app.request('/api/files/upload-complete', {
            method: 'POST',
            headers: sessionJsonHeaders(userEditorA),
            body: JSON.stringify({ operationId: opLong1 }),
          })
        ).status
      ).toBe(201);
      const lInit2 = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionJsonHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          fileName: longName,
          mimeType: 'text/plain',
          sizeBytes: 2,
          conflictPolicy: 'rename',
        }),
      });
      expect(lInit2.status).toBe(200);

      // 4. P2 5046635034: past-retention operation returns 404 and is purged on upload-init
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const past = new Date(Date.now() - 1000);
        await tx
          .updateTable('upload_operations')
          .set({ expires_at: past, retention_until: past })
          .where('tenant_id', '=', tenantA)
          .where('operation_id', '=', opFence)
          .execute();
      });
      const pastGet = await app.request(`/api/upload-operations/${opFence}`, {
        headers: sessionHeaders(userEditorA),
      });
      expect(pastGet.status).toBe(404);
      // Next upload-init runs production maintenance cleanup and removes opFence row
      const trigRes = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionJsonHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          fileName: 'trigger-cleanup.txt',
          mimeType: 'text/plain',
          sizeBytes: 1,
        }),
      });
      expect(trigRes.status).toBe(200);
      const goneCount = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const rows = await tx
          .selectFrom('upload_operations')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('operation_id', '=', opFence)
          .execute();
        return rows.length;
      });
      expect(goneCount).toBe(0);

      // 5. P2 5046635020: historical delivery passes stored objRow.mime_type to syncContentInspector
      const seenMimeTypes: string[] = [];
      const inspectedApp = createOltpApp({
        db: dbHandle.db,
        allowTestHeaderAuth: true,
        allowDevAuth: true,
        devAuthTenantId: tenantA,
        syncObjectStore: syncStore,
        oidc: {
          appOrigin: APP_ORIGIN,
          stateCookieKey: crypto.randomBytes(32).toString('base64'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
        syncContentInspector: {
          async inspect(input) {
            seenMimeTypes.push(input.mimeType);
            return input.mimeType === 'application/pdf'
              ? { allowed: true }
              : { allowed: false, code: 'DLP_UNSUPPORTED_FORMAT', message: 'unexpected mime' };
          },
        },
      });
      let histInsFileId = '';
      const histInsV1Id = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        histInsFileId = crypto.randomUUID();
        const pdf = Buffer.from('%PDF-1.4\ninspected-v1');
        const txt = Buffer.from('v2-bin');
        const k1 = `${tenantA}/${histInsFileId}/v1.pdf`;
        const k2 = `${tenantA}/${histInsFileId}/v2.bin`;
        await syncStore.putObject(k1, pdf);
        await syncStore.putObject(k2, txt);
        await tx
          .insertInto('files')
          .values({
            id: histInsFileId,
            tenant_id: tenantA,
            folder_id: folderId,
            name: 'inspected-hist.pdf',
            extension: 'pdf',
            mime_type: 'application/octet-stream',
            size_bytes: String(txt.byteLength),
            classification: 'internal',
            upload_state: 'active',
            current_version_id: crypto.randomUUID(),
            version: '2',
            created_by: userEditorA.id,
            updated_by: userEditorA.id,
          })
          .execute();
        await tx
          .insertInto('file_objects')
          .values([
            {
              tenant_id: tenantA,
              file_id: histInsFileId,
              file_version: '1',
              version_id: histInsV1Id,
              mime_type: 'application/pdf',
              object_key: k1,
              content_sha256: sha256Hex(pdf),
              size_bytes: String(pdf.byteLength),
              created_by: userEditorA.id,
            },
            {
              tenant_id: tenantA,
              file_id: histInsFileId,
              file_version: '2',
              version_id: crypto.randomUUID(),
              mime_type: 'application/octet-stream',
              object_key: k2,
              content_sha256: sha256Hex(txt),
              size_bytes: String(txt.byteLength),
              created_by: userEditorA.id,
            },
          ])
          .execute();
        await tx
          .insertInto('dlp_rules')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            name: 'block-secret-hist-test',
            pattern: 'NEVER_MATCH_SECRET',
            action: 'block',
            severity: 'high',
            owner_id: userAdminA.id,
            enabled: true,
          })
          .execute();
      });
      const insRes = await inspectedApp.request(
        `/api/files/${histInsFileId}/versions/${histInsV1Id}/content?intent=download`,
        { headers: sessionHeaders(userEditorA) }
      );
      expect(insRes.status).toBe(200);
      expect(seenMimeTypes).toEqual(['application/pdf']);
    });

    it('Issue #51 Batch B-1: rejects inactive user and stale/out-of-scope/revoked API tokens in getUploadOperation', async () => {
      const otherFolder = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        createFolder(tx, {
          tenantId: tenantA,
          actorId: userEditorA.id,
          actorEmail: userEditorA.email,
          parentId: null,
          name: `OtherOp-${crypto.randomUUID().slice(0, 6)}`,
        })
      );
      const opId = crypto.randomUUID();
      const bodyBytes = Buffer.from('op-guard-bytes');
      const initRes = await app.request('/api/files/upload-init', {
        method: 'POST',
        headers: sessionHeaders(userEditorA),
        body: JSON.stringify({
          folderId,
          fileName: 'op-guard.txt',
          mimeType: 'text/plain',
          sizeBytes: bodyBytes.byteLength,
          expectedSha256: sha256Hex(bodyBytes),
          operationId: opId,
        }),
      });
      expect(initRes.status).toBe(200);

      // upload-operation-repository.ts:121 — suspended user rejected with 401 UNAUTHORIZED
      const suspId = `u-susp-op-${crypto.randomUUID().slice(0, 6)}`;
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .insertInto('users')
          .values({
            id: suspId,
            tenant_id: tenantA,
            email: `${suspId}@example.test`,
            display_name: 'Susp Op',
            role: 'member',
            user_type: 'member',
            status: 'suspended',
          })
          .execute()
      );
      await expect(
        getUploadOperation(
          dbHandle.db,
          {
            id: suspId,
            tenantId: tenantA,
            email: `${suspId}@example.test`,
            role: 'member',
            userType: 'member',
            status: 'active',
          },
          opId
        )
      ).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });

      // Mint a files:create token scoped ONLY to otherFolder.folderId
      const otherTok = await mintToken(userEditorA, ['files:create'], [otherFolder.folderId]);
      const staleInMemTokenUser: OltpAuthUser = {
        ...userEditorA,
        apiToken: {
          id: otherTok.id,
          tokenPrefix: otherTok.token.slice(0, 12),
          scopes: ['files:create'],
          folderIds: [folderId],
          includeSubfolders: false,
          expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
        },
      };

      // upload-operation-repository.ts:451,452 — out-of-scope token masked as 404 UPLOAD_OPERATION_NOT_FOUND
      await expect(
        getUploadOperation(dbHandle.db, staleInMemTokenUser, opId)
      ).rejects.toMatchObject({ status: 404, code: 'UPLOAD_OPERATION_NOT_FOUND' });

      // upload-operation-repository.ts:442,451,452 — revoked DB token with stale in-memory token rejected 401
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .updateTable('api_tokens')
          .set({ revoked_at: new Date() })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', otherTok.id)
          .execute()
      );
      await expect(
        getUploadOperation(dbHandle.db, staleInMemTokenUser, opId)
      ).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED_OR_REVOKED' });
    });
  }
);
