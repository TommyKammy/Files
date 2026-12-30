import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RULE_SCHEMA, SEMANTICS_STRICT_1 } from '@draflow/rules';
import { Pool } from 'pg';
import { sql, type Kysely } from 'kysely';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { up as runMigration0020Up } from '../../src/db/migrations/0020_concurrency_versions.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import {
  createFsSyncObjectStore,
  type SyncObjectStore,
} from '../../src/repositories/sync-object-store.js';
import {
  bumpUserPermissionEpoch,
  enforceDlpRuleUpdate,
  enforceTenantPolicyUpdate,
} from '../../src/repositories/governance-repository.js';
import type { AiModelRuntime } from '../../src/domain/ai-egress-guard.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_concurrency_test';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const APP_ORIGIN = 'http://127.0.0.1:3000';

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function sha256Hex(bytes: Buffer | string): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

describe.skipIf(!ADMIN_URL)(
  'Issue #47 (C-06d): mandatory optimistic concurrency, approval target pinning, and precondition_fixed races',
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
      dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD), { max: 8 });
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-c06d-'));
      objectStore = createFsSyncObjectStore(tmpDir);
    });

    afterAll(async () => {
      await dbHandle?.close();
      await adminPool?.end();
      if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it('enforces all 34 version_required routes (omit->400, stale->409, match->2xx) with 0 side effects on reject, allows new-file creation without version, blocks tampered approval commit, and serializes precondition_fixed races', async () => {
      const tenantId = `tenant-c06d-${crypto.randomUUID().slice(0, 8)}`;
      const sysAdminId = crypto.randomUUID();
      const secAdminId = crypto.randomUUID();
      const memberId = crypto.randomUUID();
      const stateCookieKey = crypto.randomBytes(32).toString('hex');

      const aiRuntime: AiModelRuntime = {
        registry: {
          routes: [
            {
              id: 'local-default',
              zone: 'local_closed',
              baseUrl: 'http://127.0.0.1:11434',
              model: 'llama3.2',
              allowPrivateNetwork: true,
            },
          ],
          fallbackOrder: {},
        },
        planForScope(dataScope) {
          return { dataScope, allowedRoutes: [], blockedReason: null };
        },
        async classify(input) {
          return {
            routeId: 'local-default',
            zone: 'local_closed',
            model: 'llama3.2',
            dataScope: input.dataScope,
            suggestedLabel: 'internal',
            confidence: 0.6,
            reason: 'synthetic',
          };
        },
      };

      const app = createOltpApp({
        db: dbHandle.db,
        allowTestHeaderAuth: true,
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        syncObjectStore: objectStore,
        aiRuntime,
        oidc: {
          appOrigin: APP_ORIGIN,
          stateCookieKey: Buffer.from(stateCookieKey, 'hex').toString('base64'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
      });

      const oltpHeaders = (uid: string, extra?: Record<string, string>) => ({
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': uid,
        ...(extra ?? {}),
      });

      const loginCookie = async (uid: string): Promise<string> => {
        const res = await app.request(`${APP_ORIGIN}/auth/dev-login`, {
          method: 'POST',
          headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId: uid }),
        });
        expect(res.status).toBe(200);
        const setCookie = res.headers.get('set-cookie') ?? '';
        const match = setCookie.match(/files_session_local=([^;]+)/);
        expect(match?.[1]).toBeTruthy();
        return `files_session_local=${match![1]}`;
      };

      const webHeaders = (cookie: string) => ({
        Cookie: cookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        'Idempotency-Key': crypto.randomUUID(),
      });

      const countAllowedAuditAndOutbox = async () =>
        withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
          const audit = await tx
            .selectFrom('audit_logs')
            .select(sql<number>`count(*)::int`.as('cnt'))
            .where('tenant_id', '=', tenantId)
            .where('status', '=', 'allowed')
            .executeTakeFirstOrThrow();
          const outbox = await tx
            .selectFrom('outbox_events')
            .select(sql<number>`count(*)::int`.as('cnt'))
            .where('tenant_id', '=', tenantId)
            .executeTakeFirstOrThrow();
          return { audit: audit.cnt, outbox: outbox.cnt };
        });

      const assertNoSideEffects = async (
        label: string,
        before: { audit: number; outbox: number },
        fn: () => Response | Promise<Response>,
        expectedStatus: number,
        expectedCode: string,
        readTargetState: () => Promise<unknown>
      ): Promise<Record<string, unknown>> => {
        const beforeState = await readTargetState();
        const res = await fn();
        const text = await res.text();
        expect(res.status, `${label} status (${text})`).toBe(expectedStatus);
        const json = JSON.parse(text) as Record<string, unknown>;
        expect(json.code, `${label} code`).toBe(expectedCode);
        const after = await countAllowedAuditAndOutbox();
        expect(after, `${label} audit/outbox unchanged`).toEqual(before);
        expect(await readTargetState(), `${label} target row unchanged`).toEqual(beforeState);
        return json;
      };

      // Seed tenant, users, tenant_policy, and dlp_rule
      const dlpRuleId = `dlp-${crypto.randomUUID().slice(0, 8)}`;
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'C-06d Tenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: sysAdminId,
              tenant_id: tenantId,
              email: 'sys@c06d.test',
              display_name: 'Sys Admin',
              role: 'sys_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: secAdminId,
              tenant_id: tenantId,
              email: 'sec@c06d.test',
              display_name: 'Sec Admin',
              role: 'sec_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: memberId,
              tenant_id: tenantId,
              email: 'member@c06d.test',
              display_name: 'Member',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
          ])
          .execute();
        await tx
          .insertInto('tenant_policies')
          .values({ tenant_id: tenantId, max_link_expiration_days: 30, updated_by: sysAdminId })
          .execute();
        await tx
          .insertInto('dlp_rules')
          .values({
            id: dlpRuleId,
            tenant_id: tenantId,
            name: 'Initial Rule',
            pattern: 'TOKEN_[0-9]+',
            action: 'alert',
            severity: 'low',
            enabled: true,
            owner_id: secAdminId,
          })
          .execute();
      });

      const sysCookie = await loginCookie(sysAdminId);
      const secCookie = await loginCookie(secAdminId);

      // Seed folders (rootFolder -> dstFolder, moveFolder)
      const rootFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: sysAdminId,
          name: 'Root',
          parentId: null,
          classification: 'public',
        })
      );
      const dstFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: sysAdminId,
          name: 'Dst',
          parentId: null,
          classification: 'public',
        })
      );
      const mvFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: sysAdminId,
          name: 'Movable',
          parentId: null,
          classification: 'public',
        })
      );

      const uploadNewFile = async (
        fileName: string,
        content: string,
        conflictPolicy: 'fail' | 'rename' = 'fail'
      ) => {
        const bytes = Buffer.from(content, 'utf8');
        const initRes = await app.request(`${APP_ORIGIN}/api/files/upload-init`, {
          method: 'POST',
          headers: webHeaders(sysCookie),
          body: JSON.stringify({
            folderId: rootFolder.folderId,
            fileName,
            mimeType: 'text/plain',
            sizeBytes: bytes.byteLength,
            conflictPolicy,
            expectedSha256: sha256Hex(bytes),
          }),
        });
        expect(initRes.status).toBe(200);
        const init = (await initRes.json()) as {
          fileId: string;
          versionId: string;
          uploadUrl: string;
        };
        expect(
          (
            await app.request(`${APP_ORIGIN}${init.uploadUrl}`, {
              method: 'PUT',
              headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
              body: bytes,
            })
          ).status
        ).toBe(200);
        const compRes = await app.request(`${APP_ORIGIN}/api/files/upload-complete`, {
          method: 'POST',
          headers: webHeaders(sysCookie),
          body: JSON.stringify({ fileId: init.fileId, versionId: init.versionId }),
        });
        expect(compRes.status).toBe(201);
        const compJson = (await compRes.json()) as { file: { id: string } };
        const realFileId = compJson.file.id;
        const versRes = await app.request(`${APP_ORIGIN}/api/files/${realFileId}/versions`, {
          headers: { Cookie: sysCookie },
        });
        const versText = await versRes.text();
        expect(versRes.status, `versions status (${versText})`).toBe(200);
        const vers = JSON.parse(versText) as {
          currentVersion: number;
          currentVersionId: string;
        };
        return {
          fileId: realFileId,
          versionId: vers.currentVersionId,
          version: vers.currentVersion,
        };
      };

      // --- 1. New file creation requires NO version (fail & rename & sync new path) ---
      const file1 = await uploadNewFile('alpha.txt', 'v1-content', 'fail');
      const fileRenameNew = await uploadNewFile('beta.txt', 'beta-v1', 'rename');
      expect(fileRenameNew.version).toBe(1);

      const syncNewBytes = Buffer.from('sync-new-file');
      const syncNewRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'sync-fresh.txt',
          expectedSha256: sha256Hex(syncNewBytes),
          totalSizeBytes: syncNewBytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      const syncNewText = await syncNewRes.text();
      expect(syncNewRes.status, `syncNewRes (${syncNewText})`).toBe(201);

      const readFileRow = (fid: string) =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('files').select(['id', 'name', 'version', 'classification', 'current_version_id', 'deleted_at']).where('tenant_id', '=', tenantId).where('id', '=', fid).executeTakeFirst()
        );
      const readFolderRow = (fid: string) =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('folders').select(['id', 'name', 'parent_id', 'version', 'deleted_at']).where('tenant_id', '=', tenantId).where('id', '=', fid).executeTakeFirst()
        );
      const readPolicyRow = (fid: string) =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('folder_ai_policies').select(['policy_version', 'ai_mode']).where('tenant_id', '=', tenantId).where('folder_id', '=', fid).executeTakeFirst()
        );

      // --- 2. Conditional upload routes (new_version / overwrite & sync expectedFileId) ---
      let snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects(
        'POST /api/files/upload-init new_version omit',
        snap,
        () =>
          app.request(`${APP_ORIGIN}/api/files/upload-init`, {
            method: 'POST',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({
              folderId: rootFolder.folderId,
              fileName: 'alpha.txt',
              mimeType: 'text/plain',
              sizeBytes: 3,
              conflictPolicy: 'new_version',
            }),
          }),
        400,
        'EXPECTED_VERSION_REQUIRED',
        () => readFileRow(file1.fileId)
      );
      const staleUp = await assertNoSideEffects(
        'POST /api/files/upload-init overwrite stale',
        snap,
        () =>
          app.request(`${APP_ORIGIN}/api/files/upload-init`, {
            method: 'POST',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({
              folderId: rootFolder.folderId,
              fileName: 'alpha.txt',
              mimeType: 'text/plain',
              sizeBytes: 3,
              conflictPolicy: 'overwrite',
              expectedBaseVersionId: 'stale-version-id',
            }),
          }),
        409,
        'BASE_VERSION_CONFLICT',
        () => readFileRow(file1.fileId)
      );
      expect(staleUp.currentVersionId).toBe(file1.versionId);

      // Matching expectedBaseVersionId succeeds
      const okUpInit = await app.request(`${APP_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          fileName: 'alpha.txt',
          mimeType: 'text/plain',
          sizeBytes: 3,
          conflictPolicy: 'new_version',
          expectedBaseVersionId: file1.versionId,
        }),
      });
      expect(okUpInit.status).toBe(200);
      const okUpInitJ = (await okUpInit.json()) as { versionId: string; uploadUrl: string };
      expect(
        (
          await app.request(`${APP_ORIGIN}${okUpInitJ.uploadUrl}`, {
            method: 'PUT',
            headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
            body: Buffer.from('v2!'),
          })
        ).status
      ).toBe(200);
      // Concurrent upload-complete race on same session -> exactly one completes cleanly, no duplicate file version
      const [uc1, uc2] = await Promise.all([
        app.request(`${APP_ORIGIN}/api/files/upload-complete`, {
          method: 'POST',
          headers: webHeaders(sysCookie),
          body: JSON.stringify({ fileId: file1.fileId, versionId: okUpInitJ.versionId }),
        }),
        app.request(`${APP_ORIGIN}/api/files/upload-complete`, {
          method: 'POST',
          headers: webHeaders(sysCookie),
          body: JSON.stringify({ fileId: file1.fileId, versionId: okUpInitJ.versionId }),
        }),
      ]);
      expect(uc1.status === 201 || uc2.status === 201).toBe(true);
      expect([uc1.status, uc2.status].every((s) => s === 200 || s === 201 || s === 409)).toBe(true);
      const alphaVersAfterUc = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('file_objects').select('version_id').where('tenant_id', '=', tenantId).where('file_id', '=', file1.fileId).execute()
      );
      expect(alphaVersAfterUc).toHaveLength(2);

      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects(
        'POST /v1/oltp/sync/uploads/init expectedFileId omit version',
        snap,
        () =>
          app.request('/v1/oltp/sync/uploads/init', {
            method: 'POST',
            headers: oltpHeaders(sysAdminId),
            body: JSON.stringify({
              folderId: rootFolder.folderId,
              relativePath: 'alpha.txt',
              expectedFileId: file1.fileId,
              expectedSha256: sha256Hex('v3!'),
              totalSizeBytes: 3,
              chunkSizeBytes: 4096,
              chunkCount: 1,
            }),
          }),
        400,
        'EXPECTED_VERSION_REQUIRED',
        () => readFileRow(file1.fileId)
      );
      await assertNoSideEffects(
        'POST /v1/oltp/sync/uploads/init expectedVersion omit fileId',
        snap,
        () =>
          app.request('/v1/oltp/sync/uploads/init', {
            method: 'POST',
            headers: oltpHeaders(sysAdminId),
            body: JSON.stringify({
              folderId: rootFolder.folderId,
              relativePath: 'alpha.txt',
              expectedVersion: '2',
              expectedSha256: sha256Hex('v3!'),
              totalSizeBytes: 3,
              chunkSizeBytes: 4096,
              chunkCount: 1,
            }),
          }),
        400,
        'EXPECTED_VERSION_REQUIRED',
        () => readFileRow(file1.fileId)
      );
      const syncFileBefore = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('files').select(['id', 'version', 'name', 'deleted_at']).where('tenant_id', '=', tenantId).where('id', '=', file1.fileId).executeTakeFirstOrThrow()
      );
      const syncAuditBefore = await countAllowedAuditAndOutbox();
      const syncConflictRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'alpha.txt',
          expectedFileId: file1.fileId,
          expectedVersion: '1',
          expectedSha256: sha256Hex('v3!'),
          totalSizeBytes: 3,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(syncConflictRes.status).toBe(409);
      expect(((await syncConflictRes.json()) as { currentVersion: string }).currentVersion).toBe('2');
      expect(await countAllowedAuditAndOutbox()).toEqual(syncAuditBefore);
      const syncFileAfter = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('files').select(['id', 'version', 'name', 'deleted_at']).where('tenant_id', '=', tenantId).where('id', '=', file1.fileId).executeTakeFirstOrThrow()
      );
      expect(syncFileAfter).toEqual(syncFileBefore);

      // R3-P2-02: ABA protection — File A/v1 moved away, File B/v1 created at same path
      const abaA = await uploadNewFile('sync-aba.txt', 'aba-a', 'fail');
      expect(
        (
          await app.request(`${APP_ORIGIN}/api/files/${abaA.fileId}`, {
            method: 'PATCH',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({ name: 'sync-aba-moved.txt', expectedVersion: abaA.version }),
          })
        ).status
      ).toBe(200);
      const abaB = await uploadNewFile('sync-aba.txt', 'aba-b', 'fail');
      expect(abaA.version).toBe(1);
      expect(abaB.version).toBe(1);
      const abaAuditBefore = await countAllowedAuditAndOutbox();
      const abaNoIdRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'sync-aba.txt',
          expectedVersion: '1',
          expectedSha256: sha256Hex('aba-edit'),
          totalSizeBytes: 8,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(abaNoIdRes.status).toBe(400);
      expect(((await abaNoIdRes.json()) as { code: string }).code).toBe('EXPECTED_VERSION_REQUIRED');
      const abaWrongIdRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'sync-aba.txt',
          expectedFileId: abaA.fileId,
          expectedVersion: '1',
          expectedSha256: sha256Hex('aba-edit'),
          totalSizeBytes: 8,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(abaWrongIdRes.status).toBe(409);
      const abaWrongIdJson = (await abaWrongIdRes.json()) as { status: string; fileId: string; currentVersion: string };
      expect(abaWrongIdJson.status).toBe('conflict');
      expect(abaWrongIdJson.fileId).toBe(abaB.fileId);
      expect(abaWrongIdJson.currentVersion).toBe('1');
      expect(await countAllowedAuditAndOutbox()).toEqual(abaAuditBefore);
      const abaMatchRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'sync-aba.txt',
          expectedFileId: abaB.fileId,
          expectedVersion: '1',
          expectedSha256: sha256Hex('aba-edit'),
          totalSizeBytes: 8,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(abaMatchRes.status).toBe(201);

      // --- 3. Folders: PATCH / move (/api + /v1/oltp) / DELETE ---
      for (const [label, fn, matchFn, expectedCur] of [
        [
          'PATCH /api/folders/:folderId',
          (v?: number) =>
            app.request(`${APP_ORIGIN}/api/folders/${mvFolder.folderId}`, {
              method: 'PATCH',
              headers: webHeaders(sysCookie),
              body: JSON.stringify({ name: 'Movable-1', ...(v !== undefined ? { expectedVersion: v } : {}) }),
            }),
          () =>
            app.request(`${APP_ORIGIN}/api/folders/${mvFolder.folderId}`, {
              method: 'PATCH',
              headers: webHeaders(sysCookie),
              body: JSON.stringify({ name: 'Movable-1', expectedVersion: 1 }),
            }),
          1,
        ],
        [
          'POST /api/folders/:folderId/move',
          (v?: number) =>
            app.request(`${APP_ORIGIN}/api/folders/${mvFolder.folderId}/move`, {
              method: 'POST',
              headers: webHeaders(sysCookie),
              body: JSON.stringify({ targetParentId: dstFolder.folderId, ...(v !== undefined ? { expectedVersion: v } : {}) }),
            }),
          () =>
            app.request(`${APP_ORIGIN}/api/folders/${mvFolder.folderId}/move`, {
              method: 'POST',
              headers: webHeaders(sysCookie),
              body: JSON.stringify({ targetParentId: dstFolder.folderId, expectedVersion: 2 }),
            }),
          2,
        ],
        [
          'POST /v1/oltp/folders/:id/move',
          (v?: number) =>
            app.request(`/v1/oltp/folders/${mvFolder.folderId}/move`, {
              method: 'POST',
              headers: oltpHeaders(sysAdminId),
              body: JSON.stringify({ targetParentId: null, ...(v !== undefined ? { expectedVersion: v } : {}) }),
            }),
          () =>
            app.request(`/v1/oltp/folders/${mvFolder.folderId}/move`, {
              method: 'POST',
              headers: oltpHeaders(sysAdminId),
              body: JSON.stringify({ targetParentId: null, expectedVersion: 3 }),
            }),
          3,
        ],
        [
          'DELETE /api/folders/:folderId',
          (v?: number) =>
            app.request(
              `${APP_ORIGIN}/api/folders/${mvFolder.folderId}${v !== undefined ? `?expectedVersion=${v}` : ''}`,
              { method: 'DELETE', headers: webHeaders(sysCookie) }
            ),
          () =>
            app.request(`${APP_ORIGIN}/api/folders/${mvFolder.folderId}?expectedVersion=4`, {
              method: 'DELETE',
              headers: webHeaders(sysCookie),
            }),
          4,
        ],
      ] as const) {
        snap = await countAllowedAuditAndOutbox();
        await assertNoSideEffects(`${label} omit`, snap, () => fn(), 400, 'EXPECTED_VERSION_REQUIRED', () => readFolderRow(mvFolder.folderId));
        const cJson = await assertNoSideEffects(`${label} stale`, snap, () => fn(99), 409, 'VERSION_CONFLICT', () => readFolderRow(mvFolder.folderId));
        expect(cJson.currentVersion).toBe(expectedCur);
        expect((await matchFn()).status).toBe(200);
      }

      // --- 4. Files: PATCH / classification / versions restore (/api + /v1/oltp) / DELETE ---
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects(
        'PATCH /api/files/:fileId omit',
        snap,
        () =>
          app.request(`${APP_ORIGIN}/api/files/${file1.fileId}`, {
            method: 'PATCH',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({ name: 'alpha2.txt' }),
          }),
        400,
        'EXPECTED_VERSION_REQUIRED',
        () => readFileRow(file1.fileId)
      );
      let conflict = await assertNoSideEffects(
        'PATCH /api/files/:fileId stale',
        snap,
        () =>
          app.request(`${APP_ORIGIN}/api/files/${file1.fileId}`, {
            method: 'PATCH',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({ name: 'alpha2.txt', expectedVersion: 1 }),
          }),
        409,
        'VERSION_CONFLICT',
        () => readFileRow(file1.fileId)
      );
      expect(conflict.currentVersion).toBe(2);
      expect(
        (
          await app.request(`${APP_ORIGIN}/api/files/${file1.fileId}`, {
            method: 'PATCH',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({ name: 'alpha2.txt', expectedVersion: 2 }),
          })
        ).status
      ).toBe(200);

      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects(
        'PATCH /v1/oltp/files/:fileId/classification omit',
        snap,
        () =>
          app.request(`/v1/oltp/files/${file1.fileId}/classification`, {
            method: 'PATCH',
            headers: oltpHeaders(sysAdminId),
            body: JSON.stringify({ classification: 'internal' }),
          }),
        400,
        'EXPECTED_VERSION_REQUIRED',
        () => readFileRow(file1.fileId)
      );
      conflict = await assertNoSideEffects(
        'PATCH /v1/oltp/files/:fileId/classification stale',
        snap,
        () =>
          app.request(`/v1/oltp/files/${file1.fileId}/classification`, {
            method: 'PATCH',
            headers: oltpHeaders(sysAdminId),
            body: JSON.stringify({ classification: 'internal', expectedVersion: '1' }),
          }),
        409,
        'VERSION_CONFLICT',
        () => readFileRow(file1.fileId)
      );
      expect(conflict.currentVersion).toBe('3');
      expect(
        (
          await app.request(`/v1/oltp/files/${file1.fileId}/classification`, {
            method: 'PATCH',
            headers: oltpHeaders(sysAdminId),
            body: JSON.stringify({ classification: 'internal', expectedVersion: '3' }),
          })
        ).status
      ).toBe(200);

      // File version restore (/api + /v1/oltp)
      for (const [label, url, matchVer] of [
        ['POST /api/files/:fileId/versions/:versionId/restore', `${APP_ORIGIN}/api/files/${file1.fileId}/versions/${file1.versionId}/restore`, 4],
        ['POST /v1/oltp/files/:fileId/versions/:versionId/restore', `/v1/oltp/files/${file1.fileId}/versions/${file1.versionId}/restore`, 5],
      ] as const) {
        const hdrs = url.startsWith(APP_ORIGIN) ? webHeaders(sysCookie) : oltpHeaders(sysAdminId);
        snap = await countAllowedAuditAndOutbox();
        await assertNoSideEffects(`${label} omit`, snap, () => app.request(url, { method: 'POST', headers: hdrs, body: '{}' }), 400, 'EXPECTED_VERSION_REQUIRED', () => readFileRow(file1.fileId));
        conflict = await assertNoSideEffects(`${label} stale`, snap, () => app.request(url, { method: 'POST', headers: hdrs, body: JSON.stringify({ expectedVersion: 1 }) }), 409, 'VERSION_CONFLICT', () => readFileRow(file1.fileId));
        expect(conflict.currentVersion).toBe(matchVer);
        expect((await app.request(url, { method: 'POST', headers: hdrs, body: JSON.stringify({ expectedVersion: matchVer }) })).status).toBe(200);
      }

      // DELETE /api/files/:fileId (conflict query vs body -> 400 INVALID_REQUEST; omit -> 400; stale -> 409; match -> 200)
      const qConflict = await app.request(`${APP_ORIGIN}/api/files/${file1.fileId}?expectedVersion=6`, {
        method: 'DELETE',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ expectedVersion: 5 }),
      });
      expect(qConflict.status).toBe(400);
      expect(((await qConflict.json()) as { code: string }).code).toBe('INVALID_REQUEST');
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('DELETE /api/files/:fileId omit', snap, () => app.request(`${APP_ORIGIN}/api/files/${file1.fileId}`, { method: 'DELETE', headers: webHeaders(sysCookie) }), 400, 'EXPECTED_VERSION_REQUIRED', () => readFileRow(file1.fileId));
      conflict = await assertNoSideEffects('DELETE /api/files/:fileId stale', snap, () => app.request(`${APP_ORIGIN}/api/files/${file1.fileId}?expectedVersion=1`, { method: 'DELETE', headers: webHeaders(sysCookie) }), 409, 'VERSION_CONFLICT', () => readFileRow(file1.fileId));
      expect(conflict.currentVersion).toBe(6);
      expect((await app.request(`${APP_ORIGIN}/api/files/${file1.fileId}?expectedVersion=6`, { method: 'DELETE', headers: webHeaders(sysCookie) })).status).toBe(200);

      // Concurrent prune (R3-P2-03: dedicated active file with prunable v1 + current v2)
      const pruneFile = await uploadNewFile('prune-race.txt', 'prune-v1', 'fail');
      const pruneV2Init = await app.request(`${APP_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          fileName: 'prune-race.txt',
          mimeType: 'text/plain',
          sizeBytes: 8,
          conflictPolicy: 'new_version',
          expectedBaseVersionId: pruneFile.versionId,
        }),
      });
      expect(pruneV2Init.status).toBe(200);
      const pruneV2InitJ = (await pruneV2Init.json()) as { versionId: string; uploadUrl: string };
      expect(
        (
          await app.request(`${APP_ORIGIN}${pruneV2InitJ.uploadUrl}`, {
            method: 'PUT',
            headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
            body: Buffer.from('prune-v2'),
          })
        ).status
      ).toBe(200);
      const pruneV2Complete = await app.request(`${APP_ORIGIN}/api/files/upload-complete`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ fileId: pruneFile.fileId, versionId: pruneV2InitJ.versionId }),
      });
      expect(pruneV2Complete.status).toBe(201);
      const [pr1, pr2] = await Promise.all([
        app.request(`/v1/oltp/files/${pruneFile.fileId}/versions/prune`, {
          method: 'POST',
          headers: oltpHeaders(sysAdminId),
          body: JSON.stringify({ keepLatest: 1 }),
        }),
        app.request(`/v1/oltp/files/${pruneFile.fileId}/versions/prune`, {
          method: 'POST',
          headers: oltpHeaders(sysAdminId),
          body: JSON.stringify({ keepLatest: 1 }),
        }),
      ]);
      expect([pr1.status, pr2.status]).toEqual([200, 200]);
      const pr1Json = (await pr1.json()) as { prunedVersionIds: string[] };
      const pr2Json = (await pr2.json()) as { prunedVersionIds: string[] };
      expect(
        [pr1Json.prunedVersionIds.length, pr2Json.prunedVersionIds.length].sort((a, b) => a - b)
      ).toEqual([0, 1]);
      expect([...pr1Json.prunedVersionIds, ...pr2Json.prunedVersionIds]).toEqual([pruneFile.versionId]);
      const remainingPruneObjs = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('file_objects')
          .select('version_id')
          .where('tenant_id', '=', tenantId)
          .where('file_id', '=', pruneFile.fileId)
          .execute()
      );
      expect(remainingPruneObjs).toHaveLength(1);
      const pruneAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', tenantId)
          .where('action', '=', 'file.versions_pruned')
          .where('target_id', '=', pruneFile.fileId)
          .execute()
      );
      expect(pruneAudits).toHaveLength(1);
      const pruneOutbox = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('outbox_events')
          .select('id')
          .where('tenant_id', '=', tenantId)
          .where('event_type', '=', 'file.versions_pruned')
          .where(sql`payload_json->>'fileId'`, '=', pruneFile.fileId)
          .execute()
      );
      expect(pruneOutbox).toHaveLength(1);

      // Concurrent trash restore / purge races (P2-03)
      const [tr1, tr2] = await Promise.all([
        app.request('/v1/oltp/trash/restore', { method: 'POST', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ targetType: 'file', targetId: file1.fileId }) }),
        app.request('/v1/oltp/trash/restore', { method: 'POST', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ targetType: 'file', targetId: file1.fileId }) }),
      ]);
      expect([tr1.status, tr2.status].sort((a, b) => a - b)).toEqual([200, 409]);
      // Soft-delete file1 again so purge race can run cleanly on a deleted target
      const f1RowAfterTr = await readFileRow(file1.fileId);
      if (f1RowAfterTr && f1RowAfterTr.deleted_at === null) {
        expect((await app.request(`${APP_ORIGIN}/api/files/${file1.fileId}?expectedVersion=${f1RowAfterTr.version}`, { method: 'DELETE', headers: webHeaders(sysCookie) })).status).toBe(200);
      }
      const [pg1, pg2] = await Promise.all([
        app.request(`/v1/oltp/files/${file1.fileId}/purge`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }),
        app.request(`/v1/oltp/files/${file1.fileId}/purge`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }),
      ]);
      expect([pg1.status, pg2.status].sort((a, b) => a - b)).toEqual([200, 404]);

      // --- 5. Notes: PUT / restore / DELETE (/api + /v1/oltp) ---
      const createNoteRes = await app.request(`${APP_ORIGIN}/api/notes`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ folderId: rootFolder.folderId, name: 'spec-note' }),
      });
      expect(createNoteRes.status).toBe(201);
      const noteId = ((await createNoteRes.json()) as { file: { id: string } }).file.id;
      const baseNoteDoc = { schemaVersion: 1, id: noteId, title: 'N1', blocks: [{ id: 'b1', type: 'paragraph', content: [{ type: 'text', text: 'hello' }] }] };
      const readNoteRow = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('note_documents').select(['current_version_num', 'updated_at']).where('tenant_id', '=', tenantId).where('file_id', '=', noteId).executeTakeFirst()
        );

      for (const [label, url, isApi] of [
        ['PUT /api/notes/:fileId', `${APP_ORIGIN}/api/notes/${noteId}`, true],
        ['PUT /v1/oltp/notes/:fileId', `/v1/oltp/notes/${noteId}`, false],
      ] as const) {
        const hdrs = isApi ? webHeaders(sysCookie) : oltpHeaders(sysAdminId);
        const curVer = isApi ? 1 : 2;
        snap = await countAllowedAuditAndOutbox();
        await assertNoSideEffects(`${label} omit`, snap, () => app.request(url, { method: 'PUT', headers: hdrs, body: JSON.stringify({ doc: baseNoteDoc }) }), 400, 'EXPECTED_VERSION_REQUIRED', readNoteRow);
        conflict = await assertNoSideEffects(`${label} stale`, snap, () => app.request(url, { method: 'PUT', headers: hdrs, body: JSON.stringify({ doc: baseNoteDoc, expectedVersion: 99 }) }), 409, 'VERSION_CONFLICT', readNoteRow);
        expect(conflict.currentVersionNum).toBe(curVer);
        expect((await app.request(url, { method: 'PUT', headers: hdrs, body: JSON.stringify({ doc: baseNoteDoc, expectedVersion: curVer }) })).status).toBe(200);
      }
      for (const [label, url, isApi, curVer] of [
        ['POST /api/notes/:fileId/versions/1/restore', `${APP_ORIGIN}/api/notes/${noteId}/versions/1/restore`, true, 3],
        ['POST /v1/oltp/notes/:fileId/versions/1/restore', `/v1/oltp/notes/${noteId}/versions/1/restore`, false, 4],
      ] as const) {
        const hdrs = isApi ? webHeaders(sysCookie) : oltpHeaders(sysAdminId);
        snap = await countAllowedAuditAndOutbox();
        await assertNoSideEffects(`${label} omit`, snap, () => app.request(url, { method: 'POST', headers: hdrs, body: '{}' }), 400, 'EXPECTED_VERSION_REQUIRED', readNoteRow);
        conflict = await assertNoSideEffects(`${label} stale`, snap, () => app.request(url, { method: 'POST', headers: hdrs, body: JSON.stringify({ expectedVersion: 1 }) }), 409, 'VERSION_CONFLICT', readNoteRow);
        expect(conflict.currentVersionNum).toBe(curVer);
        expect((await app.request(url, { method: 'POST', headers: hdrs, body: JSON.stringify({ expectedVersion: curVer }) })).status).toBe(200);
      }
      // Note DELETE (/v1/oltp omit/stale then /api omit/stale/match)
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('DELETE /v1/oltp/notes/:fileId omit', snap, () => app.request(`/v1/oltp/notes/${noteId}`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }), 400, 'EXPECTED_VERSION_REQUIRED', () => readFileRow(noteId));
      conflict = await assertNoSideEffects('DELETE /v1/oltp/notes/:fileId stale', snap, () => app.request(`/v1/oltp/notes/${noteId}?expectedVersion=1`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }), 409, 'VERSION_CONFLICT', () => readFileRow(noteId));
      expect(conflict.currentVersionNum).toBe(5);
      await assertNoSideEffects('DELETE /api/notes/:fileId omit', snap, () => app.request(`${APP_ORIGIN}/api/notes/${noteId}`, { method: 'DELETE', headers: webHeaders(sysCookie) }), 400, 'EXPECTED_VERSION_REQUIRED', () => readFileRow(noteId));
      conflict = await assertNoSideEffects('DELETE /api/notes/:fileId stale', snap, () => app.request(`${APP_ORIGIN}/api/notes/${noteId}?expectedVersion=1`, { method: 'DELETE', headers: webHeaders(sysCookie) }), 409, 'VERSION_CONFLICT', () => readFileRow(noteId));
      expect(conflict.currentVersionNum).toBe(5);
      expect((await app.request(`${APP_ORIGIN}/api/notes/${noteId}?expectedVersion=5`, { method: 'DELETE', headers: webHeaders(sysCookie) })).status).toBe(200);

      // --- 6. Comments: PATCH / DELETE (/api + /v1/oltp) ---
      const cCreate = await app.request('/v1/oltp/timeline/comments', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          itemType: 'file',
          itemId: fileRenameNew.fileId,
          submissionId: `sub-${crypto.randomUUID()}`,
          audience: 'participants',
          body: { format: 'plain', text: 'first' },
        }),
      });
      expect(cCreate.status).toBe(200);
      const commentId = ((await cCreate.json()) as { receipt: { entryId: string } }).receipt.entryId;
      const readCommentRow = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('timeline_entries').select(['projection_version', 'content_state', 'body_text']).where('tenant_id', '=', tenantId).where('id', '=', commentId).executeTakeFirst()
        );

      for (const [label, url, isApi, curVer] of [
        ['PATCH /api/comments/:commentId', `${APP_ORIGIN}/api/comments/${commentId}`, true, 1],
        ['PATCH /v1/oltp/timeline/comments/:entryId', `/v1/oltp/timeline/comments/${commentId}`, false, 2],
      ] as const) {
        const hdrs = isApi ? webHeaders(sysCookie) : oltpHeaders(sysAdminId);
        snap = await countAllowedAuditAndOutbox();
        await assertNoSideEffects(`${label} omit`, snap, () => app.request(url, { method: 'PATCH', headers: hdrs, body: JSON.stringify({ body: 'edited' }) }), 400, 'EXPECTED_VERSION_REQUIRED', readCommentRow);
        conflict = await assertNoSideEffects(`${label} stale`, snap, () => app.request(url, { method: 'PATCH', headers: hdrs, body: JSON.stringify({ body: 'edited', expectedVersion: 99 }) }), 409, 'VERSION_CONFLICT', readCommentRow);
        expect(conflict.currentVersion).toBe(curVer);
        expect((await app.request(url, { method: 'PATCH', headers: hdrs, body: JSON.stringify({ body: 'edited', expectedVersion: curVer }) })).status).toBe(200);
      }
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('DELETE /v1/oltp/timeline/comments/:entryId omit', snap, () => app.request(`/v1/oltp/timeline/comments/${commentId}`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }), 400, 'EXPECTED_VERSION_REQUIRED', readCommentRow);
      conflict = await assertNoSideEffects('DELETE /v1/oltp/timeline/comments/:entryId stale', snap, () => app.request(`/v1/oltp/timeline/comments/${commentId}?expectedVersion=1`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }), 409, 'VERSION_CONFLICT', readCommentRow);
      expect(conflict.currentVersion).toBe(3);
      await assertNoSideEffects('DELETE /api/comments/:commentId omit', snap, () => app.request(`${APP_ORIGIN}/api/comments/${commentId}`, { method: 'DELETE', headers: webHeaders(sysCookie) }), 400, 'EXPECTED_VERSION_REQUIRED', readCommentRow);
      conflict = await assertNoSideEffects('DELETE /api/comments/:commentId stale', snap, () => app.request(`${APP_ORIGIN}/api/comments/${commentId}?expectedVersion=1`, { method: 'DELETE', headers: webHeaders(sysCookie) }), 409, 'VERSION_CONFLICT', readCommentRow);
      expect(conflict.currentVersion).toBe(3);
      expect((await app.request(`${APP_ORIGIN}/api/comments/${commentId}?expectedVersion=3`, { method: 'DELETE', headers: webHeaders(sysCookie) })).status).toBe(200);

      // --- 7. Governance: tenant-policy, dlp-rules, retention-policies (incl. C-05d restricted key refusal without expectedVersion) ---
      const restrictedPolRes = await app.request('/v1/oltp/governance/tenant-policy', {
        method: 'PATCH',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({ tenantId: 'evil-tenant' }),
      });
      expect(restrictedPolRes.status).toBe(422);

      const readTenantPol = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('tenant_policies').select(['version', 'max_link_expiration_days']).where('tenant_id', '=', tenantId).executeTakeFirst()
        );
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('PATCH /v1/oltp/governance/tenant-policy omit', snap, () => app.request('/v1/oltp/governance/tenant-policy', { method: 'PATCH', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ maxLinkExpirationDays: 15 }) }), 400, 'EXPECTED_VERSION_REQUIRED', readTenantPol);
      conflict = await assertNoSideEffects('PATCH /v1/oltp/governance/tenant-policy stale', snap, () => app.request('/v1/oltp/governance/tenant-policy', { method: 'PATCH', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ maxLinkExpirationDays: 15, expectedVersion: 9 }) }), 409, 'VERSION_CONFLICT', readTenantPol);
      expect(conflict.currentVersion).toBe('1');
      expect((await app.request('/v1/oltp/governance/tenant-policy', { method: 'PATCH', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ maxLinkExpirationDays: 15, expectedVersion: 1 }) })).status).toBe(200);

      const restrictedDlpRes = await app.request(`/v1/oltp/governance/dlp-rules/${dlpRuleId}`, {
        method: 'PATCH',
        headers: oltpHeaders(secAdminId),
        body: JSON.stringify({ systemManaged: true }),
      });
      expect(restrictedDlpRes.status).toBe(422);

      const readDlpRow = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('dlp_rules').select(['version', 'name', 'enabled']).where('tenant_id', '=', tenantId).where('id', '=', dlpRuleId).executeTakeFirst()
        );
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('PATCH /v1/oltp/governance/dlp-rules/:ruleId omit', snap, () => app.request(`/v1/oltp/governance/dlp-rules/${dlpRuleId}`, { method: 'PATCH', headers: oltpHeaders(secAdminId), body: JSON.stringify({ name: 'Updated' }) }), 400, 'EXPECTED_VERSION_REQUIRED', readDlpRow);
      conflict = await assertNoSideEffects('PATCH /v1/oltp/governance/dlp-rules/:ruleId stale', snap, () => app.request(`/v1/oltp/governance/dlp-rules/${dlpRuleId}`, { method: 'PATCH', headers: oltpHeaders(secAdminId), body: JSON.stringify({ name: 'Updated', expectedVersion: 9 }) }), 409, 'VERSION_CONFLICT', readDlpRow);
      expect(conflict.currentVersion).toBe('1');
      expect((await app.request(`/v1/oltp/governance/dlp-rules/${dlpRuleId}`, { method: 'PATCH', headers: oltpHeaders(secAdminId), body: JSON.stringify({ name: 'Updated', expectedVersion: 1 }) })).status).toBe(200);

      const retCreateRes = await app.request('/v1/oltp/governance/retention-policies', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId, { 'Idempotency-Key': `rp-${crypto.randomUUID()}` }),
        body: JSON.stringify({ name: 'RetPol', targetType: 'folder', targetValue: rootFolder.folderId, retentionDays: 7, enabled: true }),
      });
      expect(retCreateRes.status).toBe(201);
      const retId = ((await retCreateRes.json()) as { retentionPolicy: { id: string } }).retentionPolicy.id;
      const readRetRow = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('retention_policies').select(['policy_version', 'enabled']).where('tenant_id', '=', tenantId).where('id', '=', retId).executeTakeFirst()
        );
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('PATCH /v1/oltp/governance/retention-policies/:policyId omit', snap, () => app.request(`/v1/oltp/governance/retention-policies/${retId}`, { method: 'PATCH', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ enabled: false }) }), 400, 'EXPECTED_VERSION_REQUIRED', readRetRow);
      conflict = await assertNoSideEffects('PATCH /v1/oltp/governance/retention-policies/:policyId stale', snap, () => app.request(`/v1/oltp/governance/retention-policies/${retId}`, { method: 'PATCH', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ enabled: false, expectedVersion: 9 }) }), 409, 'VERSION_CONFLICT', readRetRow);
      expect(conflict.currentVersion).toBe('1');
      expect((await app.request(`/v1/oltp/governance/retention-policies/${retId}`, { method: 'PATCH', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ enabled: false, expectedVersion: 1 }) })).status).toBe(200);
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('DELETE /v1/oltp/governance/retention-policies/:policyId omit', snap, () => app.request(`/v1/oltp/governance/retention-policies/${retId}`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }), 400, 'EXPECTED_VERSION_REQUIRED', readRetRow);
      conflict = await assertNoSideEffects('DELETE /v1/oltp/governance/retention-policies/:policyId stale', snap, () => app.request(`/v1/oltp/governance/retention-policies/${retId}?expectedVersion=1`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }), 409, 'VERSION_CONFLICT', readRetRow);
      expect(conflict.currentVersion).toBe('2');
      expect((await app.request(`/v1/oltp/governance/retention-policies/${retId}?expectedVersion=2`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) })).status).toBe(200);

      // --- 8. Folder AI policies: PUT (0 create-only + race) / DELETE (/api + /v1/oltp) ---
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('PUT /api/admin/folder-ai-policies/:folderId omit', snap, () => app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${rootFolder.folderId}`, { method: 'PUT', headers: webHeaders(sysCookie), body: JSON.stringify({ aiMode: 'disabled' }) }), 400, 'EXPECTED_VERSION_REQUIRED', () => readPolicyRow(rootFolder.folderId));
      await assertNoSideEffects('PUT /v1/oltp/governance/folder-ai-policies/:folderId omit', snap, () => app.request(`/v1/oltp/governance/folder-ai-policies/${rootFolder.folderId}`, { method: 'PUT', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ aiMode: 'disabled' }) }), 400, 'EXPECTED_VERSION_REQUIRED', () => readPolicyRow(rootFolder.folderId));
      // Concurrent create-only (expectedVersion: 0) -> exactly 1 succeeds, 1 conflicts with currentVersion: 1
      const [fpRace1, fpRace2] = await Promise.all([
        app.request(`/v1/oltp/governance/folder-ai-policies/${rootFolder.folderId}`, { method: 'PUT', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ expectedVersion: 0, aiMode: 'metadata_only', allowedRouteIds: ['local-default'], autoEnqueueOnUpload: false }) }),
        app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${rootFolder.folderId}`, { method: 'PUT', headers: webHeaders(sysCookie), body: JSON.stringify({ expectedVersion: 0, aiMode: 'metadata_only', allowedRouteIds: ['local-default'], autoEnqueueOnUpload: false }) }),
      ]);
      const fpStatuses = [fpRace1.status, fpRace2.status].sort((a, b) => a - b);
      expect(fpStatuses).toEqual([200, 409]);
      const fpConflictBody = (await (fpRace1.status === 409 ? fpRace1 : fpRace2).json()) as { currentVersion: number };
      expect(fpConflictBody.currentVersion).toBe(1);

      snap = await countAllowedAuditAndOutbox();
      conflict = await assertNoSideEffects('PUT /api/admin/folder-ai-policies/:folderId stale', snap, () => app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${rootFolder.folderId}`, { method: 'PUT', headers: webHeaders(sysCookie), body: JSON.stringify({ expectedVersion: 9, aiMode: 'disabled' }) }), 409, 'VERSION_CONFLICT', () => readPolicyRow(rootFolder.folderId));
      expect(conflict.currentVersion).toBe(1);
      conflict = await assertNoSideEffects('PUT /v1/oltp/governance/folder-ai-policies/:folderId stale', snap, () => app.request(`/v1/oltp/governance/folder-ai-policies/${rootFolder.folderId}`, { method: 'PUT', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ expectedVersion: 9, aiMode: 'disabled' }) }), 409, 'VERSION_CONFLICT', () => readPolicyRow(rootFolder.folderId));
      expect(conflict.currentVersion).toBe(1);
      await assertNoSideEffects('DELETE /api/admin/folder-ai-policies/:folderId omit', snap, () => app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${rootFolder.folderId}`, { method: 'DELETE', headers: webHeaders(sysCookie) }), 400, 'EXPECTED_VERSION_REQUIRED', () => readPolicyRow(rootFolder.folderId));
      await assertNoSideEffects('DELETE /v1/oltp/governance/folder-ai-policies/:folderId omit', snap, () => app.request(`/v1/oltp/governance/folder-ai-policies/${rootFolder.folderId}`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }), 400, 'EXPECTED_VERSION_REQUIRED', () => readPolicyRow(rootFolder.folderId));
      conflict = await assertNoSideEffects('DELETE /api/admin/folder-ai-policies/:folderId stale', snap, () => app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${rootFolder.folderId}?expectedVersion=9`, { method: 'DELETE', headers: webHeaders(sysCookie) }), 409, 'VERSION_CONFLICT', () => readPolicyRow(rootFolder.folderId));
      expect(conflict.currentVersion).toBe(1);
      conflict = await assertNoSideEffects('DELETE /v1/oltp/governance/folder-ai-policies/:folderId stale', snap, () => app.request(`/v1/oltp/governance/folder-ai-policies/${rootFolder.folderId}?expectedVersion=9`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }), 409, 'VERSION_CONFLICT', () => readPolicyRow(rootFolder.folderId));
      expect(conflict.currentVersion).toBe(1);
      // Concurrent PUT (v1) vs DELETE (v1) -> exactly [200, 409], never both 200 or resurrected!
      const [pdPut, pdDel] = await Promise.all([
        app.request(`/v1/oltp/governance/folder-ai-policies/${rootFolder.folderId}`, { method: 'PUT', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ expectedVersion: 1, aiMode: 'disabled' }) }),
        app.request(`/v1/oltp/governance/folder-ai-policies/${rootFolder.folderId}?expectedVersion=1`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }),
      ]);
      expect([pdPut.status, pdDel.status].sort((a, b) => a - b)).toEqual([200, 409]);
      const policyAfterRace = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('folder_ai_policies').select(['policy_version', 'ai_mode']).where('tenant_id', '=', tenantId).where('folder_id', '=', rootFolder.folderId).executeTakeFirst()
      );
      if (pdDel.status === 200) {
        expect(policyAfterRace).toBeUndefined();
      } else {
        expect(policyAfterRace?.policy_version).toBe('2');
        expect((await app.request(`/v1/oltp/governance/folder-ai-policies/${rootFolder.folderId}?expectedVersion=2`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) })).status).toBe(200);
      }

      // P1 #1: Re-create after delete gets monotonically higher version (NOT reset to 1!)
      const recreatedRes = await app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${rootFolder.folderId}`, {
        method: 'PUT',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ expectedVersion: 0, aiMode: 'metadata_only', allowedRouteIds: ['local-default'], autoEnqueueOnUpload: false }),
      });
      expect(recreatedRes.status).toBe(200);
      const recreatedJson = (await recreatedRes.json()) as { ownPolicy: { policyVersion: string } };
      const recreatedVer = Number.parseInt(recreatedJson.ownPolicy.policyVersion, 10);
      expect(recreatedVer).toBeGreaterThanOrEqual(2);
      // Old v1 request must be rejected with 409 VERSION_CONFLICT
      snap = await countAllowedAuditAndOutbox();
      const oldV1Reject = await assertNoSideEffects(
        'PUT folder AI policy stale v1 after recreate',
        snap,
        () => app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${rootFolder.folderId}`, { method: 'PUT', headers: webHeaders(sysCookie), body: JSON.stringify({ expectedVersion: 1, aiMode: 'disabled' }) }),
        409,
        'VERSION_CONFLICT',
        () =>
          withTenantTransaction(dbHandle.db, tenantId, (tx) =>
            tx.selectFrom('folder_ai_policies').select(['policy_version', 'ai_mode']).where('tenant_id', '=', tenantId).where('folder_id', '=', rootFolder.folderId).executeTakeFirst()
          )
      );
      expect(oldV1Reject.currentVersion).toBe(recreatedVer);
      expect((await app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${rootFolder.folderId}?expectedVersion=${recreatedVer}`, { method: 'DELETE', headers: webHeaders(sysCookie) })).status).toBe(200);

      // --- 9. AI suggestion decide ---
      const suggestionId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('ai_classification_suggestions')
          .values({
            id: suggestionId,
            tenant_id: tenantId,
            operation_id: `op-sug-${crypto.randomUUID().slice(0, 8)}`,
            file_id: fileRenameNew.fileId,
            file_version: '1',
            suggested_label: 'internal',
            confidence: 0.9,
            reason: 'synthetic',
            data_scope: 'internal_cloud_allowed',
            destination_zone: 'local_closed',
            route_id: 'local-default',
            model_name: 'llama3.2',
            requested_by: sysAdminId,
            status: 'pending_review',
          })
          .execute();
      });
      const readSuggestionRow = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('ai_classification_suggestions').select(['status', 'decided_at']).where('tenant_id', '=', tenantId).where('id', '=', suggestionId).executeTakeFirst()
        );
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('POST /v1/oltp/ai/suggestions/:id/decide omit', snap, () => app.request(`/v1/oltp/ai/suggestions/${suggestionId}/decide`, { method: 'POST', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ decision: 'accept' }) }), 400, 'EXPECTED_VERSION_REQUIRED', readSuggestionRow);
      conflict = await assertNoSideEffects('POST /v1/oltp/ai/suggestions/:id/decide stale', snap, () => app.request(`/v1/oltp/ai/suggestions/${suggestionId}/decide`, { method: 'POST', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ decision: 'accept', expectedVersion: '9' }) }), 409, 'VERSION_CONFLICT', readSuggestionRow);
      expect(conflict.currentVersion).toBe('1');
      expect((await app.request(`/v1/oltp/ai/suggestions/${suggestionId}/decide`, { method: 'POST', headers: oltpHeaders(sysAdminId), body: JSON.stringify({ decision: 'accept', expectedVersion: '1' }) })).status).toBe(200);

      // --- 10. Governance approvals: omit/stale + tampered target version cannot commit (/api + /v1/oltp) ---
      expect(
        (
          await app.request('/v1/oltp/governance/rules', {
            method: 'POST',
            headers: oltpHeaders(secAdminId),
            body: JSON.stringify({
              rule: {
                schema: RULE_SCHEMA,
                schemaVersion: 1,
                id: 'r-c06d',
                revision: 1,
                semanticsVersion: SEMANTICS_STRICT_1,
                title: 'Always require approval',
                inputSchema: {
                  id: 'c06d-input',
                  revision: 1,
                  fields: {
                    classification: { type: 'string', required: true, nullable: false },
                  },
                },
                when: { field: 'classification', op: 'eq', value: 'internal' },
              },
            }),
          })
        ).status
      ).toBe(201);
      expect(
        (
          await app.request('/v1/oltp/governance/workflows', {
            method: 'POST',
            headers: oltpHeaders(secAdminId),
            body: JSON.stringify({
              definitionId: 'wf-c06d',
              revision: 1,
              name: 'Share Approval',
              triggerEvent: 'file.share_requested',
              pinnedRuleId: 'r-c06d',
              pinnedRuleRevision: 1,
              approvalPolicyId: 'pol-c06d',
              approvalPolicyRevision: 1,
            }),
          })
        ).status
      ).toBe(201);

      const trigRes = await app.request('/v1/oltp/governance/events', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId, { 'Idempotency-Key': `ev-c06d-${crypto.randomUUID()}` }),
        body: JSON.stringify({
          triggerEvent: 'file.share_requested',
          targetFileId: fileRenameNew.fileId,
          purpose: 'share_allow',
          actionPayload: { scope: 'external_partner', expiresInHours: 48 },
          eventFacts: { classification: 'internal' },
        }),
      });
      expect(trigRes.status).toBe(201);
      const bundle = (await trigRes.json()) as {
        operation: { id: string; targetVersion: string };
        approval: { id: string; targetVersion: string };
      };
      expect(bundle.approval.targetVersion).toBe('2');

      const readApprovalRow = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('governance_approval_requests').select(['status', 'decided_at']).where('tenant_id', '=', tenantId).where('id', '=', bundle.approval.id).executeTakeFirst()
        );
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects('POST /api/governance/approvals/:id/decide omit', snap, () => app.request(`${APP_ORIGIN}/api/governance/approvals/${bundle.approval.id}/decide`, { method: 'POST', headers: webHeaders(secCookie), body: JSON.stringify({ decision: 'approved' }) }), 400, 'EXPECTED_VERSION_REQUIRED', readApprovalRow);
      await assertNoSideEffects('POST /v1/oltp/governance/approvals/:id/decide omit', snap, () => app.request(`/v1/oltp/governance/approvals/${bundle.approval.id}/decide`, { method: 'POST', headers: oltpHeaders(secAdminId), body: JSON.stringify({ decision: 'approved' }) }), 400, 'EXPECTED_VERSION_REQUIRED', readApprovalRow);
      conflict = await assertNoSideEffects('POST /api/governance/approvals/:id/decide stale', snap, () => app.request(`${APP_ORIGIN}/api/governance/approvals/${bundle.approval.id}/decide`, { method: 'POST', headers: webHeaders(secCookie), body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }) }), 409, 'VERSION_CONFLICT', readApprovalRow);
      expect(conflict.currentTargetVersion).toBe('2');
      conflict = await assertNoSideEffects('POST /v1/oltp/governance/approvals/:id/decide stale', snap, () => app.request(`/v1/oltp/governance/approvals/${bundle.approval.id}/decide`, { method: 'POST', headers: oltpHeaders(secAdminId), body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }) }), 409, 'VERSION_CONFLICT', readApprovalRow);
      expect(conflict.currentTargetVersion).toBe('2');

      // Advance target file version to 3 BEFORE approval decides -> host refuses commit (TARGET_VERSION_MISMATCH)
      expect((await app.request(`${APP_ORIGIN}/api/files/${fileRenameNew.fileId}`, { method: 'PATCH', headers: webHeaders(sysCookie), body: JSON.stringify({ name: 'beta-mutated.txt', expectedVersion: 2 }) })).status).toBe(200);
      const tamperedDecide = await app.request(`/v1/oltp/governance/approvals/${bundle.approval.id}/decide`, {
        method: 'POST',
        headers: oltpHeaders(secAdminId),
        body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '2' }),
      });
      expect(tamperedDecide.status).toBe(200);
      const tamperedBody = (await tamperedDecide.json()) as { operation: { status: string; failureCode: string } };
      expect(tamperedBody.operation.status).toBe('refused');
      expect(tamperedBody.operation.failureCode).toBe('TARGET_VERSION_MISMATCH');

      // --- 11. Concurrent Promise.all on precondition_fixed routes mutate exactly once ---
      const trigCancelRes = await app.request('/v1/oltp/governance/events', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId, { 'Idempotency-Key': `ev-cancel-${crypto.randomUUID()}` }),
        body: JSON.stringify({
          triggerEvent: 'file.share_requested',
          targetFileId: fileRenameNew.fileId,
          purpose: 'share_allow',
          actionPayload: { scope: 'external_partner', expiresInHours: 48 },
          eventFacts: { classification: 'internal' },
        }),
      });
      expect(trigCancelRes.status).toBe(201);
      const cancelOpId = ((await trigCancelRes.json()) as { operation: { id: string } }).operation.id;
      const [c1, c2] = await Promise.all([
        app.request(`/v1/oltp/governance/operations/${cancelOpId}/cancel`, { method: 'POST', headers: oltpHeaders(sysAdminId) }),
        app.request(`/v1/oltp/governance/operations/${cancelOpId}/cancel`, { method: 'POST', headers: oltpHeaders(sysAdminId) }),
      ]);
      expect([c1.status, c2.status]).toEqual([200, 200]);
      const cancelAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', tenantId).where('operation_id', '=', cancelOpId).where('action', '=', 'governance.operation.canceled').execute()
      );
      expect(cancelAudits).toHaveLength(1);

      const holdRes = await app.request('/v1/oltp/governance/legal-holds', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId, { 'Idempotency-Key': `lh-${crypto.randomUUID()}` }),
        body: JSON.stringify({ name: 'RaceHold', targetType: 'folder', targetId: dstFolder.folderId }),
      });
      expect(holdRes.status).toBe(201);
      const holdId = ((await holdRes.json()) as { legalHold: { id: string } }).legalHold.id;
      const [h1, h2] = await Promise.all([
        app.request(`/v1/oltp/governance/legal-holds/${holdId}/release`, { method: 'POST', headers: oltpHeaders(sysAdminId) }),
        app.request(`/v1/oltp/governance/legal-holds/${holdId}/release`, { method: 'POST', headers: oltpHeaders(sysAdminId) }),
      ]);
      expect([h1.status, h2.status]).toEqual([200, 200]);
      const releaseAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', tenantId).where('target_id', '=', holdId).where('action', '=', 'legal_hold.release').execute()
      );
      expect(releaseAudits).toHaveLength(1);

      const jobId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('ai_classification_jobs')
          .values({
            id: jobId,
            tenant_id: tenantId,
            file_id: fileRenameNew.fileId,
            folder_id: rootFolder.folderId,
            file_version: '3',
            version_id: fileRenameNew.versionId,
            operation_id: `op-job-${crypto.randomUUID().slice(0, 8)}`,
            policy_fingerprint: 'fp-c06d',
            effective_ai_mode: 'metadata_only',
            decision_reason: 'queued_for_test',
            requested_by: sysAdminId,
            status: 'queued',
          })
          .execute();
      });
      const [j1, j2] = await Promise.all([
        app.request(`/v1/oltp/governance/folder-ai-policies/${rootFolder.folderId}/cancel-queued-jobs`, { method: 'POST', headers: oltpHeaders(sysAdminId) }),
        app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${rootFolder.folderId}/cancel-queued-jobs`, { method: 'POST', headers: webHeaders(sysCookie) }),
      ]);
      expect([j1.status, j2.status]).toEqual([200, 200]);
      const jSum =
        ((await j1.json()) as { cancelledCount: number }).cancelledCount +
        ((await j2.json()) as { cancelledCount: number }).cancelledCount;
      expect(jSum).toBe(1);
      // P1 #4: exactly 1 audit log and 1 outbox event for folder_ai.jobs_cancelled!
      const cancelJobAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', tenantId).where('target_id', '=', rootFolder.folderId).where('action', '=', 'folder_ai.jobs_cancelled').execute()
      );
      expect(cancelJobAudits).toHaveLength(1);
      const cancelJobOutbox = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('outbox_events').select('id').where('tenant_id', '=', tenantId).where('event_type', '=', 'folder_ai.jobs_cancelled').execute()
      );
      expect(cancelJobOutbox).toHaveLength(1);

      // Web BFF cancel operation race
      const trigCancelWebRes = await app.request('/v1/oltp/governance/events', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId, { 'Idempotency-Key': `ev-cancel-web-${crypto.randomUUID()}` }),
        body: JSON.stringify({
          triggerEvent: 'file.share_requested',
          targetFileId: fileRenameNew.fileId,
          purpose: 'share_allow',
          actionPayload: { scope: 'external_partner', expiresInHours: 48 },
          eventFacts: { classification: 'internal' },
        }),
      });
      expect(trigCancelWebRes.status).toBe(201);
      const cancelWebOpId = ((await trigCancelWebRes.json()) as { operation: { id: string } }).operation.id;
      const [cw1, cw2] = await Promise.all([
        app.request(`${APP_ORIGIN}/api/governance/operations/${cancelWebOpId}/cancel`, { method: 'POST', headers: webHeaders(sysCookie) }),
        app.request(`${APP_ORIGIN}/api/governance/operations/${cancelWebOpId}/cancel`, { method: 'POST', headers: webHeaders(sysCookie) }),
      ]);
      expect([cw1.status, cw2.status]).toEqual([200, 200]);
      const cancelWebAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', tenantId).where('operation_id', '=', cancelWebOpId).where('action', '=', 'governance.operation.canceled').execute()
      );
      expect(cancelWebAudits).toHaveLength(1);

      const tokCreate = await app.request('/v1/oltp/api-tokens', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId, { 'Idempotency-Key': `tok-${crypto.randomUUID()}` }),
        body: JSON.stringify({ name: 'RaceTok', purpose: 'c06d', scopes: ['files:metadata:read'], folderIds: [rootFolder.folderId], includeSubfolders: false, expiresInDays: 7 }),
      });
      expect(tokCreate.status).toBe(201);
      const tokId = ((await tokCreate.json()) as { apiToken: { id: string } }).apiToken.id;
      const [r1, r2] = await Promise.all([
        app.request(`/v1/oltp/api-tokens/${tokId}/rotate`, { method: 'POST', headers: oltpHeaders(sysAdminId) }),
        app.request(`${APP_ORIGIN}/api/api-tokens/${tokId}/rotate`, { method: 'POST', headers: webHeaders(sysCookie) }),
      ]);
      expect([r1.status, r2.status].sort((a, b) => a - b)).toEqual([200, 409]);
      const rotatedTokId = ((await (r1.status === 200 ? r1 : r2).json()) as { apiToken: { id: string } }).apiToken.id;
      const [rev1, rev2] = await Promise.all([
        app.request(`/v1/oltp/api-tokens/${rotatedTokId}`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }),
        app.request(`${APP_ORIGIN}/api/api-tokens/${rotatedTokId}`, { method: 'DELETE', headers: webHeaders(sysCookie) }),
      ]);
      expect([rev1.status, rev2.status]).toEqual([200, 200]);
      const revAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', tenantId).where('target_id', '=', rotatedTokId).where('action', '=', 'api_token.revoked').execute()
      );
      expect(revAudits).toHaveLength(1);

      // SCIM token rotate & revoke races (/v1/oltp + /api/admin)
      const scimCreate = await app.request('/v1/oltp/admin/scim-tokens', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId, { 'Idempotency-Key': `scim-${crypto.randomUUID()}` }),
        body: JSON.stringify({ name: 'RaceScim', idpIssuer: 'https://idp.example.test' }),
      });
      expect(scimCreate.status).toBe(201);
      const scimTokId = ((await scimCreate.json()) as { scimToken: { id: string } }).scimToken.id;
      const [sr1, sr2] = await Promise.all([
        app.request(`/v1/oltp/admin/scim-tokens/${scimTokId}/rotate`, { method: 'POST', headers: oltpHeaders(sysAdminId) }),
        app.request(`${APP_ORIGIN}/api/admin/scim-tokens/${scimTokId}/rotate`, { method: 'POST', headers: webHeaders(sysCookie) }),
      ]);
      expect([sr1.status, sr2.status].sort((a, b) => a - b)).toEqual([200, 409]);
      const rotatedScimId = ((await (sr1.status === 200 ? sr1 : sr2).json()) as { scimToken: { id: string } }).scimToken.id;
      const scimRotAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', tenantId).where('target_id', '=', rotatedScimId).where('action', '=', 'scim.token_rotated').execute()
      );
      expect(scimRotAudits).toHaveLength(1);
      const [sv1, sv2] = await Promise.all([
        app.request(`/v1/oltp/admin/scim-tokens/${rotatedScimId}`, { method: 'DELETE', headers: oltpHeaders(sysAdminId) }),
        app.request(`${APP_ORIGIN}/api/admin/scim-tokens/${rotatedScimId}/revoke`, { method: 'POST', headers: webHeaders(sysCookie) }),
      ]);
      expect([sv1.status, sv2.status]).toEqual([200, 200]);
      const scimRevAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', tenantId).where('target_id', '=', rotatedScimId).where('action', '=', 'scim.token_revoked').execute()
      );
      expect(scimRevAudits).toHaveLength(1);

      // --- 12. P1 #5: Permissions optimistic concurrency (POST & DELETE /api/permissions) ---
      const permCreate = await app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'viewer' }),
      });
      expect(permCreate.status).toBe(201);
      const permCreateJson = (await permCreate.json()) as { id: string; version: number };
      expect(permCreateJson.version).toBe(1);
      const permId = permCreateJson.id;

      const memberCookie = await loginCookie(memberId);
      // Unauthorized caller omitting version -> 403 (NOT 400)
      const unauthPermUpd = await app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: webHeaders(memberCookie),
        body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'editor' }),
      });
      expect(unauthPermUpd.status).toBe(403);

      const readPermState = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('permissions').select(['role', 'version']).where('tenant_id', '=', tenantId).where('id', '=', permId).executeTakeFirst()
        );
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects(
        'POST /api/permissions update omit',
        snap,
        () => app.request(`${APP_ORIGIN}/api/permissions`, { method: 'POST', headers: webHeaders(sysCookie), body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'editor' }) }),
        400,
        'EXPECTED_VERSION_REQUIRED',
        readPermState
      );
      conflict = await assertNoSideEffects(
        'POST /api/permissions update stale 0',
        snap,
        () => app.request(`${APP_ORIGIN}/api/permissions`, { method: 'POST', headers: webHeaders(sysCookie), body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'editor', expectedVersion: 0 }) }),
        409,
        'VERSION_CONFLICT',
        readPermState
      );
      expect(conflict.currentVersion).toBe(1);
      expect(conflict.currentRole).toBe('viewer');

      const permUpdOk = await app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'editor', expectedPermissionId: permId, expectedVersion: 1 }),
      });
      expect(permUpdOk.status).toBe(200);
      expect(((await permUpdOk.json()) as { version: number }).version).toBe(2);

      // GET /api/permissions returns version: 2
      const permListJson = (await (await app.request(`${APP_ORIGIN}/api/permissions?targetType=folder&targetId=${rootFolder.folderId}`, { headers: { Cookie: sysCookie } })).json()) as {
        permissions: Array<{ id: string; version: number }>;
      };
      expect(permListJson.permissions.find((p) => p.id === permId)?.version).toBe(2);

      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects(
        'DELETE /api/permissions/:id omit',
        snap,
        () => app.request(`${APP_ORIGIN}/api/permissions/${permId}`, { method: 'DELETE', headers: webHeaders(sysCookie) }),
        400,
        'EXPECTED_VERSION_REQUIRED',
        readPermState
      );
      conflict = await assertNoSideEffects(
        'DELETE /api/permissions/:id stale',
        snap,
        () => app.request(`${APP_ORIGIN}/api/permissions/${permId}?expectedVersion=1`, { method: 'DELETE', headers: webHeaders(sysCookie) }),
        409,
        'VERSION_CONFLICT',
        readPermState
      );
      expect(conflict.currentVersion).toBe(2);
      expect((await app.request(`${APP_ORIGIN}/api/permissions/${permId}?expectedVersion=2`, { method: 'DELETE', headers: webHeaders(sysCookie) })).status).toBe(200);

      // P1-01: Delete ID=A (v1) -> re-grant ID=B (v1) -> stale update with expectedPermissionId=A, expectedVersion=1 MUST return 409!
      const permA = (await (await app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'editor' }),
      })).json()) as { id: string; version: number };
      expect((await app.request(`${APP_ORIGIN}/api/permissions/${permA.id}?expectedVersion=${permA.version}`, { method: 'DELETE', headers: webHeaders(sysCookie) })).status).toBe(200);
      const permB = (await (await app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'viewer' }),
      })).json()) as { id: string; version: number };
      expect(permB.id).not.toBe(permA.id);
      const readPermB = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('permissions').select(['id', 'role', 'version']).where('tenant_id', '=', tenantId).where('id', '=', permB.id).executeTakeFirst()
        );
      snap = await countAllowedAuditAndOutbox();
      await assertNoSideEffects(
        'POST /api/permissions update missing expectedPermissionId',
        snap,
        () => app.request(`${APP_ORIGIN}/api/permissions`, { method: 'POST', headers: webHeaders(sysCookie), body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'editor', expectedVersion: 1 }) }),
        400,
        'EXPECTED_VERSION_REQUIRED',
        readPermB
      );
      const abaConflict = await assertNoSideEffects(
        'POST /api/permissions stale expectedPermissionId after delete+re-grant',
        snap,
        () => app.request(`${APP_ORIGIN}/api/permissions`, { method: 'POST', headers: webHeaders(sysCookie), body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'editor', expectedPermissionId: permA.id, expectedVersion: 1 }) }),
        409,
        'VERSION_CONFLICT',
        readPermB
      );
      expect(abaConflict.currentPermissionId).toBe(permB.id);
      expect(abaConflict.currentVersion).toBe(1);
      expect((await app.request(`${APP_ORIGIN}/api/permissions/${permB.id}?expectedVersion=1`, { method: 'DELETE', headers: webHeaders(sysCookie) })).status).toBe(200);

      // --- 13. P1 #2, P1 #3, P2 #6: Quarantine, viewer sync authz, and 404 before version checks ---
      const qFile = await uploadNewFile('quarantined.txt', 'q-bytes', 'fail');
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('file_tags')
          .values({ tenant_id: tenantId, file_id: qFile.fileId, tag: 'quarantined', applied_by: sysAdminId })
          .execute();
      });
      const countQuarantineDenials = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('audit_logs').select(sql<number>`count(*)::int`.as('cnt')).where('tenant_id', '=', tenantId).where('target_id', '=', qFile.fileId).where('status', '=', 'blocked').executeTakeFirstOrThrow()
        );
      const qDenialsBefore = (await countQuarantineDenials()).cnt;
      for (const body of [
        { classification: 'internal' },
        { classification: 'internal', expectedVersion: '99' },
        { classification: 'internal', expectedVersion: '1' },
      ]) {
        const qRes = await app.request(`/v1/oltp/files/${qFile.fileId}/classification`, {
          method: 'PATCH',
          headers: oltpHeaders(sysAdminId),
          body: JSON.stringify(body),
        });
        expect(qRes.status).toBe(403);
        const qJson = (await qRes.json()) as Record<string, unknown>;
        expect(qJson.code).toBe('FILE_QUARANTINED');
        expect(qJson.currentVersion).toBeUndefined();
      }
      expect((await countQuarantineDenials()).cnt - qDenialsBefore).toBe(3);
      // P1 #3: Viewer with folder.list + item.download gets 403 + file.upload_denied (NOT 400) on sync/uploads/init
      expect(
        (
          await app.request(`${APP_ORIGIN}/api/permissions`, {
            method: 'POST',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({ targetType: 'folder', targetId: rootFolder.folderId, granteeType: 'user', granteeId: memberId, role: 'viewer' }),
          })
        ).status
      ).toBe(201);
      const viewerSyncRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(memberId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'beta-mutated.txt',
          expectedFileId: fileRenameNew.fileId,
          expectedSha256: sha256Hex('abc'),
          totalSizeBytes: 3,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(viewerSyncRes.status).toBe(403);
      const viewerDenials = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', tenantId).where('actor_id', '=', memberId).where('action', '=', 'file.upload_denied').execute()
      );
      expect(viewerDenials.length).toBeGreaterThanOrEqual(1);

      // P2 #6: 404 takes precedence over omitted expectedVersion
      expect(
        (
          await app.request(`/v1/oltp/governance/folder-ai-policies/missing-folder-${crypto.randomUUID()}`, {
            method: 'PUT',
            headers: oltpHeaders(sysAdminId),
            body: JSON.stringify({ aiMode: 'disabled' }),
          })
        ).status
      ).toBe(404);
      expect(
        (
          await app.request(`/v1/oltp/governance/folder-ai-policies/${dstFolder.folderId}`, {
            method: 'DELETE',
            headers: oltpHeaders(sysAdminId),
          })
        ).status
      ).toBe(404);
      expect(
        (
          await app.request(`/v1/oltp/files/${qFile.fileId}/versions/missing-version-${crypto.randomUUID()}/restore`, {
            method: 'POST',
            headers: oltpHeaders(sysAdminId),
            body: '{}',
          })
        ).status
      ).toBe(404);

      // --- 14. P2 #7: AccessKit STALE_CONTEXT takes precedence over version omit/stale ---
      const sysUser = {
        id: sysAdminId,
        tenantId,
        email: 'sys@c06d.test',
        role: 'sys_admin' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const secUser = {
        id: secAdminId,
        tenantId,
        email: 'sec@c06d.test',
        role: 'sec_admin' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      for (const verOpt of [{ requireExpectedVersion: true }, { expectedVersion: '999', requireExpectedVersion: true }]) {
        let bumped = false;
        const tpRes = await enforceTenantPolicyUpdate(dbHandle.db, {
          user: sysUser,
          input: { maxLinkExpirationDays: 10 },
          ...verOpt,
          hooks: {
            onBeforeFinalCheck: async () => {
              if (bumped) return;
              bumped = true;
              await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
                bumpUserPermissionEpoch(tx, tenantId, sysAdminId)
              );
            },
          },
        });
        expect(tpRes.status).toBe('rejected');
        bumped = false;
        const dlpRes = await enforceDlpRuleUpdate(dbHandle.db, {
          user: secUser,
          ruleId: dlpRuleId,
          input: { enabled: false },
          ...verOpt,
          hooks: {
            onBeforeFinalCheck: async () => {
              if (bumped) return;
              bumped = true;
              await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
                bumpUserPermissionEpoch(tx, tenantId, secAdminId)
              );
            },
          },
        });
        expect(dlpRes.status).toBe('rejected');
      }

      // --- 15. P2 #8, P1-02, P2-02: Idempotent same-content retry vs 409 conflict & partial chunk guard ---
      const upInitPutRes = await app.request(`${APP_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          fileName: 'idemp-put.txt',
          mimeType: 'text/plain',
          sizeBytes: 5,
          conflictPolicy: 'fail',
        }),
      });
      expect(upInitPutRes.status).toBe(200);
      const upInitPutJ = (await upInitPutRes.json()) as { uploadUrl: string };
      // Concurrent Web PUT with different bytes -> exactly [200, 409]
      const [wp1, wp2] = await Promise.all([
        app.request(`${APP_ORIGIN}${upInitPutJ.uploadUrl}`, { method: 'PUT', headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: Buffer.from('hello') }),
        app.request(`${APP_ORIGIN}${upInitPutJ.uploadUrl}`, { method: 'PUT', headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: Buffer.from('world') }),
      ]);
      expect([wp1.status, wp2.status].sort((a, b) => a - b)).toEqual([200, 409]);
      const wpWinner = wp1.status === 200 ? 'hello' : 'world';
      const wpLoser = wp1.status === 200 ? 'world' : 'hello';
      expect((await app.request(`${APP_ORIGIN}${upInitPutJ.uploadUrl}`, { method: 'PUT', headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: Buffer.from(wpWinner) })).status).toBe(200);
      const diffPut = await app.request(`${APP_ORIGIN}${upInitPutJ.uploadUrl}`, { method: 'PUT', headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: Buffer.from(wpLoser) });
      expect(diffPut.status).toBe(409);
      expect(((await diffPut.json()) as { code: string }).code).toBe('UPLOAD_CONTENT_CONFLICT');

      // P1-02 & R3-P2-03: Upload WITH expectedSha256 + operationId -> PUT hello (200) -> retry hello (200)
      // -> retry world (409, session stays open, upload_operations stays verifying, 0 failed audits, complete succeeds!)
      const helloBytes = Buffer.from('hello');
      const pinnedOpId = crypto.randomUUID();
      const pinnedInitRes = await app.request(`${APP_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          fileName: 'pinned-sha-put.txt',
          mimeType: 'text/plain',
          sizeBytes: helloBytes.byteLength,
          conflictPolicy: 'fail',
          expectedSha256: sha256Hex(helloBytes),
          operationId: pinnedOpId,
        }),
      });
      expect(pinnedInitRes.status).toBe(200);
      const pinnedInitJ = (await pinnedInitRes.json()) as { fileId: string; versionId: string; uploadUrl: string };
      expect((await app.request(`${APP_ORIGIN}${pinnedInitJ.uploadUrl}`, { method: 'PUT', headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: helloBytes })).status).toBe(200);
      expect((await app.request(`${APP_ORIGIN}${pinnedInitJ.uploadUrl}`, { method: 'PUT', headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: helloBytes })).status).toBe(200);
      const pinnedMismatch = await app.request(`${APP_ORIGIN}${pinnedInitJ.uploadUrl}`, { method: 'PUT', headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: Buffer.from('world') });
      expect(pinnedMismatch.status).toBe(409);
      expect(((await pinnedMismatch.json()) as { code: string }).code).toBe('UPLOAD_CONTENT_CONFLICT');
      const pinnedOpAfterMismatch = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('upload_operations')
          .select('status')
          .where('tenant_id', '=', tenantId)
          .where('actor_id', '=', sysAdminId)
          .where('operation_id', '=', pinnedOpId)
          .executeTakeFirstOrThrow()
      );
      expect(pinnedOpAfterMismatch.status).toBe('verifying');
      const pinnedFailedAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', tenantId)
          .where('action', '=', 'upload_operation.failed')
          .where('target_type', '=', 'upload_operation')
          .where('target_id', '=', pinnedOpId)
          .execute()
      );
      expect(pinnedFailedAudits).toHaveLength(0);
      expect((await app.request(`${APP_ORIGIN}/api/files/upload-complete`, { method: 'POST', headers: webHeaders(sysCookie), body: JSON.stringify({ operationId: pinnedOpId }) })).status).toBe(201);
      const pinnedOpCompleted = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('upload_operations')
          .select('status')
          .where('tenant_id', '=', tenantId)
          .where('actor_id', '=', sysAdminId)
          .where('operation_id', '=', pinnedOpId)
          .executeTakeFirstOrThrow()
      );
      expect(pinnedOpCompleted.status).toBe('completed');

      // R4-P2-01 positive control: first-attempt SHA mismatch (422) MUST emit upload_operation.failed
      // detectable by the exact same (action, target_type, target_id) audit_logs query.
      const firstMismatchOpId = crypto.randomUUID();
      const firstMismatchInitRes = await app.request(`${APP_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          fileName: 'first-mismatch-audit.txt',
          mimeType: 'text/plain',
          sizeBytes: helloBytes.byteLength,
          conflictPolicy: 'fail',
          expectedSha256: sha256Hex(helloBytes),
          operationId: firstMismatchOpId,
        }),
      });
      expect(firstMismatchInitRes.status).toBe(200);
      const firstMismatchInitJ = (await firstMismatchInitRes.json()) as { uploadUrl: string };
      const firstMismatchPut = await app.request(`${APP_ORIGIN}${firstMismatchInitJ.uploadUrl}`, {
        method: 'PUT',
        headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
        body: Buffer.from('world'),
      });
      expect(firstMismatchPut.status).toBe(422);
      expect(((await firstMismatchPut.json()) as { code: string }).code).toBe('FILE_HASH_MISMATCH');
      const firstMismatchOp = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('upload_operations')
          .select('status')
          .where('tenant_id', '=', tenantId)
          .where('actor_id', '=', sysAdminId)
          .where('operation_id', '=', firstMismatchOpId)
          .executeTakeFirstOrThrow()
      );
      expect(firstMismatchOp.status).toBe('failed');
      const firstMismatchFailedAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', tenantId)
          .where('action', '=', 'upload_operation.failed')
          .where('target_type', '=', 'upload_operation')
          .where('target_id', '=', firstMismatchOpId)
          .execute()
      );
      expect(firstMismatchFailedAudits).toHaveLength(1);

      // R3-P2-01: Sync session Web PUT cross-path matrix (0-chunk, partial-chunk, full-chunk)
      const zeroSyncRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'zero-sync.bin',
          expectedSha256: sha256Hex(helloBytes),
          totalSizeBytes: helloBytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(zeroSyncRes.status).toBe(201);
      const zeroSyncSessionId = ((await zeroSyncRes.json()) as { sessionId: string }).sessionId;
      const zeroCrossPut = await app.request(`${APP_ORIGIN}/api/files/upload-put/${zeroSyncSessionId}`, {
        method: 'PUT',
        headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/octet-stream' },
        body: Buffer.from('world'),
      });
      expect(zeroCrossPut.status).toBe(422);
      expect(((await zeroCrossPut.json()) as { code: string }).code).toBe('FILE_HASH_MISMATCH');
      const zeroSyncRow = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('sync_upload_sessions')
          .select(['expected_sha256', 'expected_sha256_required'])
          .where('tenant_id', '=', tenantId)
          .where('id', '=', zeroSyncSessionId)
          .executeTakeFirstOrThrow()
      );
      expect(zeroSyncRow.expected_sha256_required).toBe(true);
      expect(zeroSyncRow.expected_sha256).toBe(sha256Hex(helloBytes));

      // P2-02: Partially uploaded 2-chunk Sync session -> Web PUT with full matching bytes MUST return 409 (NOT 200)
      const twoChunkBytes = Buffer.alloc(4097, 0x41);
      const partialSyncRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'partial-sync.bin',
          expectedSha256: sha256Hex(twoChunkBytes),
          totalSizeBytes: twoChunkBytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 2,
        }),
      });
      expect(partialSyncRes.status).toBe(201);
      const partialSessionId = ((await partialSyncRes.json()) as { sessionId: string }).sessionId;
      const chunk0 = twoChunkBytes.subarray(0, 4096);
      expect((await app.request(`/v1/oltp/sync/uploads/${partialSessionId}/chunks/0`, { method: 'PUT', headers: { 'X-Oltp-Tenant-Id': tenantId, 'X-Oltp-User-Id': sysAdminId, 'X-Chunk-Sha256': sha256Hex(chunk0) }, body: chunk0 })).status).toBe(200);
      const crossPathPut = await app.request(`${APP_ORIGIN}/api/files/upload-put/${partialSessionId}`, {
        method: 'PUT',
        headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/octet-stream' },
        body: twoChunkBytes,
      });
      expect(crossPathPut.status).toBe(409);
      expect(((await crossPathPut.json()) as { code: string }).code).toBe('UPLOAD_CONTENT_CONFLICT');
      const partialRow = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('sync_upload_sessions').select('uploaded_chunks_json').where('tenant_id', '=', tenantId).where('id', '=', partialSessionId).executeTakeFirstOrThrow()
      );
      expect(Object.keys(partialRow.uploaded_chunks_json ?? {})).toEqual(['0']);

      // Full-chunk Sync session (1/1) -> Web PUT mismatch returns 409, identical returns idempotent 200
      const fullSyncRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'full-sync.bin',
          expectedSha256: sha256Hex(helloBytes),
          totalSizeBytes: helloBytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(fullSyncRes.status).toBe(201);
      const fullSyncSessionId = ((await fullSyncRes.json()) as { sessionId: string }).sessionId;
      expect((await app.request(`/v1/oltp/sync/uploads/${fullSyncSessionId}/chunks/0`, { method: 'PUT', headers: { 'X-Oltp-Tenant-Id': tenantId, 'X-Oltp-User-Id': sysAdminId, 'X-Chunk-Sha256': sha256Hex(helloBytes) }, body: helloBytes })).status).toBe(200);
      const fullMismatchPut = await app.request(`${APP_ORIGIN}/api/files/upload-put/${fullSyncSessionId}`, {
        method: 'PUT',
        headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/octet-stream' },
        body: Buffer.from('world'),
      });
      expect(fullMismatchPut.status).toBe(409);
      expect(((await fullMismatchPut.json()) as { code: string }).code).toBe('UPLOAD_CONTENT_CONFLICT');
      const fullSamePut = await app.request(`${APP_ORIGIN}/api/files/upload-put/${fullSyncSessionId}`, {
        method: 'PUT',
        headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/octet-stream' },
        body: helloBytes,
      });
      expect(fullSamePut.status).toBe(200);

      // R3-P1-01: Root promotion increments permissions.version when upgrading existing direct viewer -> owner
      const promoParent = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, { tenantId, actorId: sysAdminId, name: 'PromoParent', parentId: null, classification: 'public' })
      );
      const promoChild = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, { tenantId, actorId: sysAdminId, name: 'PromoChild', parentId: promoParent.folderId, classification: 'public' })
      );
      // Grant direct owner to secAdmin (keeps another active owner) and direct viewer to sysAdmin (inherits owner from promoParent)
      const secOwnerRes = await app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ targetType: 'folder', targetId: promoChild.folderId, granteeType: 'user', granteeId: secAdminId, role: 'owner' }),
      });
      expect(secOwnerRes.status).toBe(201);
      const sysViewerRes = await app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ targetType: 'folder', targetId: promoChild.folderId, granteeType: 'user', granteeId: sysAdminId, role: 'viewer' }),
      });
      expect(sysViewerRes.status).toBe(201);
      const sysViewerPerm = (await sysViewerRes.json()) as { id: string; version: number };
      expect(sysViewerPerm.version).toBe(1);
      const promoteRes = await app.request(`${APP_ORIGIN}/api/folders/${promoChild.folderId}/move`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ targetParentId: null, expectedVersion: 1 }),
      });
      expect(promoteRes.status).toBe(200);
      const readPromoPerm = () =>
        withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.selectFrom('permissions').select(['id', 'role', 'version']).where('tenant_id', '=', tenantId).where('id', '=', sysViewerPerm.id).executeTakeFirst()
        );
      const promotedPerm = await readPromoPerm();
      expect(promotedPerm?.role).toBe('owner');
      expect(String(promotedPerm?.version)).toBe('2');
      snap = await countAllowedAuditAndOutbox();
      const promoPostConflict = await assertNoSideEffects(
        'POST /api/permissions stale after root promotion',
        snap,
        () =>
          app.request(`${APP_ORIGIN}/api/permissions`, {
            method: 'POST',
            headers: webHeaders(secCookie),
            body: JSON.stringify({
              targetType: 'folder',
              targetId: promoChild.folderId,
              granteeType: 'user',
              granteeId: sysAdminId,
              role: 'editor',
              expectedPermissionId: sysViewerPerm.id,
              expectedVersion: 1,
            }),
          }),
        409,
        'VERSION_CONFLICT',
        readPromoPerm
      );
      expect(promoPostConflict.currentVersion).toBe(2);
      const promoDelConflict = await assertNoSideEffects(
        'DELETE /api/permissions/:id stale after root promotion',
        snap,
        () =>
          app.request(`${APP_ORIGIN}/api/permissions/${sysViewerPerm.id}?expectedVersion=1`, {
            method: 'DELETE',
            headers: webHeaders(secCookie),
          }),
        409,
        'VERSION_CONFLICT',
        readPromoPerm
      );
      expect(promoDelConflict.currentVersion).toBe(2);
      const promoPostOk = await app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: webHeaders(secCookie),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: promoChild.folderId,
          granteeType: 'user',
          granteeId: sysAdminId,
          role: 'editor',
          expectedPermissionId: sysViewerPerm.id,
          expectedVersion: 2,
        }),
      });
      expect(promoPostOk.status).toBe(200);
      expect(((await promoPostOk.json()) as { version: number }).version).toBe(3);

      // R3-P1-02 & R3-P1-03: Non-BYPASSRLS multi-tenant 0020 backfill & pre-0020 deleted+recreated policy lift
      const tenantB = `tenant-c06d-b-${crypto.randomUUID().slice(0, 8)}`;
      const sysAdminBId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantB, name: 'C-06d Tenant B', slug: tenantB })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: sysAdminBId,
            tenant_id: tenantB,
            email: 'sys-b@c06d.test',
            display_name: 'Sys Admin B',
            role: 'sys_admin',
            user_type: 'member',
            status: 'active',
          })
          .execute();
      });
      const backfillFolder = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, { tenantId, actorId: sysAdminId, name: 'Pre0020Deleted', parentId: null, classification: 'public' })
      );
      const recreatedFolderA = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, { tenantId, actorId: sysAdminId, name: 'Pre0020RecreatedA', parentId: null, classification: 'public' })
      );
      const recreatedFolderB = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
        createFolder(tx, { tenantId: tenantB, actorId: sysAdminBId, name: 'Pre0020RecreatedB', parentId: null, classification: 'public' })
      );
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('audit_logs')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              operation_id: `op-bf-${crypto.randomUUID()}`,
              actor_id: sysAdminId,
              actor_email: 'sys@c06d.test',
              action: 'folder_ai.policy_deleted',
              target_type: 'folder_ai_policy',
              target_id: backfillFolder.folderId,
              status: 'allowed',
              metadata_json: { deletedPolicyVersion: '3' },
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              operation_id: `op-bf-${crypto.randomUUID()}`,
              actor_id: sysAdminId,
              actor_email: 'sys@c06d.test',
              action: 'folder_ai.policy_deleted',
              target_type: 'folder_ai_policy',
              target_id: recreatedFolderA.folderId,
              status: 'allowed',
              metadata_json: { deletedPolicyVersion: '3' },
            },
          ])
          .execute();
        await tx
          .insertInto('folder_ai_policies')
          .values({
            tenant_id: tenantId,
            folder_id: recreatedFolderA.folderId,
            policy_version: '1',
            classification_requirement: 'optional',
            unset_fallback_action: 'manual_review',
            ai_mode: 'disabled',
            allowed_route_ids: null,
            auto_enqueue_on_upload: false,
            updated_by: sysAdminId,
          })
          .execute();
      });
      await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
        await tx
          .insertInto('audit_logs')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantB,
            operation_id: `op-bf-${crypto.randomUUID()}`,
            actor_id: sysAdminBId,
            actor_email: 'sys-b@c06d.test',
            action: 'folder_ai.policy_deleted',
            target_type: 'folder_ai_policy',
            target_id: recreatedFolderB.folderId,
            status: 'allowed',
            metadata_json: { deletedPolicyVersion: '5' },
          })
          .execute();
        await tx
          .insertInto('folder_ai_policies')
          .values({
            tenant_id: tenantB,
            folder_id: recreatedFolderB.folderId,
            policy_version: '2',
            classification_requirement: 'optional',
            unset_fallback_action: 'manual_review',
            ai_mode: 'disabled',
            allowed_route_ids: null,
            auto_enqueue_on_upload: false,
            updated_by: sysAdminBId,
          })
          .execute();
      });

      // R4-P2-02: Seed a pre-0020-shaped open Sync session (expected_sha256_required = false with real SHA)
      // and a SHA-optional Web upload-init session (operation_id IS NULL, expected_sha256 = '0' * 64).
      const pre0020SyncInit = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'pre0020-sync.bin',
          expectedSha256: sha256Hex(helloBytes),
          totalSizeBytes: helloBytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(pre0020SyncInit.status).toBe(201);
      const pre0020SyncSessionId = ((await pre0020SyncInit.json()) as { sessionId: string }).sessionId;
      await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .updateTable('sync_upload_sessions')
          .set({ expected_sha256_required: false })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', pre0020SyncSessionId)
          .execute()
      );
      const pre0020WebOptInit = await app.request(`${APP_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          fileName: 'pre0020-web-opt.txt',
          mimeType: 'text/plain',
          sizeBytes: helloBytes.byteLength,
          conflictPolicy: 'fail',
        }),
      });
      expect(pre0020WebOptInit.status).toBe(200);
      const pre0020WebOptJ = (await pre0020WebOptInit.json()) as { uploadUrl: string };
      const pre0020WebOptSessionId = pre0020WebOptJ.uploadUrl.split('/').pop()!;
      expect(pre0020WebOptSessionId).toBeTruthy();

      const migRole = `c06d_migrator_${crypto.randomBytes(4).toString('hex')}`;
      const migPassword = `mig_${crypto.randomBytes(12).toString('hex')}`;
      const ownedTables = [
        'folders',
        'folder_ai_policies',
        'audit_logs',
        'permissions',
        'sync_upload_sessions',
      ] as const;
      const rlsTables = [
        'folders',
        'folder_ai_policies',
        'audit_logs',
        'sync_upload_sessions',
      ] as const;
      const origOwners = new Map<string, string>();
      const cleanupErrors: unknown[] = [];
      let migratorDb: OltpDbHandle | undefined;
      try {
        const ownersRes = await adminPool.query<{ tablename: string; tableowner: string }>(
          `SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = ANY($1::text[])`,
          [ownedTables]
        );
        for (const r of ownersRes.rows) {
          origOwners.set(r.tablename, r.tableowner);
        }
        await adminPool.query(
          `CREATE ROLE "${migRole}" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE PASSWORD '${migPassword}'`
        );
        await adminPool.query(`GRANT USAGE, CREATE ON SCHEMA public TO "${migRole}"`);
        for (const tbl of ownedTables) {
          await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON public."${tbl}" TO "${migRole}"`);
          await adminPool.query(`ALTER TABLE public."${tbl}" OWNER TO "${migRole}"`);
        }

        migratorDb = createOltpDb(buildRoleUrl(ADMIN_URL!, migRole, migPassword), { max: 2 });
        const roleFlags = await sql<{ rolsuper: boolean; rolbypassrls: boolean }>`
          SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user
        `.execute(migratorDb.db);
        expect(roleFlags.rows[0]).toEqual({ rolsuper: false, rolbypassrls: false });
        for (const tbl of rlsTables) {
          const preVisible = await sql<{ cnt: number }>`
            SELECT count(*)::int AS cnt FROM ${sql.table(`public.${tbl}`)}
          `.execute(migratorDb.db);
          expect(preVisible.rows[0]?.cnt, `${tbl} pre-migration visible rows`).toBe(0);
        }

        // Execute twice to confirm idempotency (second run must NOT double-bump recreated policy_version!)
        await runMigration0020Up(migratorDb.db as unknown as Kysely<unknown>);
        await runMigration0020Up(migratorDb.db as unknown as Kysely<unknown>);

        const rlsCheck = await sql<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>`
          SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public'
             AND c.relname IN ('folders', 'folder_ai_policies', 'audit_logs', 'sync_upload_sessions')
        `.execute(migratorDb.db);
        expect(rlsCheck.rows).toHaveLength(4);
        for (const row of rlsCheck.rows) {
          expect(row.relrowsecurity, `${row.relname} RLS enabled`).toBe(true);
          expect(row.relforcerowsecurity, `${row.relname} FORCE RLS restored`).toBe(true);
        }
        for (const tbl of rlsTables) {
          const postVisible = await sql<{ cnt: number }>`
            SELECT count(*)::int AS cnt FROM ${sql.table(`public.${tbl}`)}
          `.execute(migratorDb.db);
          expect(postVisible.rows[0]?.cnt, `${tbl} post-migration visible rows`).toBe(0);
        }
      } finally {
        try {
          await migratorDb?.close();
        } catch (err) {
          cleanupErrors.push(err);
        }
        for (const tbl of ownedTables) {
          const origOwner = origOwners.get(tbl);
          if (origOwner) {
            try {
              await adminPool.query(`ALTER TABLE public."${tbl}" OWNER TO "${origOwner}"`);
            } catch (err) {
              cleanupErrors.push(err);
            }
          }
          try {
            await adminPool.query(`REVOKE ALL PRIVILEGES ON public."${tbl}" FROM "${migRole}"`);
          } catch (err) {
            cleanupErrors.push(err);
          }
        }
        try {
          await adminPool.query(`REVOKE USAGE, CREATE ON SCHEMA public FROM "${migRole}"`);
        } catch (err) {
          cleanupErrors.push(err);
        }
        try {
          await adminPool.query(`DROP ROLE IF EXISTS "${migRole}"`);
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      expect(cleanupErrors).toEqual([]);
      const restoredOwners = await adminPool.query<{ tablename: string; tableowner: string }>(
        `SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = ANY($1::text[])`,
        [ownedTables]
      );
      expect(restoredOwners.rows).toHaveLength(ownedTables.length);
      for (const r of restoredOwners.rows) {
        expect(r.tableowner, `${r.tablename} owner restored`).toBe(origOwners.get(r.tablename));
      }
      const droppedRoleCheck = await adminPool.query(
        `SELECT 1 FROM pg_roles WHERE rolname = $1`,
        [migRole]
      );
      expect(droppedRoleCheck.rows).toHaveLength(0);

      // R4-P2-02: pre-0020 open Sync session has expected_sha256_required flipped back to true;
      // mismatched Web PUT fails with 422 and preserves original expected_sha256.
      const pre0020SyncAfter = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('sync_upload_sessions')
          .select(['expected_sha256', 'expected_sha256_required'])
          .where('tenant_id', '=', tenantId)
          .where('id', '=', pre0020SyncSessionId)
          .executeTakeFirstOrThrow()
      );
      expect(pre0020SyncAfter.expected_sha256_required).toBe(true);
      const pre0020SyncMismatch = await app.request(`${APP_ORIGIN}/api/files/upload-put/${pre0020SyncSessionId}`, {
        method: 'PUT',
        headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/octet-stream' },
        body: Buffer.from('world'),
      });
      expect(pre0020SyncMismatch.status).toBe(422);
      expect(((await pre0020SyncMismatch.json()) as { code: string }).code).toBe('FILE_HASH_MISMATCH');
      const pre0020SyncStillPinned = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('sync_upload_sessions')
          .select('expected_sha256')
          .where('tenant_id', '=', tenantId)
          .where('id', '=', pre0020SyncSessionId)
          .executeTakeFirstOrThrow()
      );
      expect(pre0020SyncStillPinned.expected_sha256).toBe(sha256Hex(helloBytes));

      // SHA-optional Web upload-init session stays expected_sha256_required = false and accepts PUT.
      const pre0020WebOptAfter = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('sync_upload_sessions')
          .select('expected_sha256_required')
          .where('tenant_id', '=', tenantId)
          .where('id', '=', pre0020WebOptSessionId)
          .executeTakeFirstOrThrow()
      );
      expect(pre0020WebOptAfter.expected_sha256_required).toBe(false);
      const pre0020WebOptPut = await app.request(`${APP_ORIGIN}${pre0020WebOptJ.uploadUrl}`, {
        method: 'PUT',
        headers: { Cookie: sysCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
        body: helloBytes,
      });
      expect(pre0020WebOptPut.status).toBe(200);

      // Tenant A Folder 1: deleted-only -> generation=3, next create gets v4
      const bfCreated = await app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${backfillFolder.folderId}`, {
        method: 'PUT',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ expectedVersion: 0, aiMode: 'disabled' }),
      });
      expect(bfCreated.status).toBe(200);
      expect(((await bfCreated.json()) as { ownPolicy: { policyVersion: string } }).ownPolicy.policyVersion).toBe('4');

      // Tenant A Folder 2: deleted(3)+recreated(1) -> lifted to v4 (not v1, not double-bumped to v5)
      const recAFetched = await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        const f = await tx.selectFrom('folders').select('ai_policy_generation').where('tenant_id', '=', tenantId).where('id', '=', recreatedFolderA.folderId).executeTakeFirstOrThrow();
        const p = await tx.selectFrom('folder_ai_policies').select('policy_version').where('tenant_id', '=', tenantId).where('folder_id', '=', recreatedFolderA.folderId).executeTakeFirstOrThrow();
        return { gen: String(f.ai_policy_generation), ver: String(p.policy_version) };
      });
      expect(recAFetched).toEqual({ gen: '3', ver: '4' });
      const recAStale = await app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${recreatedFolderA.folderId}`, {
        method: 'PUT',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ expectedVersion: 1, aiMode: 'metadata_only' }),
      });
      expect(recAStale.status).toBe(409);
      const recAStaleJson = (await recAStale.json()) as { code: string; currentVersion: number };
      expect(recAStaleJson.code).toBe('VERSION_CONFLICT');
      expect(recAStaleJson.currentVersion).toBe(4);
      const recAOk = await app.request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${recreatedFolderA.folderId}`, {
        method: 'PUT',
        headers: webHeaders(sysCookie),
        body: JSON.stringify({ expectedVersion: 4, aiMode: 'metadata_only' }),
      });
      expect(recAOk.status).toBe(200);
      expect(((await recAOk.json()) as { ownPolicy: { policyVersion: string } }).ownPolicy.policyVersion).toBe('5');

      // Tenant B Folder 3: deleted(5)+recreated(2) -> cross-tenant backfill lifted to v6
      const recBFetched = await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
        const f = await tx.selectFrom('folders').select('ai_policy_generation').where('tenant_id', '=', tenantB).where('id', '=', recreatedFolderB.folderId).executeTakeFirstOrThrow();
        const p = await tx.selectFrom('folder_ai_policies').select('policy_version').where('tenant_id', '=', tenantB).where('folder_id', '=', recreatedFolderB.folderId).executeTakeFirstOrThrow();
        return { gen: String(f.ai_policy_generation), ver: String(p.policy_version) };
      });
      expect(recBFetched).toEqual({ gen: '5', ver: '6' });

      const scInitRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: oltpHeaders(sysAdminId),
        body: JSON.stringify({
          folderId: rootFolder.folderId,
          relativePath: 'chunk-race.txt',
          expectedSha256: sha256Hex('abcde'),
          totalSizeBytes: 5,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(scInitRes.status).toBe(201);
      const scSessionId = ((await scInitRes.json()) as { sessionId: string }).sessionId;
      const chunkA = Buffer.from('abcde');
      const chunkB = Buffer.from('zzzzz');
      const [ch1, ch2] = await Promise.all([
        app.request(`/v1/oltp/sync/uploads/${scSessionId}/chunks/0`, { method: 'PUT', headers: { 'X-Oltp-Tenant-Id': tenantId, 'X-Oltp-User-Id': sysAdminId, 'X-Chunk-Sha256': sha256Hex(chunkA) }, body: chunkA }),
        app.request(`/v1/oltp/sync/uploads/${scSessionId}/chunks/0`, { method: 'PUT', headers: { 'X-Oltp-Tenant-Id': tenantId, 'X-Oltp-User-Id': sysAdminId, 'X-Chunk-Sha256': sha256Hex(chunkB) }, body: chunkB }),
      ]);
      expect([ch1.status, ch2.status].sort((a, b) => a - b)).toEqual([200, 409]);
      const winnerBytes = ch1.status === 200 ? chunkA : chunkB;
      // Same-content retry of winning chunk -> 200 idempotent
      expect((await app.request(`/v1/oltp/sync/uploads/${scSessionId}/chunks/0`, { method: 'PUT', headers: { 'X-Oltp-Tenant-Id': tenantId, 'X-Oltp-User-Id': sysAdminId, 'X-Chunk-Sha256': sha256Hex(winnerBytes) }, body: winnerBytes })).status).toBe(200);
    });
  }
);
