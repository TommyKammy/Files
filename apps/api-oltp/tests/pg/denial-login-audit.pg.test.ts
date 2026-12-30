import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Pool } from 'pg';
import { sql } from 'kysely';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import {
  encryptCookiePayload,
  LOCAL_DEV_OIDC_STATE_COOKIE,
  LOCAL_DEV_SESSION_COOKIE,
} from '../../src/domain/oidc.js';
import { resolveHidden404AuthzDenial } from '../../src/repositories/denial-audit-repository.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import { extractRequestTargetContext } from '../../src/security/denial-audit.js';
import {
  createFsSyncObjectStore,
  type SyncObjectStore,
} from '../../src/repositories/sync-object-store.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_denial_audit';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const APP_ORIGIN = 'http://127.0.0.1:3000';

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function testHeaders(tenantId: string, userId: string, reqId?: string) {
  return {
    'Content-Type': 'application/json',
    'X-Oltp-Tenant-Id': tenantId,
    'X-Oltp-User-Id': userId,
    ...(reqId ? { 'X-Request-Id': reqId } : {}),
  };
}

describe.skipIf(!ADMIN_URL)(
  'Issue #45 (C-06c): authorization denial audits, hidden 404 audits, OIDC failure audits, and unattributable operational logs',
  () => {
    let adminPool: Pool;
    let appDbHandle: OltpDbHandle;
    let tmpDir: string;
    let objectStore: SyncObjectStore;

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_URL! });
      await runOltpMigrations(adminPool, { installPgBoss: true });
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });
      appDbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD), { max: 8 });
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-denial-audit-'));
      objectStore = createFsSyncObjectStore(tmpDir);
    });

    afterAll(async () => {
      await appDbHandle?.close();
      await adminPool?.end();
      if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it('audits all core denials (including gateway rollback fix, pre-lookup batch IDs, hidden 404s, and OIDC failures) while routing unattributable credentials to operational logs', async () => {
      const tenantId = `tenant-c06c-${crypto.randomUUID().slice(0, 8)}`;
      const otherTenantId = `tenant-c06c-other-${crypto.randomUUID().slice(0, 8)}`;
      const ownerId = crypto.randomUUID();
      const uploaderId = crypto.randomUUID();
      const viewerId = crypto.randomUUID();
      const outsiderId = crypto.randomUUID();
      const otherTenantUserId = crypto.randomUUID();
      const stateCookieKey = crypto.randomBytes(32).toString('hex');
      const operationalLogs: Array<Record<string, unknown>> = [];

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'C-06c Test Tenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: ownerId,
              tenant_id: tenantId,
              email: 'owner@example.test',
              display_name: 'Owner',
              role: 'sys_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: uploaderId,
              tenant_id: tenantId,
              email: 'uploader@example.test',
              display_name: 'Uploader Only',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: viewerId,
              tenant_id: tenantId,
              email: 'viewer@example.test',
              display_name: 'Viewer Only',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: outsiderId,
              tenant_id: tenantId,
              email: 'outsider@example.test',
              display_name: 'Outsider',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
          ])
          .execute();
      });
      await withTenantTransaction(appDbHandle.db, otherTenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: otherTenantId, name: 'Other Tenant', slug: otherTenantId })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: otherTenantUserId,
            tenant_id: otherTenantId,
            email: 'other@example.test',
            display_name: 'Other Tenant User',
            role: 'member',
            user_type: 'member',
            status: 'active',
          })
          .execute();
      });

      const oidcProvider = {
        id: 'prov-ok',
        provider: 'okta' as const,
        issuer: 'https://idp.example.test',
        audience: 'files-app',
        discoveryUrl: 'https://idp.example.test/.well-known/openid-configuration',
        allowedDomains: ['example.test'],
        allowLoopbackHttp: false,
      };
      const fakeIdpFetch: typeof fetch = async (input) => {
        const url = String(input);
        if (url.includes('openid-configuration')) {
          return new Response(
            JSON.stringify({
              issuer: oidcProvider.issuer,
              token_endpoint: 'https://idp.example.test/oauth/token',
              jwks_uri: 'https://idp.example.test/oauth/keys',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ error: 'invalid_grant' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json' },
        });
      };

      const app = createOltpApp({
        db: appDbHandle.db,
        allowTestHeaderAuth: true,
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        syncObjectStore: objectStore,
        onSecurityOperationalLog: (entry) => operationalLogs.push(entry),
        dataPlane: {
          gatewayBaseUrl: 'http://127.0.0.1:9',
          ticketSecret: crypto.randomBytes(32).toString('hex'),
          internalToken: crypto.randomBytes(32).toString('hex'),
          ticketTtlSeconds: 60,
        },
        oidc: {
          defaultTenantId: tenantId,
          appOrigin: APP_ORIGIN,
          stateCookieKey,
          allowInsecureLocalCookies: true,
          providers: [oidcProvider],
          fetch: fakeIdpFetch,
        },
      });

      const loginCookie = async (userId: string): Promise<string> => {
        const res = await app.fetch(
          new Request(`${APP_ORIGIN}/auth/dev-login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: APP_ORIGIN },
            body: JSON.stringify({ userId }),
          })
        );
        expect(res.status).toBe(200);
        return res.headers.get('set-cookie')!.split(';')[0]!;
      };

      const ownerCookie = await loginCookie(ownerId);
      const uploaderCookie = await loginCookie(uploaderId);
      const viewerCookie = await loginCookie(viewerId);
      const outsiderCookie = await loginCookie(outsiderId);

      const webHeaders = (cookie: string, reqId?: string) => ({
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        Cookie: cookie,
        ...(reqId ? { 'X-Request-Id': reqId } : {}),
      });

      // Fixture: shared folder (uploader + viewer), private folder (owner only), files.
      const sharedFolder = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@example.test',
          name: 'SharedWorkspace',
          parentId: null,
          classification: 'internal',
        })
      );
      const privateFolder = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@example.test',
          name: 'ExecutivePrivate',
          parentId: null,
          classification: 'confidential',
        })
      );
      const uploaderOwnedFolder = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: uploaderId,
          actorEmail: 'uploader@example.test',
          name: 'UploaderOwn',
          parentId: null,
          classification: 'internal',
        })
      );
      const sharedFileId = crypto.randomUUID();
      const privateFileId = crypto.randomUUID();
      const otherSessionId = crypto.randomUUID();

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: sharedFolder.folderId,
              grantee_type: 'user',
              grantee_id: uploaderId,
              role: 'uploader',
              granted_by: ownerId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: sharedFolder.folderId,
              grantee_type: 'user',
              grantee_id: viewerId,
              role: 'viewer',
              granted_by: ownerId,
            },
          ])
          .execute();
        await tx
          .insertInto('files')
          .values([
            {
              id: sharedFileId,
              tenant_id: tenantId,
              folder_id: sharedFolder.folderId,
              name: 'shared-doc.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '12',
              classification: 'internal',
              upload_state: 'active',
              created_by: ownerId,
              updated_by: ownerId,
            },
            {
              id: privateFileId,
              tenant_id: tenantId,
              folder_id: privateFolder.folderId,
              name: 'secret-board.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '24',
              classification: 'confidential',
              upload_state: 'active',
              created_by: ownerId,
              updated_by: ownerId,
            },
          ])
          .execute();
        await tx
          .insertInto('sync_upload_sessions')
          .values({
            id: otherSessionId,
            tenant_id: tenantId,
            actor_id: ownerId,
            folder_id: privateFolder.folderId,
            file_id: null,
            file_name: 'owner-upload.bin',
            relative_path: 'owner-upload.bin',
            mime_type: 'application/octet-stream',
            expected_sha256: 'a'.repeat(64),
            total_size_bytes: '10',
            chunk_size_bytes: 4096,
            chunk_count: 1,
            authz_epoch: '0',
            expires_at: new Date(Date.now() + 60_000),
          })
          .execute();
      });

      // Mint an API token with ONLY folders:read scoped to sharedFolder (for pre-lookup scope denial).
      const tokenRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/api-tokens`, {
          method: 'POST',
          headers: { ...webHeaders(ownerCookie), 'Idempotency-Key': `tok-${crypto.randomUUID()}` },
          body: JSON.stringify({
            name: 'ReadOnlyFoldersToken',
            purpose: 'Testing pre-lookup scope denial',
            scopes: ['folders:read'],
            folderIds: [sharedFolder.folderId],
            includeSubfolders: true,
            expiresInDays: 7,
          }),
        })
      );
      expect(tokenRes.status).toBe(201);
      const mintedJson = (await tokenRes.json()) as {
        token: string;
        apiToken: { id: string };
      };
      const mintedToken = mintedJson.token;
      const mintedTokenId = mintedJson.apiToken.id;

      // Helper to fetch blocked audits by correlation ID.
      const getAuditsByCorr = async (corrId: string) =>
        withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          tx
            .selectFrom('audit_logs')
            .select([
              'actor_id',
              'action',
              'target_type',
              'target_id',
              'status',
              'scope_snapshot_json',
              'metadata_json',
            ])
            .where('correlation_id', '=', corrId)
            .where('status', '=', 'blocked')
            .execute()
        );

      const countTotalBlocked = async (): Promise<number> => {
        const rows = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          tx
            .selectFrom('audit_logs')
            .select('id')
            .where('status', '=', 'blocked')
            .execute()
        );
        return rows.length;
      };

      const assert404ByteAndHeaderParity = async (resA: Response, resB: Response) => {
        expect(resA.status).toBe(404);
        expect(resB.status).toBe(404);
        const bytesA = new Uint8Array(await resA.arrayBuffer());
        const bytesB = new Uint8Array(await resB.arrayBuffer());
        expect(Buffer.from(bytesA).equals(Buffer.from(bytesB))).toBe(true);
        const normalizeHeaders = (r: Response) => {
          const out: Record<string, string> = {};
          for (const [k, v] of r.headers.entries()) {
            const lk = k.toLowerCase();
            if (lk === 'x-request-id' || lk === 'x-trace-id' || lk === 'date') continue;
            out[lk] = v;
          }
          return out;
        };
        expect(normalizeHeaders(resA)).toEqual(normalizeHeaders(resB));
      };

      // 1. Download denial WITH Data Plane Gateway configured (regression for rollback bug!).
      const gwDlRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${sharedFileId}/content?intent=download`, {
          headers: webHeaders(uploaderCookie, 'c06c-gw-dl'),
        })
      );
      expect(gwDlRes.status).toBe(403);
      const gwDlAudits = await getAuditsByCorr('c06c-gw-dl');
      expect(gwDlAudits).toHaveLength(1);
      expect(gwDlAudits[0]).toMatchObject({
        actor_id: uploaderId,
        action: 'delivery.ticket.denied',
        target_type: 'file',
        target_id: sharedFileId,
        status: 'blocked',
      });

      // 2. /v1/oltp/* delivery ticket denial + invalid secondary ID exclusion (R2-P1-02).
      const oltpDlRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${sharedFileId}/delivery-ticket`, {
          method: 'POST',
          headers: testHeaders(tenantId, uploaderId, 'c06c-oltp-dl'),
          body: JSON.stringify({ intent: 'download', versionId: 'bad version with spaces' }),
        })
      );
      expect(oltpDlRes.status).toBe(403);
      const oltpDlAudits = await getAuditsByCorr('c06c-oltp-dl');
      expect(oltpDlAudits).toHaveLength(1);
      expect(oltpDlAudits[0]).toMatchObject({
        actor_id: uploaderId,
        action: 'delivery.ticket.denied',
        target_id: sharedFileId,
        status: 'blocked',
        metadata_json: expect.objectContaining({
          targetIds: [sharedFileId],
        }),
      });
      expect(JSON.stringify(oltpDlAudits[0])).not.toContain('bad version with spaces');

      // 2b. Hidden-404 delivery ticket merges validated secondary IDs (R2-P2-02).
      const hiddenVerId = crypto.randomUUID();
      const hiddenDlRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${privateFileId}/delivery-ticket`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-hidden-dl-merge'),
          body: JSON.stringify({ intent: 'download', versionId: hiddenVerId }),
        })
      );
      expect(hiddenDlRes.status).toBe(404);
      const hiddenDlAudits = await getAuditsByCorr('c06c-hidden-dl-merge');
      expect(hiddenDlAudits).toHaveLength(1);
      expect(hiddenDlAudits[0]).toMatchObject({
        target_type: 'file',
        target_id: privateFileId,
        metadata_json: expect.objectContaining({
          targetIds: expect.arrayContaining([privateFileId, hiddenVerId]),
        }),
      });

      // 2c. Preview-only principal with absent object payload returns 404 and 0 blocked audits (R2-P2-04).
      const previewerId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('users')
          .values({
            id: previewerId,
            tenant_id: tenantId,
            email: 'previewer@example.test',
            display_name: 'Previewer Only',
            role: 'member',
            user_type: 'member',
            status: 'active',
          })
          .execute();
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: sharedFolder.folderId,
            grantee_type: 'user',
            grantee_id: previewerId,
            role: 'previewer',
            granted_by: ownerId,
          })
          .execute();
      });
      const previewerCookie = await loginCookie(previewerId);
      const previewMissRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${sharedFileId}/content?intent=preview`, {
          headers: webHeaders(previewerCookie, 'c06c-preview-miss'),
        })
      );
      expect(previewMissRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-preview-miss')).toHaveLength(0);

      // 3. Upload denial (viewer-only on /api/files/upload-init and /v1/oltp/sync/uploads/init).
      const webUpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/upload-init`, {
          method: 'POST',
          headers: webHeaders(viewerCookie, 'c06c-web-up'),
          body: JSON.stringify({
            folderId: sharedFolder.folderId,
            fileName: 'blocked.txt',
            sizeBytes: 10,
          }),
        })
      );
      expect(webUpRes.status).toBe(403);
      const webUpAudits = await getAuditsByCorr('c06c-web-up');
      expect(webUpAudits).toHaveLength(1);
      expect(webUpAudits[0]).toMatchObject({
        actor_id: viewerId,
        action: 'file.upload_denied',
        status: 'blocked',
        metadata_json: expect.objectContaining({
          operationKind: 'write',
          targetIds: expect.arrayContaining([sharedFolder.folderId]),
        }),
      });

      const oltpUpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/sync/uploads/init`, {
          method: 'POST',
          headers: testHeaders(tenantId, viewerId, 'c06c-oltp-up'),
          body: JSON.stringify({
            folderId: sharedFolder.folderId,
            relativePath: 'blocked.txt',
            expectedSha256: 'b'.repeat(64),
            totalSizeBytes: 10,
            chunkSizeBytes: 4096,
            chunkCount: 1,
          }),
        })
      );
      expect(oltpUpRes.status).toBe(403);
      const oltpUpAudits = await getAuditsByCorr('c06c-oltp-up');
      expect(oltpUpAudits).toHaveLength(1);
      expect(oltpUpAudits[0]).toMatchObject({
        actor_id: viewerId,
        action: 'file.upload_denied',
        metadata_json: expect.objectContaining({
          operationKind: 'write',
          targetIds: expect.arrayContaining([sharedFolder.folderId]),
        }),
      });

      // 4. Share denial (uploader-only on POST /api/permissions).
      const shareRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/permissions`, {
          method: 'POST',
          headers: webHeaders(uploaderCookie, 'c06c-share'),
          body: JSON.stringify({
            targetType: 'file',
            targetId: sharedFileId,
            granteeType: 'user',
            granteeId: outsiderId,
            role: 'viewer',
          }),
        })
      );
      expect(shareRes.status).toBe(403);
      const shareAudits = await getAuditsByCorr('c06c-share');
      expect(shareAudits).toHaveLength(1);
      expect(shareAudits[0]).toMatchObject({
        actor_id: uploaderId,
        action: 'permission.share_denied',
        metadata_json: expect.objectContaining({
          operationKind: 'write',
          targetIds: expect.arrayContaining([sharedFileId, outsiderId]),
        }),
      });

      // 5. Delete denial (uploader-only on DELETE /api/files/:fileId).
      const delRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${sharedFileId}`, {
          method: 'DELETE',
          headers: webHeaders(uploaderCookie, 'c06c-del'),
        })
      );
      expect(delRes.status).toBe(403);
      const delAudits = await getAuditsByCorr('c06c-del');
      expect(delAudits).toHaveLength(1);
      expect(delAudits[0]).toMatchObject({
        actor_id: uploaderId,
        action: 'file.delete_denied',
        target_id: sharedFileId,
        metadata_json: expect.objectContaining({
          operationKind: 'write',
        }),
      });

      // 6. Move denial (mid-operation reference to another user's private folder!).
      const moveRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/folders/${uploaderOwnedFolder.folderId}/move`, {
          method: 'POST',
          headers: webHeaders(uploaderCookie, 'c06c-move'),
          body: JSON.stringify({ targetParentId: privateFolder.folderId }),
        })
      );
      expect([403, 404]).toContain(moveRes.status);
      const moveAudits = await getAuditsByCorr('c06c-move');
      expect(moveAudits).toHaveLength(1);
      expect(moveAudits[0]).toMatchObject({
        actor_id: uploaderId,
        action: 'folder.move_denied',
        metadata_json: expect.objectContaining({
          operationKind: 'write',
          targetIds: expect.arrayContaining([
            uploaderOwnedFolder.folderId,
            privateFolder.folderId,
          ]),
        }),
      });

      // 7. View/Read denial via /v1/oltp/* governance read (outsider -> 403/404).
      // Assert total blocked-row delta is EXACTLY 1 (catches P1-02 duplicate without correlation_id!).
      const govBlockedBefore = await countTotalBlocked();
      const govReadRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${sharedFileId}/governance`, {
          headers: testHeaders(tenantId, outsiderId, 'c06c-read-gov'),
        })
      );
      expect([403, 404]).toContain(govReadRes.status);
      expect((await countTotalBlocked()) - govBlockedBefore).toBe(1);
      const govReadAudits = await getAuditsByCorr('c06c-read-gov');
      expect(govReadAudits).toHaveLength(1);
      expect(govReadAudits[0]).toMatchObject({
        actor_id: outsiderId,
        action: 'file.governance.read',
        target_id: sharedFileId,
        status: 'blocked',
      });

      // 7b. OLTP folder move denial (P2-01 + P2-04: canonical :id route key + both src & dst targetIds!).
      const oltpMoveBefore = await countTotalBlocked();
      const oltpMoveRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/folders/${uploaderOwnedFolder.folderId}/move`, {
          method: 'POST',
          headers: testHeaders(tenantId, uploaderId, 'c06c-oltp-move'),
          body: JSON.stringify({ targetParentId: privateFolder.folderId }),
        })
      );
      expect(oltpMoveRes.status).toBe(403);
      expect((await countTotalBlocked()) - oltpMoveBefore).toBe(1);
      const oltpMoveAudits = await getAuditsByCorr('c06c-oltp-move');
      expect(oltpMoveAudits).toHaveLength(1);
      expect(oltpMoveAudits[0]).toMatchObject({
        actor_id: uploaderId,
        status: 'blocked',
        metadata_json: expect.objectContaining({
          targetIds: expect.arrayContaining([
            uploaderOwnedFolder.folderId,
            privateFolder.folderId,
          ]),
        }),
      });

      // 8. Hidden 404 vs truly nonexistent UUID: IDENTICAL raw bytes + headers, audit ONLY for existing hidden resource!
      const missingId = crypto.randomUUID();
      const hiddenFileRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${privateFileId}`, {
          headers: webHeaders(outsiderCookie, 'c06c-hidden-404'),
        })
      );
      const missingFileRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${missingId}`, {
          headers: webHeaders(outsiderCookie, 'c06c-missing-404'),
        })
      );
      await assert404ByteAndHeaderParity(hiddenFileRes, missingFileRes);

      const hiddenAudits = await getAuditsByCorr('c06c-hidden-404');
      expect(hiddenAudits).toHaveLength(1);
      expect(hiddenAudits[0]).toMatchObject({
        actor_id: outsiderId,
        action: 'file.read_denied',
        target_type: 'file',
        target_id: privateFileId,
        metadata_json: expect.objectContaining({
          operationKind: 'read',
          reason: 'not_authorized_hidden',
        }),
      });
      expect(await getAuditsByCorr('c06c-missing-404')).toHaveLength(0);

      // 8a. OLTP middleware path-param extraction (P1-01): hidden /v1/oltp/api-tokens/:tokenId vs nonexistent!
      const hiddenTokRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/api-tokens/${mintedTokenId}`, {
          headers: testHeaders(tenantId, outsiderId, 'c06c-oltp-tok-404'),
        })
      );
      const missingTokRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/api-tokens/${crypto.randomUUID()}`, {
          headers: testHeaders(tenantId, outsiderId, 'c06c-oltp-tok-miss'),
        })
      );
      await assert404ByteAndHeaderParity(hiddenTokRes, missingTokRes);
      const hiddenTokAudits = await getAuditsByCorr('c06c-oltp-tok-404');
      expect(hiddenTokAudits).toHaveLength(1);
      expect(hiddenTokAudits[0]).toMatchObject({
        actor_id: outsiderId,
        action: 'api_token.read_denied',
        target_type: 'api_token',
        target_id: mintedTokenId,
      });
      expect(await getAuditsByCorr('c06c-oltp-tok-miss')).toHaveLength(0);

      // 8a-2. PR #83 Codex P2: admin rotating another user's API token is owner-only hidden 404 -> MUST audit.
      const viewerMintRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/api-tokens`, {
          method: 'POST',
          headers: { ...webHeaders(viewerCookie), 'Idempotency-Key': `tok-${crypto.randomUUID()}` },
          body: JSON.stringify({
            name: 'Viewer token for rotate check',
            purpose: 'Testing owner-only rotate denial audit',
            scopes: ['files:metadata:read'],
            folderIds: [sharedFolder.folderId],
            includeSubfolders: true,
            expiresInDays: 7,
          }),
        })
      );
      expect(viewerMintRes.status).toBe(201);
      const viewerTokenId = ((await viewerMintRes.json()) as { apiToken: { id: string } })
        .apiToken.id;

      const adminRotateWebRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/api-tokens/${viewerTokenId}/rotate`, {
          method: 'POST',
          headers: webHeaders(ownerCookie, 'c06c-admin-rotate-web'),
        })
      );
      expect(adminRotateWebRes.status).toBe(404);
      const adminRotateWebAudits = await getAuditsByCorr('c06c-admin-rotate-web');
      expect(adminRotateWebAudits).toHaveLength(1);
      expect(adminRotateWebAudits[0]).toMatchObject({
        actor_id: ownerId,
        action: 'api_token.write_denied',
        target_type: 'api_token',
        target_id: viewerTokenId,
        metadata_json: expect.objectContaining({ reason: 'other_user_token' }),
      });

      const adminRotateOltpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/api-tokens/${viewerTokenId}/rotate`, {
          method: 'POST',
          headers: testHeaders(tenantId, ownerId, 'c06c-admin-rotate-oltp'),
        })
      );
      expect(adminRotateOltpRes.status).toBe(404);
      const adminRotateOltpAudits = await getAuditsByCorr('c06c-admin-rotate-oltp');
      expect(adminRotateOltpAudits).toHaveLength(1);
      expect(adminRotateOltpAudits[0]).toMatchObject({
        actor_id: ownerId,
        action: 'api_token.write_denied',
        target_type: 'api_token',
        target_id: viewerTokenId,
        metadata_json: expect.objectContaining({ reason: 'other_user_token' }),
      });

      // 8a-3. PR #83 Codex P2: ancestor-deleted file/folder returns 404 without spurious blocked audit.
      const ancFolder = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@example.test',
          name: 'AncestorDelParent',
          parentId: null,
          classification: 'internal',
        })
      );
      const descFolder = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@example.test',
          name: 'AncestorDelChild',
          parentId: ancFolder.folderId,
          classification: 'internal',
        })
      );
      const descFileId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: ancFolder.folderId,
            grantee_type: 'user',
            grantee_id: viewerId,
            role: 'viewer',
            granted_by: ownerId,
          })
          .execute();
        await tx
          .insertInto('files')
          .values({
            id: descFileId,
            tenant_id: tenantId,
            folder_id: descFolder.folderId,
            name: 'under-deleted-parent.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '5',
            classification: 'internal',
            upload_state: 'active',
            created_by: ownerId,
            updated_by: ownerId,
          })
          .execute();
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', ancFolder.folderId)
          .execute();
      });

      const ancDelFileRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${descFileId}`, {
          headers: webHeaders(viewerCookie, 'c06c-anc-del-file'),
        })
      );
      expect(ancDelFileRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-anc-del-file')).toHaveLength(0);

      const ancDelFolderRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/folders/${descFolder.folderId}/children`, {
          headers: webHeaders(viewerCookie, 'c06c-anc-del-folder'),
        })
      );
      expect(ancDelFolderRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-anc-del-folder')).toHaveLength(0);

      // P2 (local Codex fix1): moving an ancestor-deleted source into an unauthorized destination
      // on /v1/oltp/folders/:folderId/move returns source-not-found 404 with ZERO blocked audits
      // (no false destination denial).
      const moveDelSrcRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/folders/${descFolder.folderId}/move`, {
          method: 'POST',
          headers: testHeaders(tenantId, viewerId, 'c06c-move-anc-del-src'),
          body: JSON.stringify({ targetParentId: privateFolder.folderId }),
        })
      );
      expect(moveDelSrcRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-move-anc-del-src')).toHaveLength(0);

      // P3 (local Codex fix1): bearer API-token requests with sufficient route scope must NOT
      // emit false token_folder_out_of_scope for ancestor-deleted file/folder, while an active
      // out-of-scope file MUST emit 1 blocked audit.
      const metaTokRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/api-tokens`, {
          method: 'POST',
          headers: { ...webHeaders(ownerCookie), 'Idempotency-Key': `tok-${crypto.randomUUID()}` },
          body: JSON.stringify({
            name: 'AncestorDelTokenCheck',
            purpose: 'Verify deleted ancestor precedes token scope check',
            scopes: ['files:metadata:read', 'folders:read'],
            folderIds: [sharedFolder.folderId],
            includeSubfolders: true,
            expiresInDays: 7,
          }),
        })
      );
      expect(metaTokRes.status).toBe(201);
      const metaToken = ((await metaTokRes.json()) as { token: string }).token;

      const tokDelFileRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${descFileId}`, {
          headers: {
            Authorization: `Bearer ${metaToken}`,
            'X-Request-Id': 'c06c-tok-anc-del-file',
          },
        })
      );
      expect(tokDelFileRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-tok-anc-del-file')).toHaveLength(0);

      const tokDelFolderRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/folders/${descFolder.folderId}/children`, {
          headers: {
            Authorization: `Bearer ${metaToken}`,
            'X-Request-Id': 'c06c-tok-anc-del-folder',
          },
        })
      );
      expect(tokDelFolderRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-tok-anc-del-folder')).toHaveLength(0);

      const tokActiveOutOfScopeRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${privateFileId}`, {
          headers: {
            Authorization: `Bearer ${metaToken}`,
            'X-Request-Id': 'c06c-tok-active-oos-file',
          },
        })
      );
      expect(tokActiveOutOfScopeRes.status).toBe(404);
      const tokOosAudits = await getAuditsByCorr('c06c-tok-active-oos-file');
      expect(tokOosAudits).toHaveLength(1);
      expect(tokOosAudits[0]!.metadata_json).toMatchObject({
        reason: 'token_folder_out_of_scope',
      });

      // PR #83 Codex P2 (5069345867): deleted comments and non-comment activity entries
      // MUST return 404 with ZERO blocked audits when retried by an admin (or PATCHed).
      const deletedCmtId = crypto.randomUUID();
      const activityEntryId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('timeline_entries')
          .values([
            {
              id: deletedCmtId,
              tenant_id: tenantId,
              item_type: 'file',
              item_id: sharedFileId,
              seq: '9001',
              family: 'comment',
              event_type: 'comment.created',
              audience: 'participants',
              actor_kind: 'user',
              actor_id: viewerId,
              actor_label: 'Viewer',
              summary: '削除されたコメント',
              content_state: 'deleted',
              projection_version: 2,
              source_name: 'files-oltp',
              source_event_id: `cmt-del-${deletedCmtId}`,
            },
            {
              id: activityEntryId,
              tenant_id: tenantId,
              item_type: 'file',
              item_id: sharedFileId,
              seq: '9002',
              family: 'activity',
              event_type: 'file.viewed',
              audience: 'participants',
              actor_kind: 'user',
              actor_id: viewerId,
              actor_label: 'Viewer',
              summary: 'Viewed',
              content_state: 'visible',
              projection_version: 1,
              source_name: 'files-oltp',
              source_event_id: `act-${activityEntryId}`,
            },
          ])
          .execute();
      });

      const delCmt2Res = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${deletedCmtId}`, {
          method: 'DELETE',
          headers: webHeaders(ownerCookie, 'c06c-cmt-deleted-retry'),
        })
      );
      expect(delCmt2Res.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-deleted-retry')).toHaveLength(0);

      const patchDeletedCmtRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${deletedCmtId}`, {
          method: 'PATCH',
          headers: webHeaders(ownerCookie, 'c06c-cmt-deleted-patch'),
          body: JSON.stringify({ body: 'edited' }),
        })
      );
      expect(patchDeletedCmtRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-deleted-patch')).toHaveLength(0);

      const delActivityRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${activityEntryId}`, {
          method: 'DELETE',
          headers: webHeaders(ownerCookie, 'c06c-cmt-activity-del'),
        })
      );
      expect(delActivityRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-activity-del')).toHaveLength(0);

      const patchActivityRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${activityEntryId}`, {
          method: 'PATCH',
          headers: webHeaders(ownerCookie, 'c06c-cmt-activity-patch'),
          body: JSON.stringify({ body: 'edited' }),
        })
      );
      expect(patchActivityRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-activity-patch')).toHaveLength(0);

      // Non-admin, non-author cases verify the SQL filters independently of !isTenantAdmin(user).
      const nonAdminDelCmtRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${deletedCmtId}`, {
          method: 'DELETE',
          headers: webHeaders(uploaderCookie, 'c06c-cmt-deleted-nonadmin'),
        })
      );
      expect(nonAdminDelCmtRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-deleted-nonadmin')).toHaveLength(0);

      const nonAdminPatchActRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${activityEntryId}`, {
          method: 'PATCH',
          headers: webHeaders(uploaderCookie, 'c06c-cmt-activity-nonadmin'),
          body: JSON.stringify({ body: 'edited' }),
        })
      );
      expect(nonAdminPatchActRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-activity-nonadmin')).toHaveLength(0);

      // PR #83 Codex P2 (5069394627): viewer/previewer lacks owner/co_owner/editor restore grant
      // on a soft-deleted file with an active parent -> all 4 restore routes return hidden 404
      // AND MUST record 1 blocked audit each.
      const trashedFileId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: trashedFileId,
            tenant_id: tenantId,
            folder_id: sharedFolder.folderId,
            name: 'trashed-viewer-denied.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '7',
            classification: 'internal',
            upload_state: 'active',
            deleted_at: new Date(),
            created_by: ownerId,
            updated_by: ownerId,
          })
          .execute();
      });

      const restoreCases = [
        {
          url: `${APP_ORIGIN}/api/trash/restore-preview`,
          headers: webHeaders(viewerCookie, 'c06c-restore-prev-web'),
          body: { targetType: 'file', targetId: trashedFileId },
          corr: 'c06c-restore-prev-web',
        },
        {
          url: `${APP_ORIGIN}/api/trash/restore`,
          headers: webHeaders(viewerCookie, 'c06c-restore-web'),
          body: { targetType: 'file', targetId: trashedFileId },
          corr: 'c06c-restore-web',
        },
        {
          url: `${APP_ORIGIN}/v1/oltp/trash/restore-preview`,
          headers: testHeaders(tenantId, viewerId, 'c06c-restore-prev-oltp'),
          body: { targetType: 'file', targetId: trashedFileId },
          corr: 'c06c-restore-prev-oltp',
        },
        {
          url: `${APP_ORIGIN}/v1/oltp/trash/restore`,
          headers: testHeaders(tenantId, viewerId, 'c06c-restore-oltp'),
          body: { targetType: 'file', targetId: trashedFileId },
          corr: 'c06c-restore-oltp',
        },
      ];
      for (const tc of restoreCases) {
        const res = await app.fetch(
          new Request(tc.url, {
            method: 'POST',
            headers: tc.headers,
            body: JSON.stringify(tc.body),
          })
        );
        expect(res.status).toBe(404);
        const audits = await getAuditsByCorr(tc.corr);
        expect(audits).toHaveLength(1);
        expect(audits[0]).toMatchObject({
          actor_id: viewerId,
          target_type: 'file',
          target_id: trashedFileId,
          metadata_json: expect.objectContaining({ reason: 'not_authorized_hidden' }),
        });
      }

      // PR #83 Codex P2 (5069440375): visible comments on soft-deleted file or ancestor-deleted
      // folder MUST return 404 with ZERO blocked audits for non-admin, non-author callers.
      const cmtOnTrashedFileId = crypto.randomUUID();
      const cmtOnAncDelFolderId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('timeline_entries')
          .values([
            {
              id: cmtOnTrashedFileId,
              tenant_id: tenantId,
              item_type: 'file',
              item_id: trashedFileId,
              seq: '9003',
              family: 'comment',
              event_type: 'comment.created',
              audience: 'participants',
              actor_kind: 'user',
              actor_id: viewerId,
              actor_label: 'Viewer',
              summary: 'Comment on deleted file',
              content_state: 'visible',
              projection_version: 1,
              source_name: 'files-oltp',
              source_event_id: `cmt-del-file-${cmtOnTrashedFileId}`,
            },
            {
              id: cmtOnAncDelFolderId,
              tenant_id: tenantId,
              item_type: 'folder',
              item_id: descFolder.folderId,
              seq: '9004',
              family: 'comment',
              event_type: 'comment.created',
              audience: 'participants',
              actor_kind: 'user',
              actor_id: viewerId,
              actor_label: 'Viewer',
              summary: 'Comment on ancestor-deleted folder',
              content_state: 'visible',
              projection_version: 1,
              source_name: 'files-oltp',
              source_event_id: `cmt-anc-fld-${cmtOnAncDelFolderId}`,
            },
          ])
          .execute();
      });

      const delCmtTrashedFileRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${cmtOnTrashedFileId}`, {
          method: 'DELETE',
          headers: webHeaders(uploaderCookie, 'c06c-cmt-trashed-file-del'),
        })
      );
      expect(delCmtTrashedFileRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-trashed-file-del')).toHaveLength(0);

      const patchCmtTrashedFileRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${cmtOnTrashedFileId}`, {
          method: 'PATCH',
          headers: webHeaders(uploaderCookie, 'c06c-cmt-trashed-file-patch'),
          body: JSON.stringify({ body: 'edited' }),
        })
      );
      expect(patchCmtTrashedFileRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-trashed-file-patch')).toHaveLength(0);

      const delCmtAncFolderRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${cmtOnAncDelFolderId}`, {
          method: 'DELETE',
          headers: webHeaders(uploaderCookie, 'c06c-cmt-anc-folder-del'),
        })
      );
      expect(delCmtAncFolderRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-anc-folder-del')).toHaveLength(0);

      const patchCmtAncFolderRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/comments/${cmtOnAncDelFolderId}`, {
          method: 'PATCH',
          headers: webHeaders(uploaderCookie, 'c06c-cmt-anc-folder-patch'),
          body: JSON.stringify({ body: 'edited' }),
        })
      );
      expect(patchCmtAncFolderRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-cmt-anc-folder-patch')).toHaveLength(0);

      // PR #83 Codex P2 (5069486608): version-only API token calling upload-init with
      // conflictPolicy='new_version' and nonexistent targetFileId in authorized folder
      // returns 404 FILE_NOT_FOUND with ZERO blocked audits.
      const verOnlyTokRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/api-tokens`, {
          method: 'POST',
          headers: { ...webHeaders(ownerCookie), 'Idempotency-Key': `tok-${crypto.randomUUID()}` },
          body: JSON.stringify({
            name: 'VersionOnlyUploadToken',
            purpose: 'Verify upload_init uses item.upload_version for new_version policy',
            scopes: ['files:version:create'],
            folderIds: [sharedFolder.folderId],
            includeSubfolders: true,
            expiresInDays: 7,
          }),
        })
      );
      expect(verOnlyTokRes.status).toBe(201);
      const verOnlyToken = ((await verOnlyTokRes.json()) as { token: string }).token;

      const verOnlyInitRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/upload-init`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${verOnlyToken}`,
            'X-Request-Id': 'c06c-upload-init-ver-only-404',
          },
          body: JSON.stringify({
            folderId: sharedFolder.folderId,
            fileName: 'missing-target.bin',
            mimeType: 'application/octet-stream',
            sizeBytes: 12,
            conflictPolicy: 'new_version',
            targetFileId: crypto.randomUUID(),
          }),
        })
      );
      expect(verOnlyInitRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-upload-init-ver-only-404')).toHaveLength(0);

      // Option 2 (local Codex fix6): targetFileId belonging to a different folder than folderId
      // returns genuine 404 FILE_NOT_FOUND matching web-bff-routes.ts:3658 with ZERO blocked audits.
      const verOnlyCrossFolderRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/upload-init`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${verOnlyToken}`,
            'X-Request-Id': 'c06c-upload-init-cross-folder-404',
          },
          body: JSON.stringify({
            folderId: sharedFolder.folderId,
            fileName: 'wrong-folder.bin',
            mimeType: 'application/octet-stream',
            sizeBytes: 12,
            conflictPolicy: 'new_version',
            targetFileId: privateFileId,
          }),
        })
      );
      expect(verOnlyCrossFolderRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-upload-init-cross-folder-404')).toHaveLength(0);

      // Local Codex fix7: replaying an actor-owned upload_operations row outside the token's
      // folder scope on upload-init (with an authorized request folderId and missing targetFileId)
      // returns 404 UPLOAD_OPERATION_NOT_FOUND and MUST record 1 token_folder_out_of_scope audit.
      const replayOosOpId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('upload_operations')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            actor_id: ownerId,
            operation_id: replayOosOpId,
            request_fingerprint: 'c'.repeat(64),
            folder_id: privateFolder.folderId,
            target_file_id: privateFileId,
            file_name: 'private-replay.bin',
            size_bytes: '12',
            requested_classification: null,
            conflict_policy: 'new_version',
            expected_base_version_id: null,
            expected_sha256: null,
            session_id: null,
            failure_code: null,
            file_id: null,
            version_id: null,
            version_num: null,
            sha256: null,
            committed_size_bytes: null,
            classification: null,
            completed_at: null,
            expires_at: new Date(Date.now() + 60_000),
            retention_until: new Date(Date.now() + 86_400_000),
          })
          .execute();
      });

      const replayOosRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/upload-init`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${verOnlyToken}`,
            'X-Request-Id': 'c06c-upload-init-replay-oos',
          },
          body: JSON.stringify({
            operationId: replayOosOpId.toUpperCase(),
            folderId: sharedFolder.folderId,
            fileName: 'missing-replay.bin',
            mimeType: 'application/octet-stream',
            sizeBytes: 12,
            conflictPolicy: 'new_version',
            targetFileId: crypto.randomUUID(),
          }),
        })
      );
      expect(replayOosRes.status).toBe(404);
      const replayOosAudits = await getAuditsByCorr('c06c-upload-init-replay-oos');
      expect(replayOosAudits).toHaveLength(1);
      expect(replayOosAudits[0]).toMatchObject({
        target_type: 'upload_operation',
        target_id: replayOosOpId,
        metadata_json: expect.objectContaining({ reason: 'token_folder_out_of_scope' }),
      });
      const replayOosMeta = replayOosAudits[0]!.metadata_json as { targetIds?: string[] };
      expect(
        (replayOosMeta.targetIds ?? []).filter(
          (id) => id.toLowerCase() === replayOosOpId.toLowerCase()
        )
      ).toEqual([replayOosOpId]);

      // PR #83 Codex P2 (5069486611): DELETE /api/notes/:fileId and /v1/oltp/notes/:fileId
      // against an ordinary binary file MUST return 404 with ZERO blocked audits even when
      // caller cannot preview the underlying binary file.
      const delNonNoteWebRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/notes/${privateFileId}`, {
          method: 'DELETE',
          headers: webHeaders(outsiderCookie, 'c06c-note-del-binary-web'),
        })
      );
      expect(delNonNoteWebRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-note-del-binary-web')).toHaveLength(0);

      const delNonNoteOltpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/notes/${privateFileId}`, {
          method: 'DELETE',
          headers: testHeaders(tenantId, outsiderId, 'c06c-note-del-binary-oltp'),
        })
      );
      expect(delNonNoteOltpRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-note-del-binary-oltp')).toHaveLength(0);

      // PR #83 Codex P2 (5069565113): whitespace-padded untrimmed route params return ordinary
      // missing-file 404 with ZERO blocked audits, while handlers that explicitly `.trim()`
      // their identifier still record the hidden authorization denial.
      const paddedFileRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/%20${privateFileId}%20`, {
          headers: webHeaders(outsiderCookie, 'c06c-padded-file-untrimmed'),
        })
      );
      expect(paddedFileRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-padded-file-untrimmed')).toHaveLength(0);

      const paddedTimelineRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/items/file/%20${privateFileId}%20/timeline`, {
          headers: webHeaders(outsiderCookie, 'c06c-padded-timeline-trimmed'),
        })
      );
      expect(paddedTimelineRes.status).toBe(403);
      const paddedTimelineAudits = await getAuditsByCorr('c06c-padded-timeline-trimmed');
      expect(paddedTimelineAudits).toHaveLength(1);
      expect(paddedTimelineAudits[0]!.action).toBe('timeline.read_denied');
      expect(paddedTimelineAudits[0]!.target_id).toBe(privateFileId);

      // P2-01 (local Codex fix9): GET /v1/oltp/files/:fileId/versions/:versionId trims both
      // params in getFileVersionMetadata, so padded private-file hidden 404 MUST still audit,
      // while authorized missing version MUST produce ZERO audits.
      const paddedVerDenyRes = await app.fetch(
        new Request(
          `${APP_ORIGIN}/v1/oltp/files/%20${privateFileId}%20/versions/%20${crypto.randomUUID()}%20`,
          { headers: testHeaders(tenantId, outsiderId, 'c06c-padded-ver-meta-deny') }
        )
      );
      expect(paddedVerDenyRes.status).toBe(404);
      const paddedVerDenyAudits = await getAuditsByCorr('c06c-padded-ver-meta-deny');
      expect(paddedVerDenyAudits).toHaveLength(1);
      expect(paddedVerDenyAudits[0]!.target_id).toBe(privateFileId);

      const paddedVerMissRes = await app.fetch(
        new Request(
          `${APP_ORIGIN}/v1/oltp/files/%20${sharedFileId}%20/versions/%20${crypto.randomUUID()}%20`,
          { headers: testHeaders(tenantId, ownerId, 'c06c-padded-ver-meta-miss') }
        )
      );
      expect(paddedVerMissRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-padded-ver-meta-miss')).toHaveLength(0);

      // P2-02 (local Codex fix9): padded nonexistent move source MUST return 404 with ZERO
      // blocked audits (no false destination denial).
      const paddedMoveMissSrcRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/folders/%20${crypto.randomUUID()}%20/move`, {
          method: 'POST',
          headers: testHeaders(tenantId, viewerId, 'c06c-padded-move-miss-src'),
          body: JSON.stringify({ targetParentId: privateFolder.folderId }),
        })
      );
      expect(paddedMoveMissSrcRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-padded-move-miss-src')).toHaveLength(0);

      // P2-03 (local Codex fix9): batch backfill denial retains trimmed fileIds[] and folderId.
      const padBackfill1 = crypto.randomUUID();
      const padBackfill2 = crypto.randomUUID();
      const padBackfillFld = crypto.randomUUID();
      const paddedBackfillFilesRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/governance/version-retentions/backfill`, {
          method: 'POST',
          headers: webHeaders(outsiderCookie, 'c06c-padded-backfill-files'),
          body: JSON.stringify({
            fileIds: [` ${padBackfill1} `, ` ${padBackfill2} `],
          }),
        })
      );
      expect(paddedBackfillFilesRes.status).toBe(403);
      const paddedBackfillFilesAudits = await getAuditsByCorr('c06c-padded-backfill-files');
      expect(paddedBackfillFilesAudits).toHaveLength(1);
      expect(
        (paddedBackfillFilesAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds
      ).toEqual(expect.arrayContaining([padBackfill1, padBackfill2]));

      const paddedBackfillFolderRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/governance/version-retentions/backfill`, {
          method: 'POST',
          headers: webHeaders(outsiderCookie, 'c06c-padded-backfill-folder'),
          body: JSON.stringify({
            folderId: ` ${padBackfillFld} `,
          }),
        })
      );
      expect(paddedBackfillFolderRes.status).toBe(403);
      const paddedBackfillFolderAudits = await getAuditsByCorr('c06c-padded-backfill-folder');
      expect(paddedBackfillFolderAudits).toHaveLength(1);
      expect(
        (paddedBackfillFolderAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds
      ).toEqual(expect.arrayContaining([padBackfillFld]));

      // P2-05 (local Codex fix9): Draflow workflow publish denial retains trimmed governance IDs.
      const paddedWfRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/workflows`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-padded-draflow-wf'),
          body: JSON.stringify({
            definitionId: ' wf_pad_def ',
            revision: 1,
            name: 'Padded Denied WF',
            triggerEvent: 'dlp.scan_completed',
            pinnedRuleId: ' rule_pad_pin ',
            pinnedRuleRevision: 1,
            approvalPolicyId: ' policy_pad_app ',
            approvalPolicyRevision: 1,
          }),
        })
      );
      expect(paddedWfRes.status).toBe(403);
      const paddedWfAudits = await getAuditsByCorr('c06c-padded-draflow-wf');
      expect(paddedWfAudits).toHaveLength(1);
      expect((paddedWfAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds).toEqual(
        expect.arrayContaining(['wf_pad_def', 'rule_pad_pin', 'policy_pad_app'])
      );

      // P2-06 (local Codex fix10): pre-lookup API-token denial on /api/governance/workflows
      // retains padded workflow/rule/policy IDs.
      const tokWfDenyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/governance/workflows`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${mintedToken}`,
            'X-Request-Id': 'c06c-padded-wf-tok-deny',
          },
          body: JSON.stringify({
            definitionId: ' wf_tok_pad ',
            revision: 1,
            name: 'Token Denied WF',
            triggerEvent: 'dlp.scan_completed',
            pinnedRuleId: ' rule_tok_pad ',
            pinnedRuleRevision: 1,
            approvalPolicyId: ' policy_tok_pad ',
            approvalPolicyRevision: 1,
          }),
        })
      );
      expect(tokWfDenyRes.status).toBe(403);
      const tokWfDenyAudits = await getAuditsByCorr('c06c-padded-wf-tok-deny');
      expect(tokWfDenyAudits).toHaveLength(1);
      expect((tokWfDenyAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds).toEqual(
        expect.arrayContaining(['wf_tok_pad', 'rule_tok_pad', 'policy_tok_pad'])
      );

      // P2-07 (local Codex fix10): non-admin legal-hold denial retains trimmed targetId.
      const paddedLegalHoldRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/legal-holds`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-padded-legal-hold'),
          body: JSON.stringify({
            targetType: 'file',
            targetId: ` ${privateFileId} `,
            reason: 'Audit trim check',
          }),
        })
      );
      expect(paddedLegalHoldRes.status).toBe(403);
      const paddedLegalHoldAudits = await getAuditsByCorr('c06c-padded-legal-hold');
      expect(paddedLegalHoldAudits).toHaveLength(1);
      expect(
        (paddedLegalHoldAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds
      ).toEqual(expect.arrayContaining([privateFileId]));

      // P2-08 (local Codex fix10): API-token creation with padded folderId where caller lacks
      // capability returns 403 and retains the trimmed folderId.
      const paddedTokCapRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/api-tokens`, {
          method: 'POST',
          headers: webHeaders(viewerCookie, 'c06c-padded-tok-cap'),
          body: JSON.stringify({
            name: 'ViewerUploadToken',
            purpose: 'Verify trimmed folderIds on capability denial',
            scopes: ['files:create'],
            folderIds: [` ${sharedFolder.folderId} `],
            includeSubfolders: false,
            expiresInDays: 7,
          }),
        })
      );
      expect(paddedTokCapRes.status).toBe(403);
      const paddedTokCapAudits = await getAuditsByCorr('c06c-padded-tok-cap');
      expect(paddedTokCapAudits).toHaveLength(1);
      expect(
        (paddedTokCapAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds
      ).toEqual(expect.arrayContaining([sharedFolder.folderId]));

      // P2-10 (local Codex fix10): duplicate query parameter follows Hono first-occurrence
      // semantics — missing first targetId MUST produce 404 with ZERO blocked audits.
      const dupPermRes = await app.fetch(
        new Request(
          `${APP_ORIGIN}/api/permissions?targetType=file&targetId=missing%20id&targetId=%20${privateFileId}%20`,
          { headers: webHeaders(outsiderCookie, 'c06c-dup-perm-query') }
        )
      );
      expect(dupPermRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-dup-perm-query')).toHaveLength(0);

      // PR #83 Codex P2 (5069793390): version prune accepts trashed active files, so
      // hidden-404 classification MUST audit soft-deleted and ancestor-deleted active files
      // on both /api and /v1/oltp namespaces while excluding missing, non-active, and visible targets.
      const trashedPrivateFileId = crypto.randomUUID();
      const trashedPendingFileId = crypto.randomUUID();
      const trashedGrantFolder = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          parentId: null,
          name: 'TrashedPruneGrantFolder',
          actorId: ownerId,
        })
      );
      const trashedGrantFileId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: trashedGrantFolder.folderId,
            grantee_type: 'user',
            grantee_id: viewerId,
            role: 'co_owner',
            granted_by: ownerId,
          })
          .execute();
        await tx
          .insertInto('files')
          .values([
            {
              id: trashedPrivateFileId,
              tenant_id: tenantId,
              folder_id: privateFolder.folderId,
              name: 'trashed-private-prune.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '5',
              classification: 'internal',
              upload_state: 'active',
              deleted_at: new Date(),
              created_by: ownerId,
              updated_by: ownerId,
            },
            {
              id: trashedPendingFileId,
              tenant_id: tenantId,
              folder_id: privateFolder.folderId,
              name: 'trashed-pending-prune.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '5',
              classification: 'internal',
              upload_state: 'pending',
              deleted_at: new Date(),
              created_by: ownerId,
              updated_by: ownerId,
            },
            {
              id: trashedGrantFileId,
              tenant_id: tenantId,
              folder_id: trashedGrantFolder.folderId,
              name: 'trashed-granted-prune.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '5',
              classification: 'internal',
              upload_state: 'active',
              deleted_at: new Date(),
              created_by: ownerId,
              updated_by: ownerId,
            },
          ])
          .execute();
      });

      const pruneWebTrashedRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${trashedPrivateFileId}/versions/prune`, {
          method: 'POST',
          headers: webHeaders(outsiderCookie, 'c06c-prune-trashed-web'),
          body: JSON.stringify({ dryRun: true }),
        })
      );
      expect(pruneWebTrashedRes.status).toBe(404);
      const pruneWebTrashedAudits = await getAuditsByCorr('c06c-prune-trashed-web');
      expect(pruneWebTrashedAudits).toHaveLength(1);
      expect(pruneWebTrashedAudits[0]!.action).toBe('file.delete_denied');
      expect(pruneWebTrashedAudits[0]!.target_id).toBe(trashedPrivateFileId);
      expect(pruneWebTrashedAudits[0]!.metadata_json).toMatchObject({
        reason: 'not_authorized_hidden',
      });

      const pruneOltpTrashedRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${trashedPrivateFileId}/versions/prune`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-prune-trashed-oltp'),
          body: JSON.stringify({ dryRun: true }),
        })
      );
      expect(pruneOltpTrashedRes.status).toBe(404);
      const pruneOltpTrashedAudits = await getAuditsByCorr('c06c-prune-trashed-oltp');
      expect(pruneOltpTrashedAudits).toHaveLength(1);
      expect(pruneOltpTrashedAudits[0]!.action).toBe('file.delete_denied');
      expect(pruneOltpTrashedAudits[0]!.target_id).toBe(trashedPrivateFileId);

      const pruneWebAncRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${descFileId}/versions/prune`, {
          method: 'POST',
          headers: webHeaders(outsiderCookie, 'c06c-prune-anc-web'),
          body: JSON.stringify({ dryRun: true }),
        })
      );
      expect(pruneWebAncRes.status).toBe(404);
      const pruneWebAncAudits = await getAuditsByCorr('c06c-prune-anc-web');
      expect(pruneWebAncAudits).toHaveLength(1);
      expect(pruneWebAncAudits[0]!.action).toBe('file.delete_denied');
      expect(pruneWebAncAudits[0]!.target_id).toBe(descFileId);

      const pruneOltpAncRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${descFileId}/versions/prune`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-prune-anc-oltp'),
          body: JSON.stringify({ dryRun: true }),
        })
      );
      expect(pruneOltpAncRes.status).toBe(404);
      const pruneOltpAncAudits = await getAuditsByCorr('c06c-prune-anc-oltp');
      expect(pruneOltpAncAudits).toHaveLength(1);
      expect(pruneOltpAncAudits[0]!.action).toBe('file.delete_denied');
      expect(pruneOltpAncAudits[0]!.target_id).toBe(descFileId);

      const pruneMissingRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${crypto.randomUUID()}/versions/prune`, {
          method: 'POST',
          headers: webHeaders(outsiderCookie, 'c06c-prune-missing'),
          body: JSON.stringify({ dryRun: true }),
        })
      );
      expect(pruneMissingRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-prune-missing')).toHaveLength(0);

      const prunePendingRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${trashedPendingFileId}/versions/prune`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-prune-pending'),
          body: JSON.stringify({ dryRun: true }),
        })
      );
      expect(prunePendingRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-prune-pending')).toHaveLength(0);

      const pruneGrantRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${trashedGrantFileId}/versions/prune`, {
          method: 'POST',
          headers: webHeaders(viewerCookie, 'c06c-prune-grant'),
          body: JSON.stringify({ dryRun: true }),
        })
      );
      expect(pruneGrantRes.status).toBe(200);
      expect(await getAuditsByCorr('c06c-prune-grant')).toHaveLength(0);

      // Direct classifier checks for API-token exclusion and trashed-folder purge grant visibility.
      const prunePrivCtx = extractRequestTargetContext({
        routeTemplate: '/api/files/:fileId/versions/prune',
        url: `${APP_ORIGIN}/api/files/${trashedPrivateFileId}/versions/prune`,
      }).context;
      expect(
        await resolveHidden404AuthzDenial(
          appDbHandle.db,
          {
            id: outsiderId,
            tenantId,
            email: 'outsider@example.com',
            role: 'member',
            userType: 'member',
            status: 'active',
            apiToken: {
              id: 'tok-prune-guard',
              tokenPrefix: 'fls_test',
              scopes: ['files:metadata:read'],
              folderIds: [sharedFolder.folderId],
              includeSubfolders: false,
              expiresAt: new Date(Date.now() + 60_000).toISOString(),
            },
          },
          {
            kind: 'file_version_prune',
            method: 'POST',
            routeTemplate: '/api/files/:fileId/versions/prune',
            context: prunePrivCtx,
          }
        )
      ).toBeNull();

      const pruneGrantCtx = extractRequestTargetContext({
        routeTemplate: '/api/files/:fileId/versions/prune',
        url: `${APP_ORIGIN}/api/files/${trashedGrantFileId}/versions/prune`,
      }).context;
      expect(
        await resolveHidden404AuthzDenial(
          appDbHandle.db,
          {
            id: viewerId,
            tenantId,
            email: 'viewer@example.com',
            role: 'member',
            userType: 'member',
            status: 'active',
          },
          {
            kind: 'file_version_prune',
            method: 'POST',
            routeTemplate: '/api/files/:fileId/versions/prune',
            context: pruneGrantCtx,
          }
        )
      ).toBeNull();

      // 8b. Authorized missing sub-resource (:versionId) produces 0 audits, while unauthorized file matches nonexistent file 404 byte-for-byte and produces 1!
      const authMissingVerRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${sharedFileId}/versions/${crypto.randomUUID()}`, {
          headers: testHeaders(tenantId, ownerId, 'c06c-auth-miss-ver'),
        })
      );
      expect(authMissingVerRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-auth-miss-ver')).toHaveLength(0);

      const missingFileVerRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${crypto.randomUUID()}/versions/${crypto.randomUUID()}`, {
          headers: testHeaders(tenantId, outsiderId, 'c06c-miss-file-ver'),
        })
      );
      const hiddenVerRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${privateFileId}/versions/${crypto.randomUUID()}`, {
          headers: testHeaders(tenantId, outsiderId, 'c06c-hidden-ver'),
        })
      );
      await assert404ByteAndHeaderParity(hiddenVerRes, missingFileVerRes);
      expect(await getAuditsByCorr('c06c-hidden-ver')).toHaveLength(1);
      expect(await getAuditsByCorr('c06c-miss-file-ver')).toHaveLength(0);

      // 8c. Upload operation hidden 404 respects (tenant_id, actor_id, operation_id) and retention_until (P2-02)!
      const activeOtherOpId = crypto.randomUUID();
      const expiredOtherOpId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('upload_operations')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              actor_id: ownerId,
              operation_id: activeOtherOpId,
              request_fingerprint: 'a'.repeat(64),
              folder_id: privateFolder.folderId,
              target_file_id: null,
              file_name: 'op-active.txt',
              size_bytes: '10',
              requested_classification: null,
              conflict_policy: 'fail',
              expected_base_version_id: null,
              expected_sha256: null,
              session_id: null,
              failure_code: null,
              file_id: null,
              version_id: null,
              version_num: null,
              sha256: null,
              committed_size_bytes: null,
              classification: null,
              completed_at: null,
              expires_at: new Date(Date.now() + 60_000),
              retention_until: new Date(Date.now() + 3_600_000),
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              actor_id: ownerId,
              operation_id: expiredOtherOpId,
              request_fingerprint: 'b'.repeat(64),
              folder_id: privateFolder.folderId,
              target_file_id: null,
              file_name: 'op-expired.txt',
              size_bytes: '10',
              requested_classification: null,
              conflict_policy: 'fail',
              expected_base_version_id: null,
              expected_sha256: null,
              session_id: null,
              failure_code: null,
              file_id: null,
              version_id: null,
              version_num: null,
              sha256: null,
              committed_size_bytes: null,
              classification: null,
              completed_at: null,
              expires_at: new Date(Date.now() - 3_600_000),
              retention_until: new Date(Date.now() - 60_000),
            },
          ])
          .execute();
      });
      const hiddenOpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/upload-operations/${activeOtherOpId}`, {
          headers: webHeaders(outsiderCookie, 'c06c-op-active'),
        })
      );
      const expiredOpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/upload-operations/${expiredOtherOpId}`, {
          headers: webHeaders(outsiderCookie, 'c06c-op-expired'),
        })
      );
      await assert404ByteAndHeaderParity(hiddenOpRes, expiredOpRes);
      expect(await getAuditsByCorr('c06c-op-active')).toHaveLength(1);
      expect((await getAuditsByCorr('c06c-op-active'))[0]).toMatchObject({
        target_type: 'upload_operation',
        target_id: activeOtherOpId,
        metadata_json: expect.objectContaining({ reason: 'other_user_operation' }),
      });
      expect(await getAuditsByCorr('c06c-op-expired')).toHaveLength(0);

      // 8c-2. Uppercase UUID upload operation normalizes identically to repository (R2-P2-03).
      const upperOpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/upload-operations/${activeOtherOpId.toUpperCase()}`, {
          headers: webHeaders(outsiderCookie, 'c06c-op-upper'),
        })
      );
      expect(upperOpRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-op-upper')).toHaveLength(1);
      expect((await getAuditsByCorr('c06c-op-upper'))[0]).toMatchObject({
        target_type: 'upload_operation',
        target_id: activeOtherOpId,
        metadata_json: expect.objectContaining({ reason: 'other_user_operation' }),
      });
      // R3-P3-02: canonicalized upload_operation UUID must not duplicate upper+lowercase copies.
      const upperMeta = (await getAuditsByCorr('c06c-op-upper'))[0]!.metadata_json as {
        targetIds?: string[];
      };
      expect(
        (upperMeta.targetIds ?? []).filter(
          (id) => id.toLowerCase() === activeOtherOpId.toLowerCase()
        )
      ).toEqual([activeOtherOpId]);

      // 8c-3. upload-complete gives operationId precedence over versionId (R2-P1-04).
      const completeOpPrecRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/upload-complete`, {
          method: 'POST',
          headers: webHeaders(outsiderCookie, 'c06c-complete-op-prec'),
          body: JSON.stringify({
            operationId: activeOtherOpId,
            versionId: crypto.randomUUID(),
            fileId: privateFileId,
          }),
        })
      );
      expect(completeOpPrecRes.status).toBe(404);
      expect(await getAuditsByCorr('c06c-complete-op-prec')).toHaveLength(1);
      expect((await getAuditsByCorr('c06c-complete-op-prec'))[0]).toMatchObject({
        target_type: 'upload_operation',
        target_id: activeOtherOpId,
        metadata_json: expect.objectContaining({ reason: 'other_user_operation' }),
      });

      // 8d. Timeline folder route denial (403 -> 1 audit, missing -> 404 & 0 audits).
      const deniedTlRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/items/folder/${privateFolder.folderId}/timeline`, {
          headers: webHeaders(outsiderCookie, 'c06c-tl-folder'),
        })
      );
      const missingTlRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/items/folder/${crypto.randomUUID()}/timeline`, {
          headers: webHeaders(outsiderCookie, 'c06c-tl-miss'),
        })
      );
      expect(deniedTlRes.status).toBe(403);
      expect(missingTlRes.status).toBe(404);
      const tlAudits = await getAuditsByCorr('c06c-tl-folder');
      expect(tlAudits).toHaveLength(1);
      expect(tlAudits[0]).toMatchObject({
        action: 'timeline.read_denied',
        target_type: 'timeline',
        metadata_json: expect.objectContaining({
          targetIds: expect.arrayContaining([privateFolder.folderId]),
        }),
      });
      expect(await getAuditsByCorr('c06c-tl-miss')).toHaveLength(0);

      // Other user's upload session -> 403 denial audit recorded!
      const otherSessRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/upload-put/${otherSessionId}`, {
          method: 'PUT',
          headers: {
            Cookie: outsiderCookie,
            Origin: APP_ORIGIN,
            'Content-Type': 'application/octet-stream',
            'X-Request-Id': 'c06c-other-sess',
          },
          body: new Uint8Array([1, 2, 3]),
        })
      );
      expect(otherSessRes.status).toBe(403);
      const otherSessAudits = await getAuditsByCorr('c06c-other-sess');
      expect(otherSessAudits).toHaveLength(1);
      expect(otherSessAudits[0]).toMatchObject({
        actor_id: outsiderId,
        action: 'file.upload_denied',
        target_id: otherSessionId,
        metadata_json: expect.objectContaining({
          reason: 'FORBIDDEN',
        }),
      });

      // 9. Pre-lookup batch denial (500 fileIds retained in full!).
      const batchFileIds = Array.from({ length: 500 }, () => crypto.randomUUID());
      const bulkRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/governance/version-retentions/backfill`, {
          method: 'POST',
          headers: webHeaders(outsiderCookie, 'c06c-bulk-500'),
          body: JSON.stringify({
            fileIds: batchFileIds,
          }),
        })
      );
      expect(bulkRes.status).toBe(403);
      const bulkAudits = await getAuditsByCorr('c06c-bulk-500');
      expect(bulkAudits).toHaveLength(1);
      const recordedIds = (bulkAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds ?? [];
      expect(recordedIds).toHaveLength(500);
      expect(new Set(recordedIds)).toEqual(new Set(batchFileIds));

      // 10. Pre-lookup API token scope denial preserves target IDs.
      const tokDenyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/upload-init`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${mintedToken}`,
            'X-Request-Id': 'c06c-tok-prelookup',
          },
          body: JSON.stringify({
            folderId: privateFolder.folderId,
            fileName: 'nope.txt',
            sizeBytes: 5,
          }),
        })
      );
      expect(tokDenyRes.status).toBe(403);
      const tokDenyAudits = await getAuditsByCorr('c06c-tok-prelookup');
      expect(tokDenyAudits).toHaveLength(1);
      expect(tokDenyAudits[0]).toMatchObject({
        actor_id: ownerId,
        action: 'api_token.access.denied',
        target_type: 'api_token',
        target_id: mintedTokenId,
        metadata_json: expect.objectContaining({
          reasonCode: 'TOKEN_SCOPE_INSUFFICIENT',
          targetIds: expect.arrayContaining([privateFolder.folderId]),
        }),
      });
      expect(JSON.stringify(tokDenyAudits)).not.toContain(mintedToken);

      // 11. Authenticated CSRF mismatch persists blocked audit with target ID.
      const csrfAuthRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/folders`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'https://evil.example.test',
            Cookie: ownerCookie,
            'X-Request-Id': 'c06c-csrf-auth',
          },
          body: JSON.stringify({ name: 'Evil', parentId: sharedFolder.folderId }),
        })
      );
      expect(csrfAuthRes.status).toBe(403);
      const csrfAudits = await getAuditsByCorr('c06c-csrf-auth');
      expect(csrfAudits).toHaveLength(1);
      expect(csrfAudits[0]).toMatchObject({
        actor_id: ownerId,
        action: 'folder.write_denied',
        metadata_json: expect.objectContaining({
          reason: 'CSRF_ORIGIN_INVALID',
          targetIds: expect.arrayContaining([sharedFolder.folderId]),
        }),
      });

      // 12. List/search excluding invisible rows creates ZERO blocked audits.
      const searchRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/search?q=secret`, {
          headers: webHeaders(outsiderCookie, 'c06c-list-exclude'),
        })
      );
      expect(searchRes.status).toBe(200);
      expect(await getAuditsByCorr('c06c-list-exclude')).toHaveLength(0);

      // 13. OIDC login procedure failures enforce strict multi-tenant attribution (R2-P1-01).
      const getOtherTenantAuditsByCorr = async (corrId: string) =>
        withTenantTransaction(appDbHandle.db, otherTenantId, (tx) =>
          tx
            .selectFrom('audit_logs')
            .select(['action', 'status', 'target_id'])
            .where('correlation_id', '=', corrId)
            .where('status', '=', 'blocked')
            .execute()
        );

      // 13a. IdP error with NO state cookie -> NEVER misattributed to defaultTenantId; logged as op log.
      const opsBeforeOidc = operationalLogs.length;
      const idpErrRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/callback?error=access_denied`, {
          headers: { 'X-Request-Id': 'c06c-oidc-idp' },
        })
      );
      expect(idpErrRes.status).toBe(401);
      expect(await getAuditsByCorr('c06c-oidc-idp')).toHaveLength(0);
      expect(
        operationalLogs
          .slice(opsBeforeOidc)
          .some((e) => e.event === 'security.auth_login_failed' && e.correlationId === 'c06c-oidc-idp')
      ).toBe(true);

      // 13a-2. IdP error WITH Tenant B sealed state -> recorded in Tenant B, 0 rows in Tenant A!
      const sealedTenantB = await encryptCookiePayload(stateCookieKey, {
        state: 's-tenant-b',
        nonce: 'n-tenant-b',
        codeVerifier: 'v-tenant-b',
        providerId: oidcProvider.id,
        tenantId: otherTenantId,
        returnTo: '/',
        exp: Date.now() + 60_000,
      });
      const idpErrBRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/callback?error=access_denied`, {
          headers: {
            Cookie: `${LOCAL_DEV_OIDC_STATE_COOKIE}=${encodeURIComponent(sealedTenantB)}`,
            'X-Request-Id': 'c06c-oidc-idp-b',
          },
        })
      );
      expect(idpErrBRes.status).toBe(401);
      expect(await getAuditsByCorr('c06c-oidc-idp-b')).toHaveLength(0);
      expect((await getOtherTenantAuditsByCorr('c06c-oidc-idp-b'))[0]).toMatchObject({
        action: 'auth.oidc_idp_error',
        status: 'blocked',
      });

      // 13a-3. Explicit unknown tenant C on /auth/login -> 0 rows in Tenant A; logged as op log.
      const loginUnknownRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/login?tenant=nonexistent-tenant-c`, {
          headers: { 'X-Request-Id': 'c06c-login-unknown-c' },
        })
      );
      expect(loginUnknownRes.status).toBe(403);
      expect(await getAuditsByCorr('c06c-login-unknown-c')).toHaveLength(0);
      expect(
        operationalLogs
          .slice(opsBeforeOidc)
          .some(
            (e) =>
              e.event === 'security.auth_login_failed' &&
              e.correlationId === 'c06c-login-unknown-c'
          )
      ).toBe(true);

      const rawStateVal = 'super_secret_state_value_12345';
      const badStateRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/callback?code=raw_auth_code_999&state=${rawStateVal}`, {
          headers: {
            Cookie: `${LOCAL_DEV_OIDC_STATE_COOKIE}=corrupted_cookie`,
            'X-Request-Id': 'c06c-oidc-state',
          },
        })
      );
      expect(badStateRes.status).toBe(400);
      expect(await getAuditsByCorr('c06c-oidc-state')).toHaveLength(0);
      const stateOpLogs = operationalLogs
        .slice(opsBeforeOidc)
        .filter(
          (e) => e.event === 'security.auth_login_failed' && e.correlationId === 'c06c-oidc-state'
        );
      expect(stateOpLogs).toHaveLength(1);
      expect(JSON.stringify(stateOpLogs)).not.toContain(rawStateVal);
      expect(JSON.stringify(stateOpLogs)).not.toContain('raw_auth_code_999');

      // Expired Tenant B sealed state -> recorded in Tenant B, 0 rows in Tenant A.
      const expiredTenantB = await encryptCookiePayload(stateCookieKey, {
        state: 's-exp-b',
        nonce: 'n-exp-b',
        codeVerifier: 'v-exp-b',
        providerId: oidcProvider.id,
        tenantId: otherTenantId,
        returnTo: '/',
        exp: Date.now() - 10_000,
      });
      const expStateBRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/callback?code=raw_code_b&state=s-exp-b`, {
          headers: {
            Cookie: `${LOCAL_DEV_OIDC_STATE_COOKIE}=${encodeURIComponent(expiredTenantB)}`,
            'X-Request-Id': 'c06c-oidc-state-b',
          },
        })
      );
      expect(expStateBRes.status).toBe(400);
      expect(await getAuditsByCorr('c06c-oidc-state-b')).toHaveLength(0);
      expect((await getOtherTenantAuditsByCorr('c06c-oidc-state-b'))[0]!.action).toBe(
        'auth.oidc_state_failed'
      );

      // Valid sealed state with disallowed tenant provider -> auth.oidc_provider_blocked.
      const sealedBadProv = await encryptCookiePayload(stateCookieKey, {
        state: 's-ok-1',
        nonce: 'n-ok-1',
        codeVerifier: 'v-ok-1',
        providerId: 'missing-provider',
        tenantId,
        returnTo: '/',
        exp: Date.now() + 60_000,
      });
      const badProvRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/callback?code=c1&state=s-ok-1`, {
          headers: {
            Cookie: `${LOCAL_DEV_OIDC_STATE_COOKIE}=${encodeURIComponent(sealedBadProv)}`,
            'X-Request-Id': 'c06c-oidc-prov',
          },
        })
      );
      expect(badProvRes.status).toBe(400);
      expect((await getAuditsByCorr('c06c-oidc-prov'))[0]!.action).toBe(
        'auth.oidc_provider_blocked'
      );

      // 13b. /auth/login blocked provider (P2-03) and dev-login unsafe userId sanitization!
      const loginBadProvRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/login?idp=unknown-idp&tenant=${tenantId}`, {
          headers: { 'X-Request-Id': 'c06c-login-bad-prov' },
        })
      );
      expect(loginBadProvRes.status).toBe(400);
      expect((await getAuditsByCorr('c06c-login-bad-prov'))[0]!.action).toBe(
        'auth.oidc_provider_blocked'
      );

      // R3-P1-01: Explicit blank and whitespace-only tenants must NOT fall back to defaultTenantId.
      const loginBlankRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/login?tenant=`, {
          headers: { 'X-Request-Id': 'c06c-login-blank-tenant' },
        })
      );
      expect(loginBlankRes.status).toBe(403);
      expect(await loginBlankRes.json()).toMatchObject({ code: 'OIDC_TENANT_NOT_ALLOWED' });
      expect(await getAuditsByCorr('c06c-login-blank-tenant')).toHaveLength(0);

      const opsBeforeWs = operationalLogs.length;
      const loginWsRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/login?tenant=%20&idp=unknown-idp`, {
          headers: { 'X-Request-Id': 'c06c-login-ws-tenant' },
        })
      );
      expect(loginWsRes.status).toBe(400);
      expect(await getAuditsByCorr('c06c-login-ws-tenant')).toHaveLength(0);
      expect(
        operationalLogs
          .slice(opsBeforeWs)
          .some(
            (e) =>
              e.event === 'security.auth_login_failed' &&
              e.correlationId === 'c06c-login-ws-tenant'
          )
      ).toBe(true);

      // R3-P2-02: Draflow publication denials include validated requested target IDs.
      const wfDefId = 'wf_c06c_denied';
      const wfRuleId = 'rule_c06c_pinned';
      const wfPolicyId = 'policy_c06c_approval';
      const wfDenyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/workflows`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-draflow-wf-deny'),
          body: JSON.stringify({
            definitionId: wfDefId,
            revision: 1,
            name: 'Denied WF',
            triggerEvent: 'dlp.scan_completed',
            pinnedRuleId: wfRuleId,
            pinnedRuleRevision: 1,
            approvalPolicyId: wfPolicyId,
            approvalPolicyRevision: 1,
          }),
        })
      );
      expect(wfDenyRes.status).toBe(403);
      const wfDenyAudits = await getAuditsByCorr('c06c-draflow-wf-deny');
      expect(wfDenyAudits).toHaveLength(1);
      expect((wfDenyAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds).toEqual(
        expect.arrayContaining([wfDefId, wfRuleId, wfPolicyId])
      );

      const ruleDenyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/rules`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-draflow-rule-deny'),
          body: JSON.stringify({ rule: { id: 'rule_c06c_only', revision: 1 } }),
        })
      );
      expect(ruleDenyRes.status).toBe(403);
      const ruleDenyAudits = await getAuditsByCorr('c06c-draflow-rule-deny');
      expect(ruleDenyAudits).toHaveLength(1);
      expect((ruleDenyAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds).toEqual([
        'rule_c06c_only',
      ]);

      // R3-P2-03: Draflow event primary target and scope match validated target IDs.
      const unsafeEventTarget = 'fls_abcdefghijklmnopqrstuvwxyz012345';
      const evDenyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/events`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-draflow-event-unsafe'),
          body: JSON.stringify({
            idempotencyKey: `idem-${crypto.randomUUID()}`,
            triggerEvent: 'dlp.scan_completed',
            targetFileId: unsafeEventTarget,
            definitionId: ' wf_ev_pad ',
            definitionRevision: 1,
            purpose: 'quarantine',
            actionPayload: {},
            eventFacts: {},
          }),
        })
      );
      expect(evDenyRes.status).toBe(403);
      const evDenyAudits = await getAuditsByCorr('c06c-draflow-event-unsafe');
      expect(evDenyAudits).toHaveLength(1);
      expect(evDenyAudits[0]!.target_id).toBe('unknown');
      expect(
        (evDenyAudits[0]!.scope_snapshot_json as { targetId?: string })?.targetId
      ).toBe('unknown');
      expect(JSON.stringify(evDenyAudits[0])).not.toContain(unsafeEventTarget);
      expect((evDenyAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds).toEqual(
        expect.arrayContaining(['wf_ev_pad'])
      );

      // R4-P2-01: Draflow approval pre-lookup denial validates requestId in target_id and scope_snapshot_json.
      const unsafeReqId = 'fls_abcdefghijklmnopqrstuvwxyz012345';
      const approvalDenyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/approvals/${unsafeReqId}/decide`, {
          method: 'POST',
          headers: testHeaders(tenantId, outsiderId, 'c06c-draflow-approval-unsafe'),
          body: JSON.stringify({ decision: 'approved' }),
        })
      );
      expect(approvalDenyRes.status).toBe(403);
      const approvalDenyAudits = await getAuditsByCorr('c06c-draflow-approval-unsafe');
      expect(approvalDenyAudits).toHaveLength(1);
      expect(approvalDenyAudits[0]!.target_id).toBe('unknown');
      expect(
        (approvalDenyAudits[0]!.scope_snapshot_json as { targetId?: string })?.targetId
      ).toBe('unknown');
      expect(JSON.stringify(approvalDenyAudits[0])).not.toContain(unsafeReqId);

      // R4-P2-02: DLP-rule field refusal validates ruleId in target_id and scope_snapshot_json.
      const unsafeRuleId = 'fls_abcdefghijklmnopqrstuvwxyz012345';
      const dlpDenyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/dlp-rules/${unsafeRuleId}`, {
          method: 'PATCH',
          headers: testHeaders(tenantId, outsiderId, 'c06c-dlp-rule-unsafe'),
          body: JSON.stringify({ name: 'x' }),
        })
      );
      expect(dlpDenyRes.status).toBe(403);
      const dlpDenyAudits = await getAuditsByCorr('c06c-dlp-rule-unsafe');
      expect(dlpDenyAudits).toHaveLength(1);
      expect(dlpDenyAudits[0]!.target_id).toBe('unknown');
      expect(
        (dlpDenyAudits[0]!.scope_snapshot_json as { targetId?: string })?.targetId
      ).toBe('unknown');
      expect(JSON.stringify(dlpDenyAudits[0])).not.toContain(unsafeRuleId);

      // R3-P2-04: Empty governance PATCH still writes 1 blocked audit via global fallback.
      const emptyGovPatchRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/tenant-policy`, {
          method: 'PATCH',
          headers: testHeaders(tenantId, outsiderId, 'c06c-gov-empty-patch'),
          body: JSON.stringify({}),
        })
      );
      expect(emptyGovPatchRes.status).toBe(403);
      expect(await getAuditsByCorr('c06c-gov-empty-patch')).toHaveLength(1);

      const unsafeDevId = 'fls_abcdefghijklmnopqrstuvwxyz012345';
      const devFailRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/dev-login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: APP_ORIGIN,
            'X-Request-Id': 'c06c-dev-fail',
          },
          body: JSON.stringify({ userId: unsafeDevId }),
        })
      );
      expect(devFailRes.status).toBe(404);
      const devFailAudits = await getAuditsByCorr('c06c-dev-fail');
      expect(devFailAudits).toHaveLength(1);
      expect(devFailAudits[0]).toMatchObject({
        action: 'auth.dev_login_failed',
        target_id: 'unknown',
      });
      expect(JSON.stringify(devFailAudits)).not.toContain(unsafeDevId);

      // 14. Flood of unattributable invalid cookies, invalid API tokens, invalid internal bearer,
      //     unauthenticated requests, and cross-origin logout MUST NOT grow audit_logs; operational logs record exact counts!
      const auditCountBeforeFlood = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').execute()
      );
      const opsBefore = operationalLogs.length;

      for (let i = 0; i < 10; i += 1) {
        const res = await app.fetch(
          new Request(`${APP_ORIGIN}/api/auth/me`, {
            headers: { Cookie: `${LOCAL_DEV_SESSION_COOKIE}=forged_cookie_${i}` },
          })
        );
        expect(res.status).toBe(401);
      }
      for (let i = 0; i < 10; i += 1) {
        const fakeTok = `fls_invalidtokenvalue_${String(i).padStart(16, '0')}`;
        const res = await app.fetch(
          new Request(`${APP_ORIGIN}/api/folders/roots`, {
            headers: { Authorization: `Bearer ${fakeTok}` },
          })
        );
        expect(res.status).toBe(401);
      }
      for (let i = 0; i < 5; i += 1) {
        const res = await app.fetch(new Request(`${APP_ORIGIN}/api/folders/roots`));
        expect(res.status).toBe(401);
      }
      for (let i = 0; i < 3; i += 1) {
        const res = await app.fetch(
          new Request(`${APP_ORIGIN}/auth/logout`, {
            method: 'POST',
            headers: { Origin: 'https://evil.example.test' },
          })
        );
        expect(res.status).toBe(403);
      }
      const badInternalRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/internal/delivery/reauthorize`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer invalid_internal_secret_999',
          },
          body: JSON.stringify({ ticket: 't' }),
        })
      );
      expect(badInternalRes.status).toBe(401);

      const auditCountAfterFlood = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').execute()
      );
      expect(auditCountAfterFlood).toHaveLength(auditCountBeforeFlood.length);

      const newOps = operationalLogs.slice(opsBefore);
      expect(newOps).toHaveLength(24);
      expect(newOps.filter((e) => e.event === 'security.auth_credential_rejected')).toHaveLength(21);
      expect(newOps.filter((e) => e.event === 'security.csrf_rejected')).toHaveLength(3);
      expect(JSON.stringify(newOps)).not.toContain('forged_cookie_');
      expect(JSON.stringify(newOps)).not.toContain('fls_invalidtokenvalue_');
      expect(JSON.stringify(newOps)).not.toContain('invalid_internal_secret_999');
    });

    it('records /auth/login discovery failure, /auth/callback missing id_token, and preserves 403 on ordinary audit persistence failure (P1-03, P2-03, P2-05)', async () => {
      const tenantId = `tenant-c06c-err-${crypto.randomUUID().slice(0, 8)}`;
      const memberId = crypto.randomUUID();
      const stateCookieKey = crypto.randomBytes(32).toString('hex');
      const ops: Array<Record<string, unknown>> = [];

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'C06cErrTenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: memberId,
            tenant_id: tenantId,
            email: 'member@example.test',
            display_name: 'Member',
            role: 'member',
            user_type: 'member',
            status: 'active',
          })
          .execute();
      });

      const oidcProvider = {
        id: 'prov-err',
        provider: 'okta' as const,
        issuer: 'https://idp-err.example.test',
        audience: 'files-app',
        discoveryUrl: 'https://idp-err.example.test/.well-known/openid-configuration',
        allowedDomains: ['example.test'],
        allowLoopbackHttp: false,
      };
      let discoveryFail = true;
      const errIdpFetch: typeof fetch = async (input) => {
        const url = String(input);
        if (url.includes('openid-configuration')) {
          if (discoveryFail) {
            return new Response('unavailable', { status: 500 });
          }
          return new Response(
            JSON.stringify({
              issuer: oidcProvider.issuer,
              authorization_endpoint: 'https://idp-err.example.test/oauth/authorize',
              token_endpoint: 'https://idp-err.example.test/oauth/token',
              jwks_uri: 'https://idp-err.example.test/oauth/keys',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        // Return access_token only (missing id_token).
        return new Response(JSON.stringify({ access_token: 'opaque-only' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      };

      let failAuditInsert = false;
      const wrapFailingInsertBuilder = (builder: object, realTx: typeof appDbHandle.db): object =>
        new Proxy(builder, {
          get(bTarget, bProp, bReceiver) {
            if (
              bProp === 'execute' ||
              bProp === 'executeTakeFirst' ||
              bProp === 'executeTakeFirstOrThrow'
            ) {
              return async () => {
                // Trigger a real PostgreSQL statement error (22012) so the transaction enters
                // aborted state (25P02) unless SAVEPOINT recovery is properly executed.
                await sql`SELECT 1 / 0`.execute(realTx);
                throw new Error('unreachable');
              };
            }
            const v = Reflect.get(bTarget, bProp, bReceiver);
            if (typeof v === 'function') {
              return (...args: unknown[]) => {
                const next = v.apply(bTarget, args);
                return next && typeof next === 'object'
                  ? wrapFailingInsertBuilder(next as object, realTx)
                  : next;
              };
            }
            return v;
          },
        });
      const wrappedDb = new Proxy(appDbHandle.db, {
        get(target, prop, receiver) {
          if (prop === 'transaction') {
            return () => {
              const txBuilder = target.transaction();
              return new Proxy(txBuilder, {
                get(tbTarget, tbProp, tbReceiver) {
                  if (tbProp === 'execute') {
                    return (fn: (tx: typeof appDbHandle.db) => Promise<unknown>) =>
                      tbTarget.execute((realTx) => {
                        const wrappedTx = new Proxy(realTx, {
                          get(tTarget, tProp, tReceiver) {
                            if (tProp === 'insertInto') {
                              return (table: string) => {
                                const builder = tTarget.insertInto(table as never);
                                if (failAuditInsert && table === 'audit_logs') {
                                  return wrapFailingInsertBuilder(
                                    builder as unknown as object,
                                    realTx as never
                                  );
                                }
                                return builder;
                              };
                            }
                            const v = Reflect.get(tTarget, tProp, tReceiver);
                            return typeof v === 'function' ? v.bind(tTarget) : v;
                          },
                        });
                        return fn(wrappedTx as never);
                      });
                  }
                  const v = Reflect.get(tbTarget, tbProp, tbReceiver);
                  return typeof v === 'function' ? v.bind(tbTarget) : v;
                },
              });
            };
          }
          const v = Reflect.get(target, prop, receiver);
          return typeof v === 'function' ? v.bind(target) : v;
        },
      });

      const app = createOltpApp({
        db: wrappedDb,
        allowTestHeaderAuth: true,
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        dataPlane: {
          gatewayBaseUrl: 'http://127.0.0.1:9',
          ticketSecret: crypto.randomBytes(32).toString('hex'),
          internalToken: crypto.randomBytes(32).toString('hex'),
          ticketTtlSeconds: 60,
        },
        onSecurityOperationalLog: (entry) => ops.push(entry),
        oidc: {
          defaultTenantId: tenantId,
          appOrigin: APP_ORIGIN,
          stateCookieKey,
          allowInsecureLocalCookies: true,
          providers: [oidcProvider],
          fetch: errIdpFetch,
        },
      });

      const getAuditsByCorr = async (corrId: string) =>
        withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          tx
            .selectFrom('audit_logs')
            .select(['action', 'status', 'target_id'])
            .where('correlation_id', '=', corrId)
            .where('status', '=', 'blocked')
            .execute()
        );

      // 1. /auth/login discovery failure -> 502 + auth.oidc_discovery_failed
      const loginDiscRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/login?tenant=${tenantId}`, {
          headers: { 'X-Request-Id': 'c06c-login-disc' },
        })
      );
      expect(loginDiscRes.status).toBe(502);
      const discAudits = await getAuditsByCorr('c06c-login-disc');
      expect(discAudits).toHaveLength(1);
      expect(discAudits[0]!.action).toBe('auth.oidc_discovery_failed');

      // 2. /auth/callback missing id_token -> 401 + auth.id_token_missing
      discoveryFail = false;
      const sealedState = await encryptCookiePayload(stateCookieKey, {
        state: 's-no-idtok',
        nonce: 'n-no-idtok',
        codeVerifier: 'v-no-idtok',
        providerId: oidcProvider.id,
        tenantId,
        returnTo: '/',
        exp: Date.now() + 60_000,
      });
      const noIdTokRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/callback?code=c-ok&state=s-no-idtok`, {
          headers: {
            Cookie: `${LOCAL_DEV_OIDC_STATE_COOKIE}=${encodeURIComponent(sealedState)}`,
            'X-Request-Id': 'c06c-no-idtok',
          },
        })
      );
      expect(noIdTokRes.status).toBe(401);
      const noIdTokAudits = await getAuditsByCorr('c06c-no-idtok');
      expect(noIdTokAudits).toHaveLength(1);
      expect(noIdTokAudits[0]!.action).toBe('auth.id_token_missing');

      // 3. Ordinary audit insert failure MUST preserve 403 and emit security.denial_audit_failed (P1-03).
      const loginRes = await app.fetch(
        new Request(`${APP_ORIGIN}/auth/dev-login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: APP_ORIGIN },
          body: JSON.stringify({ userId: memberId }),
        })
      );
      expect(loginRes.status).toBe(200);
      const memberCookie = loginRes.headers.get('set-cookie')!.split(';')[0]!;

      failAuditInsert = true;
      const opsBefore = ops.length;

      // 3a. Specialized OLTP folder denial path (POST /v1/oltp/folders root create by non-admin).
      const folderDenyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/folders`, {
          method: 'POST',
          headers: testHeaders(tenantId, memberId, 'c06c-audit-fail-folder'),
          body: JSON.stringify({ name: 'RootDenied', parentId: null }),
        })
      );
      expect(folderDenyRes.status).toBe(403);

      // 3b. Global middleware recordAuthorizationDeniedAudit path (POST /api/governance/version-retentions/backfill).
      const globalDenyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/governance/version-retentions/backfill`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: APP_ORIGIN,
            Cookie: memberCookie,
            'X-Request-Id': 'c06c-audit-fail-global',
          },
          body: JSON.stringify({ fileIds: [crypto.randomUUID()] }),
        })
      );
      expect(globalDenyRes.status).toBe(403);

      // 3c. Specialized delivery-ticket & governance read denial paths preserve 403 on audit insert failure (R2-P1-03).
      failAuditInsert = false;
      const errOwnerId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('users')
          .values({
            id: errOwnerId,
            tenant_id: tenantId,
            email: 'owner2@example.test',
            display_name: 'Owner2',
            role: 'sys_admin',
            user_type: 'member',
            status: 'active',
          })
          .execute();
      });
      const errFolder = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: errOwnerId,
          actorEmail: 'owner2@example.test',
          name: 'ErrTestFolder',
          parentId: null,
          classification: 'internal',
        })
      );
      const errFileId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: errFolder.folderId,
            grantee_type: 'user',
            grantee_id: memberId,
            role: 'uploader',
            granted_by: errOwnerId,
          })
          .execute();
        await tx
          .insertInto('files')
          .values({
            id: errFileId,
            tenant_id: tenantId,
            folder_id: errFolder.folderId,
            name: 'err-doc.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '10',
            classification: 'internal',
            upload_state: 'active',
            created_by: errOwnerId,
            updated_by: errOwnerId,
          })
          .execute();
      });

      failAuditInsert = true;
      const dlFailRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${errFileId}/delivery-ticket`, {
          method: 'POST',
          headers: testHeaders(tenantId, memberId, 'c06c-audit-fail-delivery'),
          body: JSON.stringify({ intent: 'download' }),
        })
      );
      expect(dlFailRes.status).toBe(403);

      const govFailRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/files/${errFileId}/governance`, {
          headers: testHeaders(tenantId, memberId, 'c06c-audit-fail-gov'),
        })
      );
      expect(govFailRes.status).toBe(403);

      // 3d. R3-P2-01: Draflow workflow publication (real PG SAVEPOINT recovery) & governance field refusal.
      const draflowFailRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/workflows`, {
          method: 'POST',
          headers: testHeaders(tenantId, memberId, 'c06c-audit-fail-draflow'),
          body: JSON.stringify({
            definitionId: 'wf_fail_test',
            revision: 1,
            name: 'Fail WF',
            triggerEvent: 'dlp.scan_completed',
            pinnedRuleId: 'rule_fail_test',
            pinnedRuleRevision: 1,
            approvalPolicyId: 'pol_fail_test',
            approvalPolicyRevision: 1,
          }),
        })
      );
      expect(draflowFailRes.status).toBe(403);

      const govPatchFailRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/tenant-policy`, {
          method: 'PATCH',
          headers: testHeaders(tenantId, memberId, 'c06c-audit-fail-gov-patch'),
          body: JSON.stringify({ maxLinkExpirationDays: 7 }),
        })
      );
      expect(govPatchFailRes.status).toBe(403);

      failAuditInsert = false;
      const failureLogs = ops
        .slice(opsBefore)
        .filter((e) => e.event === 'security.denial_audit_failed');
      expect(failureLogs).toHaveLength(6);

      // 4. R3-P1-02: AuditCapacityExceededError on OIDC callback MUST return 503 AUDIT_CAPACITY_HALT (not 401).
      const capacityOps: Record<string, unknown>[] = [];
      const capacityApp = createOltpApp({
        db: appDbHandle.db,
        auditCapacityPolicy: {
          maxPendingCount: 0,
          maxOldestPendingAgeMs: 60_000,
          maxDeadLetterCount: 0,
          enforceWriteHalt: true,
        },
        onSecurityOperationalLog: (entry) => capacityOps.push(entry),
        oidc: {
          defaultTenantId: tenantId,
          appOrigin: APP_ORIGIN,
          stateCookieKey,
          allowInsecureLocalCookies: true,
          providers: [oidcProvider],
          fetch: errIdpFetch,
        },
      });
      const sealedCapState = await encryptCookiePayload(stateCookieKey, {
        state: 's-cap-halt',
        nonce: 'n-cap-halt',
        codeVerifier: 'v-cap-halt',
        providerId: oidcProvider.id,
        tenantId,
        returnTo: '/',
        exp: Date.now() + 60_000,
      });
      const capRes = await capacityApp.fetch(
        new Request(`${APP_ORIGIN}/auth/callback?code=c-cap&state=s-cap-halt`, {
          headers: {
            Cookie: `${LOCAL_DEV_OIDC_STATE_COOKIE}=${encodeURIComponent(sealedCapState)}`,
            'X-Request-Id': 'c06c-oidc-cap-halt',
          },
        })
      );
      expect(capRes.status).toBe(503);
      expect(await capRes.json()).toMatchObject({ code: 'AUDIT_CAPACITY_HALT' });
      expect(capacityOps.filter((e) => e.event === 'security.auth_login_failed')).toHaveLength(0);
    });
  }
);
