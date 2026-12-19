import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import { createOltpDb, withTenantTransaction, type OltpDbHandle } from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import { createFsSyncObjectStore } from '../../src/repositories/sync-object-store.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ORIGIN = 'http://localhost:13001';
const API_ORIGIN = 'http://127.0.0.1:18791';

function buildRoleUrl(baseUrl: string, roleName: string, password: string): string {
  const url = new URL(baseUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function extractCookie(res: Response, name: string): string | null {
  const setCookies =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : (res.headers.get('set-cookie')?.split(/,(?=\s*[A-Za-z0-9_.-]+=)/) ?? []);
  for (const raw of setCookies) {
    const first = raw.split(';', 1)[0]?.trim() ?? '';
    const eq = first.indexOf('=');
    if (eq > 0 && first.slice(0, eq) === name) {
      return decodeURIComponent(first.slice(eq + 1));
    }
  }
  return null;
}

describe.skipIf(!ADMIN_URL)('Phase 5 Item 1b: Web BFF routes & Closure Table PG integration', () => {
  const suffix = crypto.randomBytes(4).toString('hex');
  const appRole = `files_bff_app_${suffix}`;
  const appPassword = `pw_${crypto.randomBytes(12).toString('hex')}`;
  const tenantId = `bff-tenant-${suffix}`;
  const adminId = `bff-admin-${suffix}`;
  const memberId = `bff-member-${suffix}`;
  const parentFolderId = `bff-parent-${suffix}`;
  const childFolderId = `bff-child-${suffix}`;

  let adminPool: Pool;
  let dbHandle: OltpDbHandle;
  let storeDir: string;

  beforeAll(async () => {
    adminPool = new Pool({ connectionString: ADMIN_URL! });
    await runOltpMigrations(adminPool, { installPgBoss: true });
    await provisionAppRuntimeRole(adminPool, { roleName: appRole, password: appPassword });
    dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, appRole, appPassword), { max: 6 });
    storeDir = await fs.mkdtemp(path.join(os.tmpdir(), 'files-web-bff-test-'));

    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx.insertInto('tenants').values({ id: tenantId, name: 'BFF Tenant', slug: tenantId }).execute();
      await tx.insertInto('tenant_policies').values({ tenant_id: tenantId }).execute();
      await tx
        .insertInto('users')
        .values([
          {
            id: adminId,
            tenant_id: tenantId,
            email: 'admin@bff.test',
            display_name: 'BFF Admin',
            role: 'sys_admin',
            user_type: 'member',
            status: 'active',
          },
          {
            id: memberId,
            tenant_id: tenantId,
            email: 'member@bff.test',
            display_name: 'BFF Member',
            role: 'member',
            user_type: 'member',
            status: 'active',
          },
        ])
        .execute();

      await tx
        .insertInto('folders')
        .values([
          {
            id: parentFolderId,
            tenant_id: tenantId,
            parent_id: null,
            name: 'Top Secret Ancestor',
            depth: 0,
            classification: 'confidential',
            created_by: adminId,
          },
          {
            id: childFolderId,
            tenant_id: tenantId,
            parent_id: parentFolderId,
            name: 'Shared Child',
            depth: 1,
            classification: 'internal',
            created_by: adminId,
          },
        ])
        .execute();

      await tx
        .insertInto('folder_closures')
        .values([
          { tenant_id: tenantId, ancestor_id: parentFolderId, descendant_id: parentFolderId, depth: 0 },
          { tenant_id: tenantId, ancestor_id: childFolderId, descendant_id: childFolderId, depth: 0 },
          { tenant_id: tenantId, ancestor_id: parentFolderId, descendant_id: childFolderId, depth: 1 },
        ])
        .execute();

      await tx
        .insertInto('permissions')
        .values([
          {
            id: `perm-adm-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: parentFolderId,
            grantee_type: 'user',
            grantee_id: adminId,
            role: 'owner',
            granted_by: adminId,
          },
          {
            id: `perm-mem-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: childFolderId,
            grantee_type: 'user',
            grantee_id: memberId,
            role: 'viewer',
            granted_by: adminId,
          },
        ])
        .execute();
    });
  });

  afterAll(async () => {
    await dbHandle?.close();
    await adminPool?.end();
    if (storeDir) {
      await fs.rm(storeDir, { recursive: true, force: true });
    }
  });

  it('fails closed on dev-auth when disabled or non-loopback', async () => {
    const disabledApp = createOltpApp({
      db: dbHandle.db,
      allowDevAuth: false,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });
    const listDisabled = await disabledApp.request(`${API_ORIGIN}/auth/dev-accounts`);
    expect(listDisabled.status).toBe(200);
    expect(await listDisabled.json()).toEqual({ enabled: false, accounts: [] });

    const loginDisabled = await disabledApp.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    expect(loginDisabled.status).toBe(403);

    const enabledApp = createOltpApp({
      db: dbHandle.db,
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: 'https://files.example.com',
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });
    const nonLoopback = await enabledApp.request('https://files.example.com/auth/dev-accounts');
    expect(nonLoopback.status).toBe(200);
    expect(await nonLoopback.json()).toEqual({ enabled: false, accounts: [] });

    const nonLoopbackLogin = await enabledApp.request('https://files.example.com/auth/dev-login', {
      method: 'POST',
      headers: { Origin: 'https://files.example.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    expect(nonLoopbackLogin.status).toBe(403);
  });

  it('enforces CSRF Origin, upload/download SHA-256, path-only traverse hiding, and Retraced audit mapping', async () => {
    const syncObjectStore = createFsSyncObjectStore(storeDir);
    const app = createOltpApp({
      db: dbHandle.db,
      syncObjectStore,
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });

    // 1. Admin dev-login
    const adminLogin = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    expect(adminLogin.status).toBe(200);
    const adminCookie = `files_session_local=${encodeURIComponent(extractCookie(adminLogin, 'files_session_local')!)}`;

    // 2. CSRF Origin enforced on unsafe BFF requests
    const badOriginMkdir = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: 'https://evil.example',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ parentId: null, name: 'BlockedFolder' }),
    });
    expect(badOriginMkdir.status).toBe(403);

    // 3. Upload a file into the ancestor folder (confidential)
    const secretContent = 'Top secret ancestor payload — 日本語テスト';
    const secretBytes = Buffer.from(secretContent, 'utf8');
    const initSecret = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        folderId: parentFolderId,
        fileName: 'secret.txt',
        mimeType: 'text/plain',
        sizeBytes: secretBytes.byteLength,
      }),
    });
    expect(initSecret.status).toBe(200);
    const initBody = (await initSecret.json()) as {
      fileId: string;
      versionId: string;
      uploadUrl: string;
    };

    const putSecret = await app.request(`${API_ORIGIN}${initBody.uploadUrl}`, {
      method: 'PUT',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'text/plain',
      },
      body: secretBytes,
    });
    expect(putSecret.status).toBe(200);

    const completeSecret = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ fileId: initBody.fileId, versionId: initBody.versionId }),
    });
    expect(completeSecret.status).toBe(201);
    const secretFile = ((await completeSecret.json()) as { file: { id: string; name: string } }).file;

    // 4. Verify download returns exact bytes + nosniff + watermark flag for confidential file
    const urlRes = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}/content-url?intent=download`,
      { headers: { Cookie: adminCookie } }
    );
    expect(urlRes.status).toBe(200);
    const urlBody = (await urlRes.json()) as { url: string; requireWatermark: boolean };
    expect(urlBody.requireWatermark).toBe(true);

    const dlRes = await app.request(`${API_ORIGIN}${urlBody.url}`, {
      headers: { Cookie: adminCookie },
    });
    expect(dlRes.status).toBe(200);
    expect(dlRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(await dlRes.text()).toBe(secretContent);

    // 5. Path-only traversal: member has viewer on child ONLY, so parentFolderId exposes child folder but ZERO files
    const memberLogin = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: memberId }),
    });
    expect(memberLogin.status).toBe(200);
    const memberCookie = `files_session_local=${encodeURIComponent(extractCookie(memberLogin, 'files_session_local')!)}`;

    const memberParentChildren = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(parentFolderId)}/children?include=breadcrumbs`,
      { headers: { Cookie: memberCookie } }
    );
    expect(memberParentChildren.status).toBe(200);
    const parentBody = (await memberParentChildren.json()) as {
      accessMode: string;
      folders: Array<{ id: string }>;
      files: Array<{ id: string }>;
    };
    expect(parentBody.accessMode).toBe('path');
    expect(parentBody.folders.map((f) => f.id)).toEqual([childFolderId]);
    expect(parentBody.files).toEqual([]);

    // Member CANNOT download secret.txt directly
    const memberDl = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}/content?intent=download`,
      { headers: { Cookie: memberCookie } }
    );
    expect(memberDl.status).toBe(403);

    // 6. Rename & soft-delete file as admin, verify Retraced outbox mapping
    const renameRes = await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}`, {
      method: 'PATCH',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: 'secret-renamed.txt' }),
    });
    expect(renameRes.status).toBe(200);

    const delRes = await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}`, {
      method: 'DELETE',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN },
    });
    expect(delRes.status).toBe(200);

    // ws-ticket cleanly returns 501
    const wsRes = await app.request(`${API_ORIGIN}/api/sync/ws-ticket`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN },
    });
    expect(wsRes.status).toBe(501);

    const retracedRows = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('outbox_events')
        .selectAll()
        .where('tenant_id', '=', tenantId)
        .where('sink', '=', 'retraced')
        .execute()
    );
    expect(retracedRows.length).toBeGreaterThanOrEqual(5);
    for (const row of retracedRows) {
      const built = buildRetracedEventPayload(row);
      expect(built.ok, `failed Retraced mapping for ${row.event_type}`).toBe(true);
    }
  });
});
