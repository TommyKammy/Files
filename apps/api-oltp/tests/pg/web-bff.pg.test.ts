import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { RULE_SCHEMA, SEMANTICS_STRICT_1 } from '@draflow/rules';
import { sql, type KyselyPlugin } from 'kysely';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import { createOltpDb, withTenantTransaction, type OltpDbHandle } from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import { createApiToken } from '../../src/repositories/api-token-repository.js';
import { countEffectiveOwners, type OltpAuthUser } from '../../src/repositories/authorization-repository.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import {
  createFsNoteAttachmentStore,
  createFsSyncObjectStore,
} from '../../src/repositories/sync-object-store.js';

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
  const uploaderId = `bff-uploader-${suffix}`;
  const parentFolderId = `bff-parent-${suffix}`;
  const childFolderId = `bff-child-${suffix}`;
  const uploaderFolderId = `bff-uplfolder-${suffix}`;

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
          {
            id: uploaderId,
            tenant_id: tenantId,
            email: 'uploader@bff.test',
            display_name: 'BFF Uploader',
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
          {
            id: uploaderFolderId,
            tenant_id: tenantId,
            parent_id: null,
            name: 'Upload Dropzone',
            depth: 0,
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
          { tenant_id: tenantId, ancestor_id: uploaderFolderId, descendant_id: uploaderFolderId, depth: 0 },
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
            id: `perm-adm-upl-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: uploaderFolderId,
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
          {
            id: `perm-upl-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: uploaderFolderId,
            grantee_type: 'user',
            grantee_id: uploaderId,
            role: 'uploader',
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

  it('enforces CSRF Origin, root admin check, uploader role, new_version, rename binding, expectedVersion, pagination, delta projection, DLP/watermark fail-closed, and gateway Bearer bridge', async () => {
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

    const uploadViaBff = async (
      cookie: string,
      folderId: string,
      fileName: string,
      content: string,
      conflictPolicy?: string,
      expectedBaseVersionId?: string
    ) => {
      const bytes = Buffer.from(content, 'utf8');
      const initRes = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          folderId,
          fileName,
          mimeType: 'text/plain',
          sizeBytes: bytes.byteLength,
          ...(conflictPolicy ? { conflictPolicy } : {}),
          ...(expectedBaseVersionId ? { expectedBaseVersionId } : {}),
        }),
      });
      expect(initRes.status).toBe(200);
      const initBody = (await initRes.json()) as {
        fileId: string;
        versionId: string;
        uploadUrl: string;
      };
      const putRes = await app.request(`${API_ORIGIN}${initBody.uploadUrl}`, {
        method: 'PUT',
        headers: {
          Cookie: cookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'text/plain',
        },
        body: bytes,
      });
      expect(putRes.status).toBe(200);
      const completeRes = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ fileId: initBody.fileId, versionId: initBody.versionId }),
      });
      expect(completeRes.status).toBe(201);
      return ((await completeRes.json()) as { file: { id: string; name: string; current_version_num: number } }).file;
    };

    // 1. Admin & Member & Uploader dev-logins
    const adminLogin = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    const adminCookie = `files_session_local=${encodeURIComponent(extractCookie(adminLogin, 'files_session_local')!)}`;

    const memberLogin = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: memberId }),
    });
    const memberCookie = `files_session_local=${encodeURIComponent(extractCookie(memberLogin, 'files_session_local')!)}`;

    const uploaderLogin = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: uploaderId }),
    });
    const uploaderCookie = `files_session_local=${encodeURIComponent(extractCookie(uploaderLogin, 'files_session_local')!)}`;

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

    // 3. [4990237154] Non-admin CANNOT create root folders (403)
    const memberRootCreate = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: {
        Cookie: memberCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ parentId: null, name: 'UnauthorizedRoot' }),
    });
    expect(memberRootCreate.status).toBe(403);
    const memberRoots = await app.request(`${API_ORIGIN}/api/folders/roots`, {
      headers: { Cookie: memberCookie },
    });
    expect(((await memberRoots.json()) as { capabilities: string[] }).capabilities).toEqual([]);

    // 4. [4990237159] Uploader-only role (no item.download / no item.upload_version) can upload v1,
    //    is denied new_version (403) and download (403); owner uploads [4990237152] new_version v2.
    const uplV1 = await uploadViaBff(uploaderCookie, uploaderFolderId, 'drop.txt', 'v1 payload');
    expect(uplV1.current_version_num).toBe(1);
    const uplNewVerDenied = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: {
        Cookie: uploaderCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        folderId: uploaderFolderId,
        fileName: 'drop.txt',
        mimeType: 'text/plain',
        sizeBytes: Buffer.byteLength('v2 payload', 'utf8'),
        conflictPolicy: 'new_version',
      }),
    });
    expect(uplNewVerDenied.status).toBe(403);

    const uplV1Vers = (await (
      await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(uplV1.id)}/versions`, {
        headers: { Cookie: adminCookie },
      })
    ).json()) as { currentVersionId: string };
    const uplV2 = await uploadViaBff(
      adminCookie,
      uploaderFolderId,
      'drop.txt',
      'v2 payload',
      'new_version',
      uplV1Vers.currentVersionId
    );
    expect(uplV2.id).toBe(uplV1.id);
    expect(uplV2.current_version_num).toBe(2);

    // Uploader still CANNOT download the file
    const uplDl = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(uplV2.id)}/content?intent=download`,
      { headers: { Cookie: uploaderCookie } }
    );
    expect(uplDl.status).toBe(403);

    // 5. [4990237138] Rename preserves file_objects binding so download keeps returning v2 bytes
    const renameRes = await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(uplV2.id)}`, {
      method: 'PATCH',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: 'drop-renamed.txt', expectedVersion: 2 }),
    });
    expect(renameRes.status).toBe(200);
    const dlAfterRename = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(uplV2.id)}/content?intent=download`,
      { headers: { Cookie: adminCookie } }
    );
    expect(dlAfterRename.status).toBe(200);
    expect(dlAfterRename.headers.get('x-content-type-options')).toBe('nosniff');
    expect(dlAfterRename.headers.get('content-security-policy')).toBe(
      "default-src 'none'; sandbox"
    );
    expect(await dlAfterRename.text()).toBe('v2 payload');

    // Stale expectedVersion on file PATCH returns 409 VERSION_CONFLICT
    const staleFilePatch = await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(uplV2.id)}`, {
      method: 'PATCH',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: 'stale.txt', expectedVersion: 1 }),
    });
    expect(staleFilePatch.status).toBe(409);

    // 6. [4990237161] Folder PATCH / DELETE enforce expectedVersion
    const mkChild = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ parentId: uploaderFolderId, name: 'SubA', classification: 'internal' }),
    });
    expect(mkChild.status).toBe(201);
    const subA = ((await mkChild.json()) as { folder: { id: string; version: number } }).folder;

    const patchOk = await app.request(`${API_ORIGIN}/api/folders/${encodeURIComponent(subA.id)}`, {
      method: 'PATCH',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: 'SubA-v2', expectedVersion: subA.version }),
    });
    expect(patchOk.status).toBe(200);

    const folderUpdateAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantId)
        .where('action', '=', 'folder.updated')
        .where('target_id', '=', subA.id)
        .execute()
    );
    expect(folderUpdateAudits).toHaveLength(1);
    expect(folderUpdateAudits[0]?.status).toBe('allowed');

    const patchStale = await app.request(`${API_ORIGIN}/api/folders/${encodeURIComponent(subA.id)}`, {
      method: 'PATCH',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: 'SubA-stale', expectedVersion: subA.version }),
    });
    expect(patchStale.status).toBe(409);

    const delStale = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(subA.id)}?expectedVersion=${subA.version}`,
      {
        method: 'DELETE',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN },
      }
    );
    expect(delStale.status).toBe(409);

    // 7. [4990237146] Combined folder+file pagination cursor across limit=1 pages
    const extraFile = await uploadViaBff(adminCookie, uploaderFolderId, 'second.txt', 'second payload');
    const seenFolderIds: string[] = [];
    const seenFileIds: string[] = [];
    let dirCursor: string | null = null;
    for (let pageIdx = 0; pageIdx < 10; pageIdx += 1) {
      const qs = new URLSearchParams({ limit: '1' });
      if (dirCursor) qs.set('cursor', dirCursor);
      const pageRes = await app.request(
        `${API_ORIGIN}/api/folders/${encodeURIComponent(uploaderFolderId)}/children?${qs.toString()}`,
        { headers: { Cookie: adminCookie } }
      );
      expect(pageRes.status).toBe(200);
      const pageBody = (await pageRes.json()) as {
        folders: Array<{ id: string }>;
        files: Array<{ id: string }>;
        nextCursor: string | null;
      };
      for (const f of pageBody.folders) seenFolderIds.push(f.id);
      for (const fi of pageBody.files) seenFileIds.push(fi.id);
      dirCursor = pageBody.nextCursor;
      if (!dirCursor) break;
    }
    expect(dirCursor).toBeNull();
    expect(seenFolderIds).toEqual([subA.id]);
    expect(seenFileIds.sort()).toEqual([uplV2.id, extraFile.id].sort());

    // Move & delete subA to verify delta translation below
    const mvRes = await app.request(`${API_ORIGIN}/api/folders/${encodeURIComponent(subA.id)}/move`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ targetParentId: parentFolderId, expectedVersion: subA.version + 1 }),
    });
    expect(mvRes.status).toBe(200);
    const mvFolder = ((await mvRes.json()) as { folder: { version: number } }).folder;
    // Live moved folder emits folder.move to authorized viewers before any subsequent delete.
    const liveMoveDelta = (
      (await (
        await app.request(`${API_ORIGIN}/api/sync/delta?sinceSeq=0&limit=200`, {
          headers: { Cookie: adminCookie },
        })
      ).json()) as {
        changes: Array<{ action: string; entityId: string; folderId: string | null }>;
      }
    ).changes;
    expect(
      liveMoveDelta.some(
        (ch) =>
          ch.action === 'folder.move' &&
          ch.entityId === subA.id &&
          ch.folderId === parentFolderId
      )
    ).toBe(true);
    const epochBeforeDel = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.selectFrom('tenants').select('authz_epoch').where('id', '=', tenantId).executeTakeFirstOrThrow()
    );
    const delOk = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(subA.id)}?expectedVersion=${mvFolder.version}`,
      {
        method: 'DELETE',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN },
      }
    );
    expect(delOk.status).toBe(200);
    // [4990282853] Folder delete bumps authz_epoch atomically so native files-sync invalidates deleted subtrees.
    const epochAfterDel = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.selectFrom('tenants').select('authz_epoch').where('id', '=', tenantId).executeTakeFirstOrThrow()
    );
    expect(BigInt(epochAfterDel.authz_epoch)).toBeGreaterThan(BigInt(epochBeforeDel.authz_epoch));

    // [4990282871] Duplicate sibling folder rename returns 409 NAME_CONFLICT (never 500).
    const mkDupA = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: uploaderFolderId, name: 'DupOne' }),
    });
    const mkDupB = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: uploaderFolderId, name: 'DupTwo' }),
    });
    expect(mkDupA.status).toBe(201);
    expect(mkDupB.status).toBe(201);
    const dupB = ((await mkDupB.json()) as { folder: { id: string; version: number } }).folder;
    const dupRenameRes = await app.request(`${API_ORIGIN}/api/folders/${encodeURIComponent(dupB.id)}`, {
      method: 'PATCH',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'DupOne', expectedVersion: dupB.version }),
    });
    expect(dupRenameRes.status).toBe(409);
    expect(((await dupRenameRes.json()) as { code?: string }).code).toBe('NAME_CONFLICT');

    // [4990282868] Editor role can pin/unpin a folder using folder.rename capability.
    const editorFolderId = `bff-edit-${suffix}`;
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('folders')
        .values({
          id: editorFolderId,
          tenant_id: tenantId,
          parent_id: null,
          name: 'Editor Root',
          depth: 0,
          classification: 'internal',
          created_by: adminId,
        })
        .execute();
      await tx
        .insertInto('folder_closures')
        .values({ tenant_id: tenantId, ancestor_id: editorFolderId, descendant_id: editorFolderId, depth: 0 })
        .execute();
      await tx
        .insertInto('permissions')
        .values([
          {
            id: `perm-adm-edit-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: editorFolderId,
            grantee_type: 'user',
            grantee_id: adminId,
            role: 'owner',
            granted_by: adminId,
          },
          {
            id: `perm-mem-edit-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: editorFolderId,
            grantee_type: 'user',
            grantee_id: memberId,
            role: 'editor',
            granted_by: adminId,
          },
        ])
        .execute();
    });
    const pinRes = await app.request(`${API_ORIGIN}/api/folders/${encodeURIComponent(editorFolderId)}`, {
      method: 'PATCH',
      headers: { Cookie: memberCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ isPinned: true, expectedVersion: 1 }),
    });
    expect(pinRes.status).toBe(200);
    expect(((await pinRes.json()) as { folder: { is_pinned: number } }).folder.is_pinned).toBe(1);

    // [4990282862] Deleting a root folder emits folder.soft_delete to admins & former root grantees.
    const delRootRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(editorFolderId)}?expectedVersion=2`,
      {
        method: 'DELETE',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN },
      }
    );
    expect(delRootRes.status).toBe(200);
    const memberDeltaRes = await app.request(`${API_ORIGIN}/api/sync/delta?sinceSeq=0&limit=200`, {
      headers: { Cookie: memberCookie },
    });
    expect(memberDeltaRes.status).toBe(200);
    const memberDelta = ((await memberDeltaRes.json()) as {
      changes: Array<{ action: string; entityId: string }>;
    }).changes;
    expect(
      memberDelta.some((ch) => ch.action === 'folder.soft_delete' && ch.entityId === editorFolderId)
    ).toBe(true);

    // [4990282859] Search pagination reaches beyond the first 200 matching files.
    const bulkFolderId = `bff-bulk-${suffix}`;
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('folders')
        .values({
          id: bulkFolderId,
          tenant_id: tenantId,
          parent_id: null,
          name: 'Bulk Search Folder',
          depth: 0,
          classification: 'internal',
          created_by: adminId,
        })
        .execute();
      await tx
        .insertInto('folder_closures')
        .values({ tenant_id: tenantId, ancestor_id: bulkFolderId, descendant_id: bulkFolderId, depth: 0 })
        .execute();
      await tx
        .insertInto('permissions')
        .values({
          id: `perm-adm-bulk-${suffix}`,
          tenant_id: tenantId,
          target_type: 'folder',
          target_id: bulkFolderId,
          grantee_type: 'user',
          grantee_id: adminId,
          role: 'owner',
          granted_by: adminId,
        })
        .execute();
      const rows = Array.from({ length: 205 }, (_, i) => ({
        id: `bulk-file-${suffix}-${String(i).padStart(3, '0')}`,
        tenant_id: tenantId,
        folder_id: bulkFolderId,
        name: `bulkmatch-${String(i).padStart(3, '0')}.txt`,
        extension: 'txt',
        mime_type: 'text/plain',
        size_bytes: '10',
        upload_state: 'active' as const,
        classification: 'internal' as const,
        version: '1',
        created_by: adminId,
        updated_by: adminId,
      }));
      await tx.insertInto('files').values(rows).execute();
    });
    const searchPageBeyond200 = await app.request(
      `${API_ORIGIN}/api/search?q=bulkmatch-&type=file&limit=10&offset=200`,
      { headers: { Cookie: adminCookie } }
    );
    expect(searchPageBeyond200.status).toBe(200);
    const beyondBody = (await searchPageBeyond200.json()) as {
      results: Array<{ name: string }>;
      hasMore: boolean;
    };
    expect(beyondBody.results).toHaveLength(5);
    expect(beyondBody.hasMore).toBe(false);

    // 8. [4990237157] GET /api/sync/delta translates OLTP events into Web delta.ts contract
    const deltaRes = await app.request(`${API_ORIGIN}/api/sync/delta?sinceSeq=0&limit=200`, {
      headers: { Cookie: adminCookie },
    });
    expect(deltaRes.status).toBe(200);
    const deltaActions = ((await deltaRes.json()) as { changes: Array<{ action: string }> }).changes.map(
      (ch) => ch.action
    );
    expect(deltaActions).toContain('folder.create');
    expect(deltaActions).not.toContain('folder.update');
    expect(deltaActions).toContain('folder.soft_delete');
    expect(deltaActions).toContain('file.version_finalized');
    expect(deltaActions).toContain('file.update');

    // 9. [4990237136] Confidential file refuses unwatermarked delivery fail-closed (503) without gateway
    const secretFile = await uploadViaBff(
      adminCookie,
      parentFolderId,
      'secret.txt',
      'Top secret payload'
    );
    const secretDlNoGw = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}/content?intent=download`,
      { headers: { Cookie: adminCookie } }
    );
    expect(secretDlNoGw.status).toBe(503);
    expect(((await secretDlNoGw.json()) as { code?: string }).code).toBe('WATERMARK_GATEWAY_REQUIRED');

    // Path-only traversal hides files inside ancestor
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

    // Active blocking DLP rule refuses delivery fail-closed (503) without inspector
    const dlpRuleId = `dlp-block-${suffix}`;
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .insertInto('dlp_rules')
        .values({
          id: dlpRuleId,
          tenant_id: tenantId,
          name: 'Block Secret Token',
          pattern: 'SECRET_TOKEN',
          action: 'block',
          severity: 'high',
          owner_id: adminId,
          enabled: true,
        })
        .execute()
    );
    const dlNoInspector = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(extraFile.id)}/content?intent=download`,
      { headers: { Cookie: adminCookie } }
    );
    expect(dlNoInspector.status).toBe(503);
    expect(((await dlNoInspector.json()) as { code?: string }).code).toBe(
      'CONTENT_INSPECTION_UNAVAILABLE'
    );

    // With inspector returning blocked -> 403
    const blockingApp = createOltpApp({
      db: dbHandle.db,
      syncObjectStore,
      syncContentInspector: {
        inspect: async () => ({
          allowed: false,
          code: 'DLP_BLOCKED',
          message: 'Blocked by DLP',
        }),
      },
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });
    const dlBlocked = await blockingApp.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(extraFile.id)}/content?intent=download`,
      { headers: { Cookie: adminCookie } }
    );
    expect(dlBlocked.status).toBe(403);

    // 10. [4990237140] Data Plane Gateway bridge sends Authorization: Bearer <ticket> & keeps URL ticket-free
    let capturedAuthHeader = '';
    const mockGateway = http.createServer((req, res) => {
      capturedAuthHeader = req.headers.authorization ?? '';
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'X-Watermark-Applied': 'true',
      });
      res.end('inspected-watermarked-bytes');
    });
    await new Promise<void>((resolve) => mockGateway.listen(0, '127.0.0.1', resolve));
    const gwPort = (mockGateway.address() as { port: number }).port;
    try {
      const gwApp = createOltpApp({
        db: dbHandle.db,
        syncObjectStore,
        dataPlane: {
          gatewayBaseUrl: `http://127.0.0.1:${gwPort}`,
          ticketSecret: 'x'.repeat(40),
          internalToken: 'y'.repeat(40),
        },
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        oidc: {
          appOrigin: APP_ORIGIN,
          stateCookieKey: crypto.randomBytes(32).toString('base64'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
      });
      const urlRes = await gwApp.request(
        `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}/content-url?intent=download`,
        { headers: { Cookie: adminCookie } }
      );
      expect(urlRes.status).toBe(200);
      const urlBody = (await urlRes.json()) as { url: string; requireWatermark: boolean };
      expect(urlBody.requireWatermark).toBe(true);
      expect(urlBody.url).toBe(`/api/files/${encodeURIComponent(secretFile.id)}/content?intent=download`);
      expect(urlBody.url).not.toContain('ticket');

      const bridgedRes = await gwApp.request(`${API_ORIGIN}${urlBody.url}`, {
        headers: { Cookie: adminCookie },
      });
      expect(bridgedRes.status).toBe(200);
      expect(capturedAuthHeader.startsWith('Bearer ')).toBe(true);
      expect(bridgedRes.headers.get('x-content-type-options')).toBe('nosniff');
      expect(bridgedRes.headers.get('content-security-policy')).toBe(
        "default-src 'none'; sandbox"
      );
      expect(await bridgedRes.text()).toBe('inspected-watermarked-bytes');
    } finally {
      await new Promise<void>((resolve) => mockGateway.close(() => resolve()));
    }

    // 11. Retraced outbox mapping succeeds for every emitted BFF event
    const retracedRows = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('outbox_events')
        .selectAll()
        .where('tenant_id', '=', tenantId)
        .where('sink', '=', 'retraced')
        .execute()
    );
    expect(retracedRows.length).toBeGreaterThanOrEqual(8);
    for (const row of retracedRows) {
      const built = buildRetracedEventPayload(row);
      expect(built.ok, `failed Retraced mapping for ${row.event_type}`).toBe(true);
    }
  });

  it('Round 3 regressions: nested pinnedFolders, out-of-scope folder move eviction, and folder search pagination', async () => {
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
    const loginAs = async (userId: string): Promise<string> => {
      const res = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(res.status).toBe(200);
      const token = extractCookie(res, 'files_session_local');
      expect(token).toBeTruthy();
      return `files_session_local=${encodeURIComponent(token!)}`;
    };
    const adminCookie = await loginAs(adminId);
    const memberCookie = await loginAs(memberId);

    // [4990313714] Nested pinned folder appears in bootstrap pinnedFolders (and unauthorized user doesn't see it)
    const pinNestedRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(childFolderId)}`,
      {
        method: 'PATCH',
        headers: {
          Cookie: adminCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ isPinned: true, expectedVersion: 1 }),
      }
    );
    expect(pinNestedRes.status).toBe(200);

    const adminBootstrap = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: adminCookie },
    });
    expect(adminBootstrap.status).toBe(200);
    const adminBootBody = (await adminBootstrap.json()) as {
      pinnedFolders: Array<{ id: string; parent_id: string | null }>;
    };
    expect(
      adminBootBody.pinnedFolders.some((f) => f.id === childFolderId && f.parent_id === parentFolderId)
    ).toBe(true);

    const memberBootstrap = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: memberCookie },
    });
    expect(memberBootstrap.status).toBe(200);
    const memberBootBody = (await memberBootstrap.json()) as {
      pinnedFolders: Array<{ id: string; parent_id: string | null }>;
    };
    expect(memberBootBody.pinnedFolders.some((f) => f.id === childFolderId)).toBe(true);

    // [4990313704] Moving a subfolder from member-visible root to member-hidden root
    // emits folder.soft_delete to member and folder.move to admin.
    const visRootRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: null, name: `MoveVisibleRoot-${suffix}` }),
    });
    expect(visRootRes.status).toBe(201);
    const visRootId = ((await visRootRes.json()) as { folder: { id: string } }).folder.id;

    const hidRootRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: null, name: `MoveHiddenRoot-${suffix}` }),
    });
    expect(hidRootRes.status).toBe(201);
    const hidRootId = ((await hidRootRes.json()) as { folder: { id: string } }).folder.id;

    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .insertInto('permissions')
        .values({
          id: `perm-mem-visroot-${suffix}`,
          tenant_id: tenantId,
          target_type: 'folder',
          target_id: visRootId,
          grantee_type: 'user',
          grantee_id: memberId,
          role: 'viewer',
          granted_by: adminId,
        })
        .execute()
    );

    const movableRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: visRootId, name: `MovableChild-${suffix}` }),
    });
    expect(movableRes.status).toBe(201);
    const movableId = ((await movableRes.json()) as { folder: { id: string } }).folder.id;

    const bootBeforeMove = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: adminCookie },
    });
    const bootBeforeMoveBody = (await bootBeforeMove.json()) as {
      currentSeq: number;
      authzEpoch: string;
    };
    const seqBeforeMove = bootBeforeMoveBody.currentSeq;
    const epochBeforeMove = encodeURIComponent(bootBeforeMoveBody.authzEpoch);

    const moveOutRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(movableId)}/move`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetParentId: hidRootId, expectedVersion: 1 }),
      }
    );
    expect(moveOutRes.status).toBe(200);

    // Pre-move authzEpoch MUST trigger resetRequired because folder move advances authz_epoch.
    const staleMoveDeltaRes = await app.request(
      `${API_ORIGIN}/api/sync/delta?sinceSeq=${seqBeforeMove}&authzEpoch=${epochBeforeMove}&limit=50`,
      { headers: { Cookie: adminCookie } }
    );
    expect(staleMoveDeltaRes.status).toBe(200);
    const staleMoveBody = (await staleMoveDeltaRes.json()) as {
      resetRequired?: boolean;
      changes: unknown[];
      authzEpoch: string;
    };
    expect(staleMoveBody.resetRequired).toBe(true);
    expect(staleMoveBody.changes).toEqual([]);
    const epochAfterMove = encodeURIComponent(staleMoveBody.authzEpoch);

    const adminMoveDeltaRes = await app.request(
      `${API_ORIGIN}/api/sync/delta?sinceSeq=${seqBeforeMove}&authzEpoch=${epochAfterMove}&limit=50`,
      { headers: { Cookie: adminCookie } }
    );
    expect(adminMoveDeltaRes.status).toBe(200);
    const adminMoveChanges = (
      (await adminMoveDeltaRes.json()) as {
        changes: Array<{ action: string; entityId: string; folderId: string | null }>;
      }
    ).changes;
    expect(
      adminMoveChanges.some(
        (ch) =>
          ch.action === 'folder.move' && ch.entityId === movableId && ch.folderId === hidRootId
      )
    ).toBe(true);

    const memberMoveDeltaRes = await app.request(
      `${API_ORIGIN}/api/sync/delta?sinceSeq=${seqBeforeMove}&authzEpoch=${epochAfterMove}&limit=50`,
      { headers: { Cookie: memberCookie } }
    );
    expect(memberMoveDeltaRes.status).toBe(200);
    const memberMoveChanges = (
      (await memberMoveDeltaRes.json()) as {
        changes: Array<{ action: string; entityId: string; folderId: string | null }>;
      }
    ).changes;
    expect(
      memberMoveChanges.some(
        (ch) =>
          ch.action === 'folder.soft_delete' && ch.entityId === movableId && ch.folderId === visRootId
      )
    ).toBe(true);
    expect(
      memberMoveChanges.some((ch) => ch.action === 'folder.move' && ch.entityId === movableId)
    ).toBe(false);

    // Move to root (targetParentId: null) still notifies admin with folder.move
    const bootBeforeRootMove = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: adminCookie },
    });
    const bootBeforeRootMoveBody = (await bootBeforeRootMove.json()) as {
      currentSeq: number;
      authzEpoch: string;
    };
    const seqBeforeRootMove = bootBeforeRootMoveBody.currentSeq;
    const moveToRootRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(movableId)}/move`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetParentId: null, expectedVersion: 2 }),
      }
    );
    expect(moveToRootRes.status).toBe(200);
    const bootAfterRootMove = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: adminCookie },
    });
    const epochAfterRootMove = encodeURIComponent(
      ((await bootAfterRootMove.json()) as { authzEpoch: string }).authzEpoch
    );
    const adminRootMoveDelta = (
      (await (
        await app.request(
          `${API_ORIGIN}/api/sync/delta?sinceSeq=${seqBeforeRootMove}&authzEpoch=${epochAfterRootMove}&limit=50`,
          {
            headers: { Cookie: adminCookie },
          }
        )
      ).json()) as {
        changes: Array<{ action: string; entityId: string; folderId: string | null }>;
      }
    ).changes;
    expect(
      adminRootMoveDelta.some(
        (ch) => ch.action === 'folder.move' && ch.entityId === movableId && ch.folderId === null
      )
    ).toBe(true);

    // [4990313717] Folder search scans across keyset pages (> 200) and supports offset/limit/hasMore
    const searchParentId = `bff-fsearch-parent-${suffix}`;
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('folders')
        .values({
          id: searchParentId,
          tenant_id: tenantId,
          parent_id: null,
          name: 'Folder Search Root',
          depth: 0,
          classification: 'internal',
          created_by: adminId,
        })
        .execute();
      await tx
        .insertInto('folder_closures')
        .values({
          tenant_id: tenantId,
          ancestor_id: searchParentId,
          descendant_id: searchParentId,
          depth: 0,
        })
        .execute();
      await tx
        .insertInto('permissions')
        .values({
          id: `perm-adm-fsearch-${suffix}`,
          tenant_id: tenantId,
          target_type: 'folder',
          target_id: searchParentId,
          grantee_type: 'user',
          grantee_id: adminId,
          role: 'owner',
          granted_by: adminId,
        })
        .execute();

      const folderRows = Array.from({ length: 215 }, (_, i) => ({
        id: `fsearch-sub-${suffix}-${String(i).padStart(3, '0')}`,
        tenant_id: tenantId,
        parent_id: searchParentId,
        name:
          i < 205
            ? `aaa-filler-${String(i).padStart(3, '0')}`
            : `zzz-target-${String(i - 205).padStart(2, '0')}`,
        depth: 1,
        classification: 'internal' as const,
        created_by: adminId,
      }));
      await tx.insertInto('folders').values(folderRows).execute();
      await tx
        .insertInto('folder_closures')
        .values(
          folderRows.flatMap((r) => [
            { tenant_id: tenantId, ancestor_id: r.id, descendant_id: r.id, depth: 0 },
            { tenant_id: tenantId, ancestor_id: searchParentId, descendant_id: r.id, depth: 1 },
          ])
        )
        .execute();
    });

    const fSearchP1 = await app.request(
      `${API_ORIGIN}/api/search?q=zzz-target-&type=folder&limit=6&offset=0`,
      { headers: { Cookie: adminCookie } }
    );
    expect(fSearchP1.status).toBe(200);
    const fSearchP1Body = (await fSearchP1.json()) as {
      folders: Array<{ name: string }>;
      hasMore: boolean;
      nextOffset: number | null;
    };
    expect(fSearchP1Body.folders).toHaveLength(6);
    expect(fSearchP1Body.hasMore).toBe(true);
    expect(fSearchP1Body.nextOffset).toBe(6);

    const fSearchP2 = await app.request(
      `${API_ORIGIN}/api/search?q=zzz-target-&type=folder&limit=6&offset=6`,
      { headers: { Cookie: adminCookie } }
    );
    expect(fSearchP2.status).toBe(200);
    const fSearchP2Body = (await fSearchP2.json()) as {
      folders: Array<{ name: string }>;
      hasMore: boolean;
      nextOffset: number | null;
    };
    expect(fSearchP2Body.folders).toHaveLength(4);
    expect(fSearchP2Body.hasMore).toBe(false);
    expect(fSearchP2Body.nextOffset).toBeNull();
  });

  it('Round 4 regressions: ancestor classification floor & escalation, root promotion guard, authzEpoch delta reset, and bounded upload streaming', async () => {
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
    const loginAs = async (userId: string): Promise<string> => {
      const res = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(res.status).toBe(200);
      const token = extractCookie(res, 'files_session_local');
      expect(token).toBeTruthy();
      return `files_session_local=${encodeURIComponent(token!)}`;
    };
    const adminCookie = await loginAs(adminId);
    const memberCookie = await loginAs(memberId);

    // [4990346511] Ancestor classification floor rejects downgrades and raising escalates subtree + preserves file_objects
    const downgradeRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(childFolderId)}`,
      {
        method: 'PATCH',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ classification: 'public', expectedVersion: 2 }),
      }
    );
    expect(downgradeRes.status).toBe(409);
    expect(((await downgradeRes.json()) as { code?: string }).code).toBe(
      'CLASSIFICATION_FLOOR_VIOLATION'
    );

    const escRootRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        parentId: null,
        name: `EscRoot-${suffix}`,
        classification: 'internal',
      }),
    });
    expect(escRootRes.status).toBe(201);
    const escRootId = ((await escRootRes.json()) as { folder: { id: string } }).folder.id;

    const escChildRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        parentId: escRootId,
        name: `EscChild-${suffix}`,
        classification: 'internal',
      }),
    });
    expect(escChildRes.status).toBe(201);
    const escChildId = ((await escChildRes.json()) as { folder: { id: string } }).folder.id;

    // Upload a file inside escChild while internal
    const payloadBytes = Buffer.from('hello', 'utf8');
    const initEscRes = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        folderId: escChildId,
        fileName: `esc-doc-${suffix}.txt`,
        sizeBytes: payloadBytes.byteLength,
        mimeType: 'text/plain',
      }),
    });
    expect(initEscRes.status).toBe(200);
    const initEsc = (await initEscRes.json()) as {
      fileId: string;
      versionId: string;
      uploadUrl: string;
    };
    const putEscRes = await app.request(`${API_ORIGIN}${initEsc.uploadUrl}`, {
      method: 'PUT',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
      body: payloadBytes,
    });
    expect(putEscRes.status).toBe(200);
    const finEscRes = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ fileId: initEsc.fileId, versionId: initEsc.versionId }),
    });
    expect(finEscRes.status).toBe(201);
    const escFileId = ((await finEscRes.json()) as { file: { id: string } }).file.id;

    const epochBeforeEsc = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.selectFrom('tenants').select('authz_epoch').where('id', '=', tenantId).executeTakeFirstOrThrow()
    );
    const raiseRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(escRootId)}`,
      {
        method: 'PATCH',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ classification: 'confidential', expectedVersion: 1 }),
      }
    );
    expect(raiseRes.status).toBe(200);

    const afterEsc = await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      const childRow = await tx
        .selectFrom('folders')
        .select('classification')
        .where('tenant_id', '=', tenantId)
        .where('id', '=', escChildId)
        .executeTakeFirstOrThrow();
      const fileRow = await tx
        .selectFrom('files')
        .select(['classification', 'version'])
        .where('tenant_id', '=', tenantId)
        .where('id', '=', escFileId)
        .executeTakeFirstOrThrow();
      const objRow = await tx
        .selectFrom('file_objects')
        .select(['object_key'])
        .where('tenant_id', '=', tenantId)
        .where('file_id', '=', escFileId)
        .where('file_version', '=', fileRow.version)
        .executeTakeFirst();
      const tenantRow = await tx
        .selectFrom('tenants')
        .select('authz_epoch')
        .where('id', '=', tenantId)
        .executeTakeFirstOrThrow();
      return { childRow, fileRow, objRow, tenantRow };
    });
    expect(afterEsc.childRow.classification).toBe('confidential');
    expect(afterEsc.fileRow.classification).toBe('confidential');
    expect(Number(afterEsc.fileRow.version)).toBe(2);
    expect(afterEsc.objRow?.object_key).toBeTruthy();
    expect(BigInt(afterEsc.tenantRow.authz_epoch)).toBeGreaterThan(
      BigInt(epochBeforeEsc.authz_epoch)
    );

    // [4990346523] Root promotion requires BOTH tenant admin AND effective owner role
    const promoteRootId = `bff-prom-root-${suffix}`;
    const promoteChildId = `bff-prom-child-${suffix}`;
    const secondAdminId = `bff-admin2-${suffix}`;
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('users')
        .values({
          id: secondAdminId,
          tenant_id: tenantId,
          email: 'admin2@bff.test',
          display_name: 'Second Admin',
          role: 'sys_admin',
          user_type: 'member',
          status: 'active',
        })
        .execute();
      await tx
        .insertInto('folders')
        .values([
          {
            id: promoteRootId,
            tenant_id: tenantId,
            parent_id: null,
            name: `PromRoot-${suffix}`,
            depth: 0,
            classification: 'internal',
            created_by: adminId,
          },
          {
            id: promoteChildId,
            tenant_id: tenantId,
            parent_id: promoteRootId,
            name: `PromChild-${suffix}`,
            depth: 1,
            classification: 'internal',
            created_by: adminId,
          },
        ])
        .execute();
      await tx
        .insertInto('folder_closures')
        .values([
          { tenant_id: tenantId, ancestor_id: promoteRootId, descendant_id: promoteRootId, depth: 0 },
          { tenant_id: tenantId, ancestor_id: promoteChildId, descendant_id: promoteChildId, depth: 0 },
          { tenant_id: tenantId, ancestor_id: promoteRootId, descendant_id: promoteChildId, depth: 1 },
        ])
        .execute();
      await tx
        .insertInto('permissions')
        .values([
          {
            id: `perm-prom-adm-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: promoteRootId,
            grantee_type: 'user',
            grantee_id: adminId,
            role: 'owner',
            granted_by: adminId,
          },
          {
            id: `perm-prom-mem-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: promoteChildId,
            grantee_type: 'user',
            grantee_id: memberId,
            role: 'editor',
            granted_by: adminId,
          },
          {
            id: `perm-prom-adm2-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: promoteChildId,
            grantee_type: 'user',
            grantee_id: secondAdminId,
            role: 'editor',
            granted_by: adminId,
          },
        ])
        .execute();
    });

    const memberPromoteRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(promoteChildId)}/move`,
      {
        method: 'POST',
        headers: { Cookie: memberCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetParentId: null, expectedVersion: 2 }),
      }
    );
    expect(memberPromoteRes.status).toBe(403);

    const memberPermAfter = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('permissions')
        .select('role')
        .where('tenant_id', '=', tenantId)
        .where('target_id', '=', promoteChildId)
        .where('grantee_id', '=', memberId)
        .executeTakeFirstOrThrow()
    );
    expect(memberPermAfter.role).toBe('editor');

    const secondAdminCookie = await loginAs(secondAdminId);
    const adminNonOwnerPromote = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(promoteChildId)}/move`,
      {
        method: 'POST',
        headers: { Cookie: secondAdminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetParentId: null, expectedVersion: 2 }),
      }
    );
    expect(adminNonOwnerPromote.status).toBe(403);

    // [4990346515] Bootstrap returns authzEpoch; delta returns resetRequired when authzEpoch mismatches
    const bootEpochRes = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: memberCookie },
    });
    expect(bootEpochRes.status).toBe(200);
    const bootEpochBody = (await bootEpochRes.json()) as {
      currentSeq: number;
      authzEpoch: string;
    };
    expect(typeof bootEpochBody.authzEpoch).toBe('string');
    expect(bootEpochBody.authzEpoch.length).toBeGreaterThan(0);

    // Mirror SCIM group membership removal epoch bump
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .updateTable('users')
        .set({ permission_epoch: sql<string>`permission_epoch + 1`, updated_at: new Date() })
        .where('tenant_id', '=', tenantId)
        .where('id', '=', memberId)
        .execute();
      await tx
        .updateTable('tenants')
        .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: new Date() })
        .where('id', '=', tenantId)
        .execute();
    });

    const staleDeltaRes = await app.request(
      `${API_ORIGIN}/api/sync/delta?sinceSeq=${bootEpochBody.currentSeq}&authzEpoch=${encodeURIComponent(bootEpochBody.authzEpoch)}`,
      { headers: { Cookie: memberCookie } }
    );
    expect(staleDeltaRes.status).toBe(200);
    const staleDeltaBody = (await staleDeltaRes.json()) as {
      resetRequired: boolean;
      authzEpoch: string;
    };
    expect(staleDeltaBody.resetRequired).toBe(true);
    expect(staleDeltaBody.authzEpoch).not.toBe(bootEpochBody.authzEpoch);

    const freshDeltaRes = await app.request(
      `${API_ORIGIN}/api/sync/delta?sinceSeq=${bootEpochBody.currentSeq}&authzEpoch=${encodeURIComponent(staleDeltaBody.authzEpoch)}`,
      { headers: { Cookie: memberCookie } }
    );
    expect(freshDeltaRes.status).toBe(200);
    const freshDeltaBody = (await freshDeltaRes.json()) as {
      resetRequired: boolean;
      authzEpoch: string;
    };
    expect(freshDeltaBody.resetRequired).toBe(false);
    expect(freshDeltaBody.authzEpoch).toBe(staleDeltaBody.authzEpoch);

    // [4990346528] PUT /api/files/upload-put/:sessionId enforces Content-Length, validates session pre-read, and bounds streamed body
    const oversizedHeaderRes = await app.request(`${API_ORIGIN}/api/files/upload-put/nonexistent`, {
      method: 'PUT',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Length': String(101 * 1024 * 1024),
      },
      body: new Uint8Array(0),
    });
    expect(oversizedHeaderRes.status).toBe(413);

    let unknownBodyPulled = false;
    const unknownStream = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          unknownBodyPulled = true;
          controller.enqueue(new Uint8Array(10));
          controller.close();
        },
      },
      { highWaterMark: 0 }
    );
    const unknownSessionReq = new Request(
      `${API_ORIGIN}/api/files/upload-put/does-not-exist-${suffix}`,
      {
        method: 'PUT',
        headers: {
          Cookie: adminCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'application/octet-stream',
        },
        body: unknownStream,
        duplex: 'half',
      }
    );
    const unknownSessionRes = await app.request(unknownSessionReq);
    expect(unknownSessionRes.status).toBe(404);
    expect(unknownSessionReq.bodyUsed).toBe(false);
    expect(unknownBodyPulled).toBe(false);

    const smallInitRes = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        folderId: uploaderFolderId,
        fileName: `bounded-${suffix}.txt`,
        sizeBytes: 5,
        mimeType: 'text/plain',
      }),
    });
    expect(smallInitRes.status).toBe(200);
    const smallInit = (await smallInitRes.json()) as { uploadUrl: string };
    let streamCancelled = false;
    let chunkCalls = 0;
    const overflowingStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunkCalls += 1;
        controller.enqueue(new Uint8Array(4));
        if (chunkCalls >= 5) controller.close();
      },
      cancel() {
        streamCancelled = true;
      },
    });
    const overflowReq = new Request(`${API_ORIGIN}${smallInit.uploadUrl}`, {
      method: 'PUT',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/octet-stream',
      },
      body: overflowingStream,
      duplex: 'half',
    });
    const overflowRes = await app.request(overflowReq);
    expect(overflowRes.status).toBe(422);
    expect(((await overflowRes.json()) as { code?: string }).code).toBe('SIZE_MISMATCH');
    expect(streamCancelled).toBe(true);
    expect(chunkCalls).toBeLessThan(5);
  });

  it('Round 5 regressions: bootstrap paginates >200 root folders and directory endpoints apply cursor-bound sort orders', async () => {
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
    const loginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    expect(loginRes.status).toBe(200);
    const adminToken = extractCookie(loginRes, 'files_session_local');
    const adminCookie = `files_session_local=${encodeURIComponent(adminToken!)}`;

    // [4990390007] Seed 205 accessible root folders and verify bootstrap returns all of them
    const rootBatchIds = Array.from({ length: 205 }, (_, i) => `r5-root-${suffix}-${String(i).padStart(3, '0')}`);
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('folders')
        .values(
          rootBatchIds.map((id, i) => ({
            id,
            tenant_id: tenantId,
            parent_id: null,
            name: `R5Root-${String(i).padStart(3, '0')}`,
            depth: 0,
            classification: 'internal' as const,
            created_by: adminId,
          }))
        )
        .execute();
      await tx
        .insertInto('folder_closures')
        .values(
          rootBatchIds.map((id) => ({
            tenant_id: tenantId,
            ancestor_id: id,
            descendant_id: id,
            depth: 0,
          }))
        )
        .execute();
      await tx
        .insertInto('permissions')
        .values(
          rootBatchIds.map((id, i) => ({
            id: `perm-r5-root-${suffix}-${i}`,
            tenant_id: tenantId,
            target_type: 'folder' as const,
            target_id: id,
            grantee_type: 'user' as const,
            grantee_id: adminId,
            role: 'owner' as const,
            granted_by: adminId,
          }))
        )
        .execute();
    });

    const bootRes = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: adminCookie },
    });
    expect(bootRes.status).toBe(200);
    const bootBody = (await bootRes.json()) as {
      rootFolders: Array<{ id: string }>;
      rootNextCursor: string | null;
    };
    const returnedRootIds = new Set(bootBody.rootFolders.map((f) => f.id));
    expect(bootBody.rootFolders.length).toBeGreaterThanOrEqual(205);
    expect(bootBody.rootNextCursor).toBeNull();
    for (const id of rootBatchIds) {
      expect(returnedRootIds.has(id)).toBe(true);
    }

    // [4990390010] Paginated root listing respects sortBy=name&sortDir=desc and rejects mismatched cursor
    const rootsDescP1 = await app.request(
      `${API_ORIGIN}/api/folders/roots?sortBy=name&sortDir=desc`,
      { headers: { Cookie: adminCookie } }
    );
    expect(rootsDescP1.status).toBe(200);
    const rootsDescP1Body = (await rootsDescP1.json()) as {
      folders: Array<{ name: string }>;
      nextCursor: string | null;
    };
    expect(rootsDescP1Body.folders.length).toBe(100);
    expect(rootsDescP1Body.nextCursor).toBeTruthy();
    for (let i = 1; i < rootsDescP1Body.folders.length; i += 1) {
      expect(
        rootsDescP1Body.folders[i - 1]!.name.toLowerCase() >=
          rootsDescP1Body.folders[i]!.name.toLowerCase()
      ).toBe(true);
    }
    const mismatchedRootCursorRes = await app.request(
      `${API_ORIGIN}/api/folders/roots?sortBy=name&sortDir=asc&cursor=${encodeURIComponent(rootsDescP1Body.nextCursor!)}`,
      { headers: { Cookie: adminCookie } }
    );
    expect(mismatchedRootCursorRes.status).toBe(400);
    expect(((await mismatchedRootCursorRes.json()) as { code?: string }).code).toBe(
      'INVALID_CURSOR'
    );

    // [4990390010] Paginated children listing honors size_bytes/updated_at/classification DESC across pages
    const sortDirId = `r5-sort-dir-${suffix}`;
    const baseTime = Date.parse('2026-12-01T00:00:00.000Z');
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('folders')
        .values({
          id: sortDirId,
          tenant_id: tenantId,
          parent_id: null,
          name: `R5SortDir-${suffix}`,
          depth: 0,
          classification: 'unset',
          created_by: adminId,
        })
        .execute();
      await tx
        .insertInto('folder_closures')
        .values({
          tenant_id: tenantId,
          ancestor_id: sortDirId,
          descendant_id: sortDirId,
          depth: 0,
        })
        .execute();
      await tx
        .insertInto('permissions')
        .values({
          id: `perm-r5-sortdir-${suffix}`,
          tenant_id: tenantId,
          target_type: 'folder',
          target_id: sortDirId,
          grantee_type: 'user',
          grantee_id: adminId,
          role: 'owner',
          granted_by: adminId,
        })
        .execute();

      await tx
        .insertInto('files')
        .values([
          {
            id: `r5-f-1-${suffix}`,
            tenant_id: tenantId,
            folder_id: sortDirId,
            name: 'alpha.bin',
            extension: 'bin',
            mime_type: 'application/octet-stream',
            size_bytes: '100',
            upload_state: 'active',
            classification: 'public',
            version: '1',
            created_by: adminId,
            updated_by: adminId,
            updated_at: new Date(baseTime + 1000),
          },
          {
            id: `r5-f-2-${suffix}`,
            tenant_id: tenantId,
            folder_id: sortDirId,
            name: 'beta.bin',
            extension: 'bin',
            mime_type: 'application/octet-stream',
            size_bytes: '900',
            upload_state: 'active',
            classification: 'confidential',
            version: '1',
            created_by: adminId,
            updated_by: adminId,
            updated_at: new Date(baseTime + 3000),
          },
          {
            id: `r5-f-3-${suffix}`,
            tenant_id: tenantId,
            folder_id: sortDirId,
            name: 'gamma.bin',
            extension: 'bin',
            mime_type: 'application/octet-stream',
            size_bytes: '500',
            upload_state: 'active',
            classification: 'internal',
            version: '1',
            created_by: adminId,
            updated_by: adminId,
            updated_at: new Date(baseTime + 2000),
          },
        ])
        .execute();
    });

    const collectAllChildFiles = async (sortBy: string, sortDir: string): Promise<string[]> => {
      const names: string[] = [];
      let cursor: string | null = null;
      let firstCursor: string | null = null;
      for (let i = 0; i < 5; i += 1) {
        const qs = new URLSearchParams({ sortBy, sortDir, limit: '2' });
        if (cursor) qs.set('cursor', cursor);
        const res = await app.request(
          `${API_ORIGIN}/api/folders/${encodeURIComponent(sortDirId)}/children?${qs.toString()}`,
          { headers: { Cookie: adminCookie } }
        );
        expect(res.status).toBe(200);
        const body = (await res.json()) as {
          files: Array<{ name: string }>;
          nextCursor: string | null;
        };
        for (const f of body.files) names.push(f.name);
        if (!firstCursor && body.nextCursor) firstCursor = body.nextCursor;
        cursor = body.nextCursor;
        if (!cursor) break;
      }
      expect(cursor).toBeNull();
      // Cursor bound to sort order rejects mismatched sortDir
      if (firstCursor) {
        const badRes = await app.request(
          `${API_ORIGIN}/api/folders/${encodeURIComponent(sortDirId)}/children?sortBy=${sortBy}&sortDir=asc&limit=2&cursor=${encodeURIComponent(firstCursor)}`,
          { headers: { Cookie: adminCookie } }
        );
        expect(badRes.status).toBe(400);
        expect(((await badRes.json()) as { code?: string }).code).toBe('INVALID_CURSOR');
      }
      return names;
    };

    expect(await collectAllChildFiles('size_bytes', 'desc')).toEqual([
      'beta.bin',
      'gamma.bin',
      'alpha.bin',
    ]);
    expect(await collectAllChildFiles('updated_at', 'desc')).toEqual([
      'beta.bin',
      'gamma.bin',
      'alpha.bin',
    ]);
    expect(await collectAllChildFiles('classification', 'desc')).toEqual([
      'beta.bin',
      'gamma.bin',
      'alpha.bin',
    ]);
  });

  it('Round 6 regressions: search uses recursive folder_closures scope and applies extension/updatedFrom/updatedTo filters', async () => {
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
    const loginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    expect(loginRes.status).toBe(200);
    const adminToken = extractCookie(loginRes, 'files_session_local');
    const adminCookie = `files_session_local=${encodeURIComponent(adminToken!)}`;

    const scopeRootId = `r6-root-${suffix}`;
    const scopeMidId = `r6-mid-${suffix}`;
    const scopeLeafId = `r6-leaf-${suffix}`;
    const outsideId = `r6-out-${suffix}`;
    const inRangeTs = new Date('2026-11-15T12:00:00.000Z');
    const outRangeTs = new Date('2026-10-01T12:00:00.000Z');

    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('folders')
        .values([
          {
            id: scopeRootId,
            tenant_id: tenantId,
            parent_id: null,
            name: `R6ScopeRoot-${suffix}`,
            depth: 0,
            classification: 'internal',
            created_by: adminId,
            updated_at: outRangeTs,
          },
          {
            id: scopeMidId,
            tenant_id: tenantId,
            parent_id: scopeRootId,
            name: `R6ScopeMid-${suffix}`,
            depth: 1,
            classification: 'internal',
            created_by: adminId,
            updated_at: outRangeTs,
          },
          {
            id: scopeLeafId,
            tenant_id: tenantId,
            parent_id: scopeMidId,
            name: `R6ScopeLeaf-${suffix}`,
            depth: 2,
            classification: 'internal',
            created_by: adminId,
            updated_at: inRangeTs,
          },
          {
            id: outsideId,
            tenant_id: tenantId,
            parent_id: null,
            name: `R6Outside-${suffix}`,
            depth: 0,
            classification: 'internal',
            created_by: adminId,
            updated_at: outRangeTs,
          },
        ])
        .execute();
      await tx
        .insertInto('folder_closures')
        .values([
          { tenant_id: tenantId, ancestor_id: scopeRootId, descendant_id: scopeRootId, depth: 0 },
          { tenant_id: tenantId, ancestor_id: scopeMidId, descendant_id: scopeMidId, depth: 0 },
          { tenant_id: tenantId, ancestor_id: scopeRootId, descendant_id: scopeMidId, depth: 1 },
          { tenant_id: tenantId, ancestor_id: scopeLeafId, descendant_id: scopeLeafId, depth: 0 },
          { tenant_id: tenantId, ancestor_id: scopeMidId, descendant_id: scopeLeafId, depth: 1 },
          { tenant_id: tenantId, ancestor_id: scopeRootId, descendant_id: scopeLeafId, depth: 2 },
          { tenant_id: tenantId, ancestor_id: outsideId, descendant_id: outsideId, depth: 0 },
        ])
        .execute();
      await tx
        .insertInto('permissions')
        .values([
          {
            id: `perm-r6-root-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: scopeRootId,
            grantee_type: 'user',
            grantee_id: adminId,
            role: 'owner',
            granted_by: adminId,
          },
          {
            id: `perm-r6-out-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: outsideId,
            grantee_type: 'user',
            grantee_id: adminId,
            role: 'owner',
            granted_by: adminId,
          },
        ])
        .execute();
      await tx
        .insertInto('files')
        .values([
          {
            id: `r6-f-root-${suffix}`,
            tenant_id: tenantId,
            folder_id: scopeRootId,
            name: `r6-root-note-${suffix}.txt`,
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '42',
            upload_state: 'active',
            classification: 'internal',
            version: '1',
            created_by: adminId,
            updated_by: adminId,
            updated_at: outRangeTs,
          },
          {
            id: `r6-f-leaf-${suffix}`,
            tenant_id: tenantId,
            folder_id: scopeLeafId,
            name: `r6-leaf-spec-${suffix}.pdf`,
            extension: 'pdf',
            mime_type: 'application/pdf',
            size_bytes: '4096',
            upload_state: 'active',
            classification: 'internal',
            version: '1',
            created_by: adminId,
            updated_by: adminId,
            updated_at: inRangeTs,
          },
          {
            id: `r6-f-out-${suffix}`,
            tenant_id: tenantId,
            folder_id: outsideId,
            name: `r6-outside-${suffix}.txt`,
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '10',
            upload_state: 'active',
            classification: 'internal',
            version: '1',
            created_by: adminId,
            updated_by: adminId,
            updated_at: outRangeTs,
          },
        ])
        .execute();
    });

    // [4990419536] Recursive folderId scope returns nested leaf folder & nested file, excludes outside
    const scopedRes = await app.request(
      `${API_ORIGIN}/api/search?folderId=${encodeURIComponent(scopeRootId)}`,
      { headers: { Cookie: adminCookie } }
    );
    expect(scopedRes.status).toBe(200);
    const scopedBody = (await scopedRes.json()) as {
      folders: Array<{ id: string }>;
      results: Array<{ id: string }>;
    };
    const scopedFolderIds = new Set(scopedBody.folders.map((f) => f.id));
    const scopedFileIds = new Set(scopedBody.results.map((f) => f.id));
    expect(scopedFolderIds.has(scopeLeafId)).toBe(true);
    expect(scopedFolderIds.has(outsideId)).toBe(false);
    expect(scopedFileIds.has(`r6-f-root-${suffix}`)).toBe(true);
    expect(scopedFileIds.has(`r6-f-leaf-${suffix}`)).toBe(true);
    expect(scopedFileIds.has(`r6-f-out-${suffix}`)).toBe(false);

    // [4990419540] Extension filter is file-only (folders: []) and filters accurately
    const extRes = await app.request(`${API_ORIGIN}/api/search?extension=PDF`, {
      headers: { Cookie: adminCookie },
    });
    expect(extRes.status).toBe(200);
    const extBody = (await extRes.json()) as {
      folders: Array<{ id: string }>;
      results: Array<{ id: string }>;
    };
    expect(extBody.folders).toEqual([]);
    expect(extBody.results.map((f) => f.id)).toEqual([`r6-f-leaf-${suffix}`]);

    // [4990419540] Date range filter applies to both files and folders before pagination
    const dateRes = await app.request(
      `${API_ORIGIN}/api/search?updatedFrom=2026-11-10&updatedTo=2026-11-20&limit=10&offset=0`,
      { headers: { Cookie: adminCookie } }
    );
    expect(dateRes.status).toBe(200);
    const dateBody = (await dateRes.json()) as {
      folders: Array<{ id: string }>;
      results: Array<{ id: string }>;
      hasMore: boolean;
    };
    expect(dateBody.folders.map((f) => f.id)).toEqual([scopeLeafId]);
    expect(dateBody.results.map((f) => f.id)).toEqual([`r6-f-leaf-${suffix}`]);
    expect(dateBody.hasMore).toBe(false);
  });

  it('Round 7 regressions: search parses is:<classification> qualifiers and file PATCH/DELETE honor hierarchy lock & expectedVersion', async () => {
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
    const loginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    expect(loginRes.status).toBe(200);
    const adminToken = extractCookie(loginRes, 'files_session_local');
    const adminCookie = `files_session_local=${encodeURIComponent(adminToken!)}`;

    const memberLoginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: memberId }),
    });
    expect(memberLoginRes.status).toBe(200);
    const memberToken = extractCookie(memberLoginRes, 'files_session_local');
    const memberCookie = `files_session_local=${encodeURIComponent(memberToken!)}`;

    // [4990443904] q=is:confidential returns normally-named confidential items only
    const qualOnlyRes = await app.request(
      `${API_ORIGIN}/api/search?q=${encodeURIComponent('is:confidential')}&limit=50`,
      { headers: { Cookie: adminCookie } }
    );
    expect(qualOnlyRes.status).toBe(200);
    const qualOnlyBody = (await qualOnlyRes.json()) as {
      folders: Array<{ id: string; classification: string }>;
      results: Array<{ id: string; name: string; classification: string }>;
    };
    expect(qualOnlyBody.results.some((f) => f.name === 'beta.bin')).toBe(true);
    expect(qualOnlyBody.results.every((f) => f.classification === 'confidential')).toBe(true);
    expect(qualOnlyBody.folders.length).toBeGreaterThan(0);
    expect(qualOnlyBody.folders.every((f) => f.classification === 'confidential')).toBe(true);

    // [4990443904] Combined query: beta is:confidential matches beta.bin only
    const combinedRes = await app.request(
      `${API_ORIGIN}/api/search?q=${encodeURIComponent('beta is:confidential')}&limit=50`,
      { headers: { Cookie: adminCookie } }
    );
    expect(combinedRes.status).toBe(200);
    const combinedBody = (await combinedRes.json()) as {
      results: Array<{ name: string; classification: string }>;
    };
    expect(combinedBody.results.map((f) => f.name)).toEqual(['beta.bin']);

    // [4990443900] PATCH and DELETE /api/files/:fileId succeed under hierarchy lock and reject stale version / unauthorized actor
    const targetFileId = `r7-file-${suffix}`;
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .insertInto('files')
        .values({
          id: targetFileId,
          tenant_id: tenantId,
          folder_id: parentFolderId,
          name: `r7-orig-${suffix}.txt`,
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '5',
          upload_state: 'active',
          classification: 'confidential',
          version: '1',
          created_by: adminId,
          updated_by: adminId,
        })
        .execute()
    );

    const memberPatchRes = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(targetFileId)}`,
      {
        method: 'PATCH',
        headers: { Cookie: memberCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: `r7-bad-${suffix}.txt`, expectedVersion: 1 }),
      }
    );
    expect(memberPatchRes.status).toBe(403);

    const patchOkRes = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(targetFileId)}`,
      {
        method: 'PATCH',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: `r7-renamed-${suffix}.txt`, expectedVersion: 1 }),
      }
    );
    expect(patchOkRes.status).toBe(200);

    const staleDelRes = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(targetFileId)}?expectedVersion=1`,
      { method: 'DELETE', headers: { Cookie: adminCookie, Origin: APP_ORIGIN } }
    );
    expect(staleDelRes.status).toBe(409);

    const delOkRes = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(targetFileId)}?expectedVersion=2`,
      { method: 'DELETE', headers: { Cookie: adminCookie, Origin: APP_ORIGIN } }
    );
    expect(delOkRes.status).toBe(200);
  });

  it('Round 8 regressions: folder PATCH rejects empty/unauthorized requests and bumps authz_epoch on rename', async () => {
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
    const loginAs = async (userId: string): Promise<string> => {
      const res = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(res.status).toBe(200);
      const token = extractCookie(res, 'files_session_local');
      return `files_session_local=${encodeURIComponent(token!)}`;
    };
    const adminCookie = await loginAs(adminId);
    const memberCookie = await loginAs(memberId);
    const uploaderCookie = await loginAs(uploaderId);

    const r8FolderRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: null, name: `R8Orig-${suffix}` }),
    });
    expect(r8FolderRes.status).toBe(201);
    const r8Folder = ((await r8FolderRes.json()) as { folder: { id: string; version: number } })
      .folder;

    // [4990475875] Empty PATCH returns 400 and leaves version unchanged
    const emptyPatchRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(r8Folder.id)}`,
      {
        method: 'PATCH',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }
    );
    expect(emptyPatchRes.status).toBe(400);
    expect(((await emptyPatchRes.json()) as { code?: string }).code).toBe('INVALID_REQUEST');

    // [4990475875] User with no access receives 404 without mutating version or leaking metadata
    const noAccessPatchRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(r8Folder.id)}`,
      {
        method: 'PATCH',
        headers: { Cookie: uploaderCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: `Leak-${suffix}` }),
      }
    );
    expect(noAccessPatchRes.status).toBe(404);

    // [4990475875] Viewer on childFolderId cannot PATCH (403 even with stale expectedVersion)
    const viewerPatchRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(childFolderId)}`,
      {
        method: 'PATCH',
        headers: { Cookie: memberCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: `NoRename-${suffix}`, expectedVersion: 999 }),
      }
    );
    expect(viewerPatchRes.status).toBe(403);

    const versionAfterDenied = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('folders')
        .select(['version', 'name'])
        .where('tenant_id', '=', tenantId)
        .where('id', '=', r8Folder.id)
        .executeTakeFirstOrThrow()
    );
    expect(Number(versionAfterDenied.version)).toBe(r8Folder.version);
    expect(versionAfterDenied.name).toBe(`R8Orig-${suffix}`);

    // [4990475877] Renaming a folder bumps tenants.authz_epoch atomically for native sync invalidation
    const epochBeforeRename = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('tenants')
        .select('authz_epoch')
        .where('id', '=', tenantId)
        .executeTakeFirstOrThrow()
    );
    const renameOkRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(r8Folder.id)}`,
      {
        method: 'PATCH',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: `R8Renamed-${suffix}`, expectedVersion: r8Folder.version }),
      }
    );
    expect(renameOkRes.status).toBe(200);
    const epochAfterRename = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('tenants')
        .select('authz_epoch')
        .where('id', '=', tenantId)
        .executeTakeFirstOrThrow()
    );
    expect(BigInt(epochAfterRename.authz_epoch)).toBeGreaterThan(
      BigInt(epochBeforeRename.authz_epoch)
    );
  });

  it('[Round 10] deleted-ancestor direct file grants return 404 and uploader delta isolates file events', async () => {
    const syncObjectStore = createFsSyncObjectStore(storeDir);
    const app = createOltpApp({
      db: dbHandle.db,
      syncObjectStore,
      syncContentInspector: {
        inspect: async () => ({ allowed: true }),
      },
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });
    const loginAs = async (userId: string): Promise<string> => {
      const res = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(res.status).toBe(200);
      const token = extractCookie(res, 'files_session_local');
      return `files_session_local=${encodeURIComponent(token!)}`;
    };
    const uploadViaBff = async (
      cookie: string,
      folderId: string,
      fileName: string,
      content: string
    ) => {
      const bytes = Buffer.from(content, 'utf8');
      const initRes = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          folderId,
          fileName,
          mimeType: 'text/plain',
          sizeBytes: bytes.byteLength,
        }),
      });
      expect(initRes.status).toBe(200);
      const initBody = (await initRes.json()) as {
        fileId: string;
        versionId: string;
        uploadUrl: string;
      };
      const putRes = await app.request(`${API_ORIGIN}${initBody.uploadUrl}`, {
        method: 'PUT',
        headers: {
          Cookie: cookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'text/plain',
        },
        body: bytes,
      });
      expect(putRes.status).toBe(200);
      const completeRes = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ fileId: initBody.fileId, versionId: initBody.versionId }),
      });
      expect(completeRes.status).toBe(201);
      return ((await completeRes.json()) as { file: { id: string; name: string; version: number } })
        .file;
    };

    const adminCookie = await loginAs(adminId);
    const memberCookie = await loginAs(memberId);
    const uploaderCookie = await loginAs(uploaderId);

    // [4990542898] Direct file & subfolder owner grants beneath a soft-deleted ancestor must return 404
    const ancFolderRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: null, name: `R10Anc-${suffix}` }),
    });
    expect(ancFolderRes.status).toBe(201);
    const ancFolder = ((await ancFolderRes.json()) as { folder: { id: string; version: number } })
      .folder;

    const subFolderRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: ancFolder.id, name: `R10Sub-${suffix}` }),
    });
    expect(subFolderRes.status).toBe(201);
    const subFolder = ((await subFolderRes.json()) as { folder: { id: string } }).folder;

    const secretFile = await uploadViaBff(
      adminCookie,
      ancFolder.id,
      `r10-secret-${suffix}.txt`,
      'top-secret-r10'
    );

    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .insertInto('permissions')
        .values([
          {
            id: `perm-r10-file-${suffix}`,
            tenant_id: tenantId,
            target_type: 'file',
            target_id: secretFile.id,
            grantee_type: 'user',
            grantee_id: memberId,
            role: 'owner',
            granted_by: adminId,
          },
          {
            id: `perm-r10-sub-${suffix}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: subFolder.id,
            grantee_type: 'user',
            grantee_id: memberId,
            role: 'owner',
            granted_by: adminId,
          },
        ])
        .execute()
    );

    // Before ancestor soft-delete, direct file grant allows metadata, content-url, and download
    const beforeMeta = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}`,
      { headers: { Cookie: memberCookie } }
    );
    expect(beforeMeta.status).toBe(200);
    const beforeUrl = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}/content-url?intent=download`,
      { headers: { Cookie: memberCookie } }
    );
    expect(beforeUrl.status).toBe(200);
    const beforeDl = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}/content?intent=download`,
      { headers: { Cookie: memberCookie } }
    );
    expect(beforeDl.status).toBe(200);
    expect(await beforeDl.text()).toBe('top-secret-r10');

    // Soft-delete ancestor folder (leaves descendant files.deleted_at NULL)
    const delAncRes = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(ancFolder.id)}?expectedVersion=${ancFolder.version}`,
      { method: 'DELETE', headers: { Cookie: adminCookie, Origin: APP_ORIGIN } }
    );
    expect(delAncRes.status).toBe(200);

    const delFolderAudit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantId)
        .where('action', '=', 'folder.deleted')
        .where('target_id', '=', ancFolder.id)
        .execute()
    );
    expect(delFolderAudit).toHaveLength(1);
    expect(delFolderAudit[0]?.status).toBe('allowed');

    // After ancestor soft-delete, all three file endpoints and child DELETE must return 404
    const afterMeta = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}`,
      { headers: { Cookie: memberCookie } }
    );
    expect(afterMeta.status).toBe(404);
    const afterUrl = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}/content-url?intent=download`,
      { headers: { Cookie: memberCookie } }
    );
    expect(afterUrl.status).toBe(404);
    const afterDl = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(secretFile.id)}/content?intent=download`,
      { headers: { Cookie: memberCookie } }
    );
    expect(afterDl.status).toBe(404);
    const afterSubDel = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(subFolder.id)}`,
      { method: 'DELETE', headers: { Cookie: memberCookie, Origin: APP_ORIGIN } }
    );
    expect(afterSubDel.status).toBe(404);

    // [4990542904] Uploader-only role must NOT receive other users' file events in /api/sync/delta
    const bootRes = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: adminCookie },
    });
    expect(bootRes.status).toBe(200);
    const bootBody = (await bootRes.json()) as { currentSeq: number; authzEpoch: string };
    const sinceSeq = bootBody.currentSeq;
    const authzEpochParam = encodeURIComponent(bootBody.authzEpoch);

    const otherFile = await uploadViaBff(
      adminCookie,
      uploaderFolderId,
      `other-user-secret-${suffix}.txt`,
      'admin-only-content'
    );
    const renameOtherRes = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(otherFile.id)}`,
      {
        method: 'PATCH',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: `other-user-renamed-${suffix}.txt`, expectedVersion: 1 }),
      }
    );
    expect(renameOtherRes.status).toBe(200);
    const delOtherRes = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(otherFile.id)}?expectedVersion=2`,
      { method: 'DELETE', headers: { Cookie: adminCookie, Origin: APP_ORIGIN } }
    );
    expect(delOtherRes.status).toBe(200);

    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      const devLoginAudits = await tx
        .selectFrom('audit_logs')
        .select(['action', 'actor_id', 'status'])
        .where('tenant_id', '=', tenantId)
        .where('action', '=', 'auth.dev_login')
        .where('actor_id', '=', adminId)
        .execute();
      expect(devLoginAudits.length).toBeGreaterThanOrEqual(1);
      expect(devLoginAudits.every((r) => r.status === 'allowed')).toBe(true);

      const fileUpdatedAudit = await tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantId)
        .where('action', '=', 'file.updated')
        .where('target_id', '=', otherFile.id)
        .execute();
      expect(fileUpdatedAudit).toHaveLength(1);
      expect(fileUpdatedAudit[0]?.status).toBe('allowed');

      const fileDeletedAudit = await tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantId)
        .where('action', '=', 'file.deleted')
        .where('target_id', '=', otherFile.id)
        .execute();
      expect(fileDeletedAudit).toHaveLength(1);
      expect(fileDeletedAudit[0]?.status).toBe('allowed');
    });

    const uploaderDeltaRes = await app.request(
      `${API_ORIGIN}/api/sync/delta?sinceSeq=${sinceSeq}&authzEpoch=${authzEpochParam}&limit=200`,
      { headers: { Cookie: uploaderCookie } }
    );
    expect(uploaderDeltaRes.status).toBe(200);
    const uploaderDeltaBody = (await uploaderDeltaRes.json()) as {
      changes: Array<{ entityId: string; action: string }>;
    };
    expect(uploaderDeltaBody.changes.filter((c) => c.entityId === otherFile.id)).toEqual([]);

    const adminDeltaRes = await app.request(
      `${API_ORIGIN}/api/sync/delta?sinceSeq=${sinceSeq}&authzEpoch=${authzEpochParam}&limit=200`,
      { headers: { Cookie: adminCookie } }
    );
    expect(adminDeltaRes.status).toBe(200);
    const adminDeltaBody = (await adminDeltaRes.json()) as {
      changes: Array<{ entityId: string; action: string }>;
    };
    const adminFileActions = adminDeltaBody.changes
      .filter((c) => c.entityId === otherFile.id)
      .map((c) => c.action);
    expect(adminFileActions).not.toContain('file.version_finalized');
    expect(adminFileActions).not.toContain('file.update');
    expect(adminFileActions).toContain('file.soft_delete');
  });

  it('[Round 11] upload-complete compensates finalized object on rollback, preserves chunks for retry, and cleans up after commit', async () => {
    const baseStore = createFsSyncObjectStore(storeDir);
    const writtenObjectKeys: string[] = [];
    const deletedObjectKeys: string[] = [];
    const deletedSessionKeys: string[] = [];
    const wrappedStore = {
      putChunk: (sessionKey: string, chunkIndex: number, bytes: Uint8Array) =>
        baseStore.putChunk(sessionKey, chunkIndex, bytes),
      getChunk: (chunkKey: string) => baseStore.getChunk(chunkKey),
      deleteSessionChunks: async (sessionKey: string) => {
        deletedSessionKeys.push(sessionKey);
        await baseStore.deleteSessionChunks(sessionKey);
      },
      putObject: async (objectKey: string, bytes: Uint8Array) => {
        writtenObjectKeys.push(objectKey);
        await baseStore.putObject(objectKey, bytes);
      },
      deleteObject: async (objectKey: string) => {
        deletedObjectKeys.push(objectKey);
        await baseStore.deleteObject(objectKey);
      },
      getObjectSlice: (
        objectKey: string,
        offset: number,
        length: number,
        options?: { ifMatchEtag?: string }
      ) => baseStore.getObjectSlice(objectKey, offset, length, options),
    };

    let failNextCommit = false;
    const dbProxy = new Proxy(dbHandle.db, {
      get(target, prop) {
        if (prop === 'transaction') {
          return () => {
            const builder = target.transaction();
            const wrapBuilder = (b: typeof builder): typeof builder =>
              new Proxy(b, {
                get(bTarget, bProp) {
                  if (bProp === 'setIsolationLevel' || bProp === 'setAccessMode') {
                    return (...args: unknown[]) =>
                      wrapBuilder(
                        (Reflect.get(bTarget, bProp, bTarget) as (...a: unknown[]) => typeof builder).apply(
                          bTarget,
                          args
                        )
                      );
                  }
                  if (bProp === 'execute') {
                    return (fn: (trx: unknown) => Promise<unknown>) =>
                      bTarget.execute(async (trx) => {
                        const result = await fn(trx);
                        if (failNextCommit && writtenObjectKeys.length > 0) {
                          failNextCommit = false;
                          throw new Error('simulated COMMIT failure');
                        }
                        return result;
                      });
                  }
                  const bVal = Reflect.get(bTarget, bProp, bTarget);
                  return typeof bVal === 'function' ? bVal.bind(bTarget) : bVal;
                },
              });
            return wrapBuilder(builder);
          };
        }
        const val = Reflect.get(target, prop, target);
        return typeof val === 'function' ? val.bind(target) : val;
      },
    });

    const app = createOltpApp({
      db: dbProxy,
      syncObjectStore: wrappedStore,
      syncContentInspector: {
        inspect: async () => ({ allowed: true }),
      },
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });

    const loginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    expect(loginRes.status).toBe(200);
    const adminCookie = `files_session_local=${encodeURIComponent(extractCookie(loginRes, 'files_session_local')!)}`;

    const r11FolderRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: null, name: `R11Retry-${suffix}` }),
    });
    expect(r11FolderRes.status).toBe(201);
    const r11FolderId = ((await r11FolderRes.json()) as { folder: { id: string } }).folder.id;

    const payload = Buffer.from('retryable-payload', 'utf8');
    const initRes = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        folderId: r11FolderId,
        fileName: `r11-retry-${suffix}.txt`,
        mimeType: 'text/plain',
        sizeBytes: payload.byteLength,
      }),
    });
    expect(initRes.status).toBe(200);
    const initBody = (await initRes.json()) as {
      fileId: string;
      versionId: string;
      uploadUrl: string;
    };

    const putRes = await app.request(`${API_ORIGIN}${initBody.uploadUrl}`, {
      method: 'PUT',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
      body: payload,
    });
    expect(putRes.status).toBe(200);

    // [4990603465] Force rollback after commitSyncUpload wrote the finalized object
    failNextCommit = true;
    const failedComplete = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ fileId: initBody.fileId, versionId: initBody.versionId }),
    });
    expect(failedComplete.status).toBe(500);
    expect(writtenObjectKeys).toHaveLength(1);
    const rolledBackKey = writtenObjectKeys[0]!;
    expect(deletedObjectKeys).toContain(rolledBackKey);
    expect(deletedSessionKeys).toEqual([]);
    const orphanSlice = await baseStore.getObjectSlice(rolledBackKey, 0, 16);
    expect(orphanSlice).toBeNull();

    // Retry succeeds because session chunks were preserved on rollback, then chunks are cleaned up
    const retryComplete = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ fileId: initBody.fileId, versionId: initBody.versionId }),
    });
    expect(retryComplete.status).toBe(201);
    const committedFile = ((await retryComplete.json()) as { file: { id: string } }).file;
    expect(deletedSessionKeys).toHaveLength(1);

    const dlRes = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(committedFile.id)}/content?intent=download`,
      { headers: { Cookie: adminCookie } }
    );
    expect(dlRes.status).toBe(200);
    expect(await dlRes.text()).toBe('retryable-payload');

    const dlAudit = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantId)
        .where('action', '=', 'file.downloaded')
        .where('target_id', '=', committedFile.id)
        .execute()
    );
    expect(dlAudit).toHaveLength(1);
    expect(dlAudit[0]?.status).toBe('allowed');
  });

  it('[Follow-up P2] idempotency-before-hierarchy replay, native file.updated version->metaVersion projection, and shared createFolder sync_changes', async () => {
    const syncObjectStore = createFsSyncObjectStore(storeDir);
    const app = createOltpApp({
      db: dbHandle.db,
      syncObjectStore,
      syncContentInspector: {
        inspect: async () => ({ allowed: true }),
      },
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });
    const loginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    expect(loginRes.status).toBe(200);
    const adminCookie = `files_session_local=${encodeURIComponent(extractCookie(loginRes, 'files_session_local')!)}`;

    // [4990668616] POST /api/folders idempotent replay returns 200 without duplicate sync_changes
    const createKey = `p2-create-${suffix}`;
    const create1 = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        'Idempotency-Key': createKey,
      },
      body: JSON.stringify({ parentId: null, name: `P2RootA-${suffix}` }),
    });
    expect(create1.status).toBe(201);
    const folderA = ((await create1.json()) as { folder: { id: string; name: string } }).folder;

    const create2 = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        'Idempotency-Key': createKey,
      },
      body: JSON.stringify({ parentId: null, name: `P2RootA-${suffix}` }),
    });
    expect(create2.status).toBe(200);
    const folderAReplay = ((await create2.json()) as { folder: { id: string } }).folder;
    expect(folderAReplay.id).toBe(folderA.id);

    const createConflict = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        'Idempotency-Key': createKey,
      },
      body: JSON.stringify({ parentId: null, name: `P2RootConflict-${suffix}` }),
    });
    expect(createConflict.status).toBe(409);
    expect(((await createConflict.json()) as { code?: string }).code).toBe('IDEMPOTENCY_CONFLICT');

    const createdSyncRows = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('sync_changes')
        .select(['seq', 'action'])
        .where('tenant_id', '=', tenantId)
        .where('entity_type', '=', 'folder')
        .where('entity_id', '=', folderA.id)
        .where('action', '=', 'folder.created')
        .execute()
    );
    expect(createdSyncRows).toHaveLength(1);

    // [4990668616] POST /api/folders/:id/move idempotent replay returns 200 without duplicate folder.moved
    const dstRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: null, name: `P2Dst-${suffix}` }),
    });
    expect(dstRes.status).toBe(201);
    const dstFolder = ((await dstRes.json()) as { folder: { id: string } }).folder;

    const moveKey = `p2-move-${suffix}`;
    const move1 = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(folderA.id)}/move`,
      {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'application/json',
          'Idempotency-Key': moveKey,
        },
        body: JSON.stringify({ targetParentId: dstFolder.id, expectedVersion: 1 }),
      }
    );
    expect(move1.status).toBe(200);
    const moved1 = ((await move1.json()) as { folder: { id: string; parent_id: string | null } })
      .folder;
    expect(moved1.id).toBe(folderA.id);
    expect(moved1.parent_id).toBe(dstFolder.id);

    const move2 = await app.request(
      `${API_ORIGIN}/api/folders/${encodeURIComponent(folderA.id)}/move`,
      {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'application/json',
          'Idempotency-Key': moveKey,
        },
        body: JSON.stringify({ targetParentId: dstFolder.id, expectedVersion: 1 }),
      }
    );
    expect(move2.status).toBe(200);
    const moved2 = ((await move2.json()) as { folder: { id: string; parent_id: string | null } })
      .folder;
    expect(moved2.id).toBe(folderA.id);
    expect(moved2.parent_id).toBe(dstFolder.id);

    const movedSyncRows = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('sync_changes')
        .select(['seq', 'action'])
        .where('tenant_id', '=', tenantId)
        .where('entity_type', '=', 'folder')
        .where('entity_id', '=', folderA.id)
        .where('action', '=', 'folder.moved')
        .execute()
    );
    expect(movedSyncRows).toHaveLength(1);

    // [4990668623] Shared createFolder() emits folder.created sync_changes for non-BFF callers
    const bootBeforeShared = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: adminCookie },
    });
    expect(bootBeforeShared.status).toBe(200);
    const bootBeforeSharedBody = (await bootBeforeShared.json()) as {
      currentSeq: number;
      authzEpoch: string;
    };
    const sinceSeq = bootBeforeSharedBody.currentSeq;
    const authzEpochParam = encodeURIComponent(bootBeforeSharedBody.authzEpoch);

    const sharedCreated = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      createFolder(tx, {
        tenantId,
        actorId: adminId,
        actorEmail: 'admin@example.test',
        parentId: parentFolderId,
        name: `P2SharedSub-${suffix}`,
        idempotencyKey: `p2-shared-${suffix}`,
      })
    );

    // [4990668619] Native file.updated event with payload_json.version projects into payload.metaVersion
    const nativeFileId = `p2-native-file-${suffix}`;
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('files')
        .values({
          id: nativeFileId,
          tenant_id: tenantId,
          folder_id: parentFolderId,
          name: `p2-native-${suffix}.txt`,
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '4',
          upload_state: 'active',
          classification: 'internal',
          version: '7',
          created_by: adminId,
          updated_by: adminId,
        })
        .execute();
      await tx
        .insertInto('sync_changes')
        .values({
          tenant_id: tenantId,
          entity_type: 'file',
          entity_id: nativeFileId,
          folder_id: parentFolderId,
          action: 'file.updated',
          payload_json: {
            classification: 'internal',
            version: 7,
          },
        })
        .execute();
    });

    const deltaRes = await app.request(
      `${API_ORIGIN}/api/sync/delta?sinceSeq=${sinceSeq}&authzEpoch=${authzEpochParam}&limit=200`,
      { headers: { Cookie: adminCookie } }
    );
    expect(deltaRes.status).toBe(200);
    const deltaChanges = ((await deltaRes.json()) as {
      changes: Array<{
        entityType: string;
        entityId: string;
        folderId: string | null;
        action: string;
        payload: Record<string, unknown>;
      }>;
    }).changes;

    const sharedFolderEvent = deltaChanges.find(
      (ch) => ch.entityType === 'folder' && ch.entityId === sharedCreated.folderId
    );
    expect(sharedFolderEvent).toBeDefined();
    expect(sharedFolderEvent?.action).toBe('folder.create');
    expect(sharedFolderEvent?.folderId).toBe(parentFolderId);

    const nativeFileEvent = deltaChanges.find(
      (ch) => ch.entityType === 'file' && ch.entityId === nativeFileId
    );
    expect(nativeFileEvent).toBeDefined();
    expect(nativeFileEvent?.action).toBe('file.update');
    expect(nativeFileEvent?.payload.metaVersion).toBe(7);
  });

  it('[Phase 5 1c-1] Web BFF TimelineKit routes, OBS-01 file activity projection, VIEW_CHANGED downgrade, and Permissions guardrails', async () => {
    const syncObjectStore = createFsSyncObjectStore(storeDir);
    const app = createOltpApp({
      db: dbHandle.db,
      syncObjectStore,
      syncContentInspector: {
        inspect: async () => ({ allowed: true }),
      },
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });

    const loginAs = async (userId: string): Promise<string> => {
      const loginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(loginRes.status).toBe(200);
      return `files_session_local=${encodeURIComponent(extractCookie(loginRes, 'files_session_local')!)}`;
    };

    const adminCookie = await loginAs(adminId);
    const memberCookie = await loginAs(memberId);

    // Create isolated folder owned by admin
    const folderRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: null, name: `TL1c1-${suffix}`, classification: 'internal' }),
    });
    expect(folderRes.status).toBe(201);
    const folderId = ((await folderRes.json()) as { folder: { id: string } }).folder.id;

    // Upload a file via Web BFF (should emit OBS-01 file.uploaded activity)
    const fileName = `tl1c1-${suffix}.txt`;
    const fileBytes = Buffer.from('timelinekit-oltp-payload', 'utf8');
    const initRes = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        folderId,
        fileName,
        mimeType: 'text/plain',
        sizeBytes: fileBytes.byteLength,
      }),
    });
    expect(initRes.status).toBe(200);
    const initBody = (await initRes.json()) as {
      fileId: string;
      versionId: string;
      uploadUrl: string;
    };

    const putRes = await app.request(`${API_ORIGIN}${initBody.uploadUrl}`, {
      method: 'PUT',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
      body: fileBytes,
    });
    expect(putRes.status).toBe(200);

    const completeRes = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ fileId: initBody.fileId, versionId: initBody.versionId }),
    });
    expect(completeRes.status).toBe(201);
    const fileId = ((await completeRes.json()) as { file: { id: string } }).file.id;

    // Rename file (should emit OBS-01 file.renamed activity)
    const renamedName = `tl1c1-renamed-${suffix}.txt`;
    const renameRes = await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(fileId)}`, {
      method: 'PATCH',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: renamedName, expectedVersion: 1 }),
    });
    expect(renameRes.status).toBe(200);

    // OBS-01: projected activity includes upload + rename and does NOT expose raw audit_logs fields
    const activityRes = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline?limit=10&eventType=file.uploaded&eventType=file.renamed`,
      { headers: { Cookie: adminCookie } }
    );
    expect(activityRes.status).toBe(200);
    const activityText = await activityRes.text();
    const activityPage = JSON.parse(activityText) as {
      entries: Array<{ eventType: string; summary: string; actor: { label: string } }>;
    };
    expect(activityPage.entries.map((e) => e.eventType)).toEqual(
      expect.arrayContaining(['file.uploaded', 'file.renamed'])
    );
    expect(activityPage.entries.some((e) => e.summary.includes(fileName))).toBe(true);
    expect(activityPage.entries.some((e) => e.summary.includes(renamedName))).toBe(true);
    expect(activityPage.entries[0]?.actor.label).toBe('BFF Admin');
    expect(activityText).not.toContain('actor_ip');
    expect(activityText).not.toContain('admin@bff.test');

    // CSRF Origin check on comment POST
    const csrfRes = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline/comments`,
      {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          Origin: 'https://evil.example',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          submissionId: `sub-csrf-${suffix}`,
          audience: 'participants',
          body: { format: 'plain', text: 'blocked' },
        }),
      }
    );
    expect(csrfRes.status).toBe(403);

    // Strict unknown-property rejection (422)
    const unknownPropRes = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline/comments`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          submissionId: `sub-unk-${suffix}`,
          audience: 'participants',
          body: { format: 'plain', text: 'ok' },
          unexpected: true,
        }),
      }
    );
    expect(unknownPropRes.status).toBe(422);
    expect(((await unknownPropRes.json()) as { code: string }).code).toBe('UNKNOWN_PROPERTY');

    // Submit public comment + idempotent replay + conflict
    const pubSubId = `sub-pub-${suffix}`;
    const post1 = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline/comments`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          submissionId: pubSubId,
          audience: 'participants',
          body: { format: 'plain', text: '公開コメント本文' },
        }),
      }
    );
    expect(post1.status).toBe(200);
    const receipt1 = (await post1.json()) as {
      status: string;
      receipt: { entryId: string; submissionId: string };
    };
    expect(receipt1.status).toBe('committed');
    const pubEntryId = receipt1.receipt.entryId;

    const postReplay = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline/comments`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          submissionId: pubSubId,
          audience: 'participants',
          body: { format: 'plain', text: '公開コメント本文' },
        }),
      }
    );
    expect(postReplay.status).toBe(200);
    expect(((await postReplay.json()) as { receipt: { entryId: string } }).receipt.entryId).toBe(
      pubEntryId
    );

    const postConflict = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline/comments`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          submissionId: pubSubId,
          audience: 'participants',
          body: { format: 'plain', text: '改変された本文' },
        }),
      }
    );
    expect(postConflict.status).toBe(409);
    expect(((await postConflict.json()) as { code: string }).code).toBe('IDEMPOTENCY_CONFLICT');

    // Submission status endpoint
    const subStatusRes = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline/submissions/${encodeURIComponent(pubSubId)}`,
      { headers: { Cookie: adminCookie } }
    );
    expect(subStatusRes.status).toBe(200);
    expect(((await subStatusRes.json()) as { status: string }).status).toBe('committed');

    // Edit & verify unknown property rejection on PATCH
    const patchUnk = await app.request(`${API_ORIGIN}/api/comments/${encodeURIComponent(pubEntryId)}`, {
      method: 'PATCH',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ body: 'x', extra: 1 }),
    });
    expect(patchUnk.status).toBe(422);

    const patchOk = await app.request(`${API_ORIGIN}/api/comments/${encodeURIComponent(pubEntryId)}`, {
      method: 'PATCH',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ body: '更新後の公開コメント', expectedVersion: 1 }),
    });
    expect(patchOk.status).toBe(200);
    expect(((await patchOk.json()) as { ok: boolean }).ok).toBe(true);

    // Permissions guardrails: uploader role on file rejected (400 INVALID_ROLE), member without access rejected (403)
    const badFileRole = await app.request(`${API_ORIGIN}/api/permissions`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        'Idempotency-Key': crypto.randomUUID(),
      },
      body: JSON.stringify({
        targetType: 'file',
        targetId: fileId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'uploader',
      }),
    });
    expect(badFileRole.status).toBe(400);
    expect(((await badFileRole.json()) as { code: string }).code).toBe('INVALID_ROLE');

    const memberForbiddenGrant = await app.request(`${API_ORIGIN}/api/permissions`, {
      method: 'POST',
      headers: { Cookie: memberCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetType: 'folder',
        targetId: folderId,
        granteeType: 'user',
        granteeId: uploaderId,
        role: 'viewer',
      }),
    });
    expect([403, 404]).toContain(memberForbiddenGrant.status);

    // Last-owner lockout protection (409)
    const listAdminPerms = await app.request(
      `${API_ORIGIN}/api/permissions?targetType=folder&targetId=${encodeURIComponent(folderId)}`,
      { headers: { Cookie: adminCookie } }
    );
    expect(listAdminPerms.status).toBe(200);
    const listAdminBody = (await listAdminPerms.json()) as {
      advancedRolesEnabled: boolean;
      canManage: boolean;
      canInvite: boolean;
      grantableRoles: string[];
      permissions: Array<{ id: string; granteeId: string; role: string; inherited: boolean }>;
    };
    expect(listAdminBody.advancedRolesEnabled).toBe(false);
    expect(listAdminBody.canManage).toBe(true);
    expect(listAdminBody.canInvite).toBe(true);
    expect(listAdminBody.grantableRoles).toEqual(['owner', 'co_owner', 'editor', 'viewer', 'previewer']);
    const adminPermId = listAdminBody.permissions.find(
      (p) => p.granteeId === adminId && p.role === 'owner'
    )!.id;

    // Advanced folder role rejected when tenant_policies.advanced_roles_enabled = false
    const advDisabledRes = await app.request(`${API_ORIGIN}/api/permissions`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
      body: JSON.stringify({
        targetType: 'folder',
        targetId: folderId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'uploader',
      }),
    });
    expect(advDisabledRes.status).toBe(403);
    expect(((await advDisabledRes.json()) as { code: string }).code).toBe('ADVANCED_ROLES_DISABLED');

    const lastOwnerDel = await app.request(
      `${API_ORIGIN}/api/permissions/${encodeURIComponent(adminPermId)}?expectedVersion=1`,
      {
        method: 'DELETE',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Idempotency-Key': crypto.randomUUID() },
      }
    );
    expect(lastOwnerDel.status).toBe(409);
    expect(((await lastOwnerDel.json()) as { code: string }).code).toBe('LAST_OWNER_LOCKOUT');

    // Grant member co_owner, post internal note, paginate limit=1, downgrade -> viewer => 409 VIEW_CHANGED
    const grantRes = await app.request(`${API_ORIGIN}/api/permissions`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
      body: JSON.stringify({
        targetType: 'folder',
        targetId: folderId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'co_owner',
      }),
    });
    expect(grantRes.status).toBe(201);
    const memberPermId = ((await grantRes.json()) as { id: string }).id;

    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      const audits = await tx
        .selectFrom('audit_logs')
        .select(['operation_id', 'actor_id', 'target_type', 'target_id', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantId)
        .where('target_id', '=', folderId)
        .where('action', '=', 'permission.granted')
        .execute();
      expect(audits).toHaveLength(1);
      const audit = audits[0]!;
      expect(audit.actor_id).toBe(adminId);
      expect(audit.target_type).toBe('folder');
      expect(audit.status).toBe('allowed');
      expect(audit.operation_id).toBeTruthy();
      expect(audit.metadata_json).toMatchObject({
        permissionId: memberPermId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'co_owner',
      });
      const outbox = await tx
        .selectFrom('outbox_events')
        .select(['event_type', 'payload_json'])
        .where('tenant_id', '=', tenantId)
        .where('operation_id', '=', audit.operation_id!)
        .where('sink', '=', 'retraced')
        .execute();
      expect(outbox).toHaveLength(1);
      expect(outbox[0]!.event_type).toBe('permission.granted');
      expect(outbox[0]!.payload_json).toMatchObject({
        operationId: audit.operation_id,
        action: 'permission.granted',
        status: 'allowed',
        actorId: adminId,
        targetType: 'folder',
        targetId: folderId,
        permissionId: memberPermId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'co_owner',
        previousRole: null,
      });
    });

    const internalRes = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline/comments`,
      {
        method: 'POST',
        headers: { Cookie: memberCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          submissionId: `sub-int-${suffix}`,
          audience: 'internal',
          body: { format: 'plain', text: '極秘内部メモ' },
        }),
      }
    );
    expect(internalRes.status).toBe(200);

    const page1Res = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline?limit=1&eventType=comment.created`,
      { headers: { Cookie: memberCookie } }
    );
    expect(page1Res.status).toBe(200);
    const page1 = (await page1Res.json()) as {
      entries: Array<{ audience: string; content?: { body?: { text?: string } } }>;
      nextCursor: string | null;
    };
    expect(page1.entries[0]?.audience).toBe('internal');
    expect(page1.nextCursor).toBeTruthy();

    // Downgrade member co_owner -> viewer via UPSERT
    const downgradeRes = await app.request(`${API_ORIGIN}/api/permissions`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
      body: JSON.stringify({
        targetType: 'folder',
        targetId: folderId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'viewer',
        expectedPermissionId: memberPermId,
        expectedVersion: 1,
      }),
    });
    expect(downgradeRes.status).toBe(200);
    expect(((await downgradeRes.json()) as { id: string }).id).toBe(memberPermId);

    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      const audits = await tx
        .selectFrom('audit_logs')
        .select(['operation_id', 'actor_id', 'target_type', 'target_id', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantId)
        .where('target_id', '=', folderId)
        .where('action', '=', 'permission.updated')
        .execute();
      expect(audits).toHaveLength(1);
      const audit = audits[0]!;
      expect(audit.actor_id).toBe(adminId);
      expect(audit.target_type).toBe('folder');
      expect(audit.status).toBe('allowed');
      expect(audit.operation_id).toBeTruthy();
      expect(audit.metadata_json).toMatchObject({
        permissionId: memberPermId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'viewer',
        previousRole: 'co_owner',
      });
      const outbox = await tx
        .selectFrom('outbox_events')
        .select(['event_type', 'payload_json'])
        .where('tenant_id', '=', tenantId)
        .where('operation_id', '=', audit.operation_id!)
        .where('sink', '=', 'retraced')
        .execute();
      expect(outbox).toHaveLength(1);
      expect(outbox[0]!.event_type).toBe('permission.updated');
      expect(outbox[0]!.payload_json).toMatchObject({
        operationId: audit.operation_id,
        action: 'permission.updated',
        status: 'allowed',
        actorId: adminId,
        targetType: 'folder',
        targetId: folderId,
        permissionId: memberPermId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'viewer',
        previousRole: 'co_owner',
      });
    });

    const staleCursorRes = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline?limit=1&eventType=comment.created&cursor=${encodeURIComponent(page1.nextCursor!)}`,
      { headers: { Cookie: memberCookie } }
    );
    expect(staleCursorRes.status).toBe(409);
    expect(((await staleCursorRes.json()) as { code: string }).code).toBe('VIEW_CHANGED');

    const viewerReloadRes = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline?limit=10&eventType=comment.created`,
      { headers: { Cookie: memberCookie } }
    );
    expect(viewerReloadRes.status).toBe(200);
    const viewerReloadText = await viewerReloadRes.text();
    expect(viewerReloadText).not.toContain('極秘内部メモ');
    expect(viewerReloadText).toContain('更新後の公開コメント');

    // Viewer can list file permissions read-only (permission.view) and sees inherited folder grants
    const viewerFilePermsRes = await app.request(
      `${API_ORIGIN}/api/permissions?targetType=file&targetId=${encodeURIComponent(fileId)}`,
      { headers: { Cookie: memberCookie } }
    );
    expect(viewerFilePermsRes.status).toBe(200);
    const viewerFilePerms = (await viewerFilePermsRes.json()) as {
      canManage: boolean;
      canInvite: boolean;
      grantableRoles: string[];
      permissions: Array<{ granteeId: string; role: string; inherited: boolean; sourceName: string | null }>;
    };
    expect(viewerFilePerms.canManage).toBe(false);
    expect(viewerFilePerms.canInvite).toBe(false);
    expect(viewerFilePerms.grantableRoles).toEqual([]);
    const inheritedMember = viewerFilePerms.permissions.find(
      (p) => p.granteeId === memberId && p.role === 'viewer'
    );
    expect(inheritedMember?.inherited).toBe(true);
    expect(inheritedMember?.sourceName).toBe(`TL1c1-${suffix}`);

    // Principal search works for members within tenant and rejects invalid kind (400)
    const principalSearchRes = await app.request(
      `${API_ORIGIN}/api/principals/search?q=BFF%20Member&kind=member`,
      { headers: { Cookie: adminCookie } }
    );
    expect(principalSearchRes.status).toBe(200);
    const principalSearchBody = (await principalSearchRes.json()) as {
      principals: Array<{ type: string; id: string; displayName: string }>;
    };
    expect(principalSearchBody.principals.some((p) => p.type === 'user' && p.id === memberId)).toBe(
      true
    );

    const badKindRes = await app.request(
      `${API_ORIGIN}/api/principals/search?q=x&kind=invalid`,
      { headers: { Cookie: adminCookie } }
    );
    expect(badKindRes.status).toBe(400);

    // Revoke permission => 403/404 on timeline read and comment submit
    const revokeRes = await app.request(
      `${API_ORIGIN}/api/permissions/${encodeURIComponent(memberPermId)}?expectedVersion=2`,
      {
        method: 'DELETE',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Idempotency-Key': crypto.randomUUID() },
      }
    );
    expect(revokeRes.status).toBe(200);

    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      const audits = await tx
        .selectFrom('audit_logs')
        .select(['operation_id', 'actor_id', 'target_type', 'target_id', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantId)
        .where('target_id', '=', folderId)
        .where('action', '=', 'permission.revoked')
        .execute();
      expect(audits).toHaveLength(1);
      const audit = audits[0]!;
      expect(audit.actor_id).toBe(adminId);
      expect(audit.target_type).toBe('folder');
      expect(audit.status).toBe('allowed');
      expect(audit.operation_id).toBeTruthy();
      expect(audit.metadata_json).toMatchObject({
        permissionId: memberPermId,
        granteeType: 'user',
        granteeId: memberId,
        revokedRole: 'viewer',
      });
      const outbox = await tx
        .selectFrom('outbox_events')
        .select(['event_type', 'payload_json'])
        .where('tenant_id', '=', tenantId)
        .where('operation_id', '=', audit.operation_id!)
        .where('sink', '=', 'retraced')
        .execute();
      expect(outbox).toHaveLength(1);
      expect(outbox[0]!.event_type).toBe('permission.revoked');
      expect(outbox[0]!.payload_json).toMatchObject({
        operationId: audit.operation_id,
        action: 'permission.revoked',
        status: 'allowed',
        actorId: adminId,
        targetType: 'folder',
        targetId: folderId,
        permissionId: memberPermId,
        granteeType: 'user',
        granteeId: memberId,
        revokedRole: 'viewer',
      });
    });

    const afterRevokeRead = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline?limit=10`,
      { headers: { Cookie: memberCookie } }
    );
    expect([403, 404]).toContain(afterRevokeRead.status);

    const afterRevokePost = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline/comments`,
      {
        method: 'POST',
        headers: { Cookie: memberCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          submissionId: `sub-after-${suffix}`,
          audience: 'participants',
          body: { format: 'plain', text: 'should fail' },
        }),
      }
    );
    expect([403, 404]).toContain(afterRevokePost.status);

    // Delete comment via BFF
    const delCommentRes = await app.request(
      `${API_ORIGIN}/api/comments/${encodeURIComponent(pubEntryId)}?expectedVersion=2`,
      {
        method: 'DELETE',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN },
      }
    );
    expect(delCommentRes.status).toBe(200);
    expect(((await delCommentRes.json()) as { ok: boolean }).ok).toBe(true);
  });

  it('[Phase 5 1c-2] Web BFF Nobita Notes lifecycle, FS attachments, conflict handling, watermark, and sync_changes', async () => {
    const syncObjectStore = createFsSyncObjectStore(storeDir);
    const noteAttachmentStore = createFsNoteAttachmentStore(path.join(storeDir, 'note-att-test'));
    const app = createOltpApp({
      db: dbHandle.db,
      syncObjectStore,
      noteAttachmentStore,
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });

    const loginAs = async (userId: string): Promise<string> => {
      const loginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(loginRes.status).toBe(200);
      return `files_session_local=${encodeURIComponent(extractCookie(loginRes, 'files_session_local')!)}`;
    };

    const adminCookie = await loginAs(adminId);
    const memberCookie = await loginAs(memberId);

    const folderRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: null, name: `NB1c2-${suffix}`, classification: 'confidential' }),
    });
    expect(folderRes.status).toBe(201);
    const folderId = ((await folderRes.json()) as { folder: { id: string } }).folder.id;

    // Grant viewer to member
    const grantRes = await app.request(`${API_ORIGIN}/api/permissions`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
      body: JSON.stringify({
        targetType: 'folder',
        targetId: folderId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'viewer',
      }),
    });
    expect(grantRes.status).toBe(201);

    // CSRF Origin check on note creation
    const csrfRes = await app.request(`${API_ORIGIN}/api/notes`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: 'https://evil.example',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ folderId, name: `csrf-${suffix}` }),
    });
    expect(csrfRes.status).toBe(403);

    // Create note (201) + idempotent replay (200)
    const idemKey = `nb-create-${suffix}`;
    const createRes = await app.request(`${API_ORIGIN}/api/notes`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        'Idempotency-Key': idemKey,
      },
      body: JSON.stringify({ folderId, name: `設計メモ-${suffix}` }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      file: { id: string; mime_type: string; extension: string; current_version_num: number; meta_version: number };
      note: { doc: { id: string; version: number; title: string; blocks: unknown[] }; currentVersionNum: number; rawBytesPreserved: boolean };
      requireWatermark: boolean;
    };
    expect(created.file.mime_type).toBe('application/vnd.files.nobita+json');
    expect(created.file.extension).toBe('nobita.json');
    expect(created.file.current_version_num).toBe(1);
    expect(created.note.rawBytesPreserved).toBe(false);
    expect(created.requireWatermark).toBe(true);
    const fileId = created.file.id;

    const replayRes = await app.request(`${API_ORIGIN}/api/notes`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        'Idempotency-Key': idemKey,
      },
      body: JSON.stringify({ folderId, name: `設計メモ-${suffix}` }),
    });
    expect(replayRes.status).toBe(200);
    expect(((await replayRes.json()) as { file: { id: string } }).file.id).toBe(fileId);

    // sync_changes emitted for file.synced on creation
    const syncCreateRows = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('sync_changes')
        .select(['action', 'folder_id'])
        .where('tenant_id', '=', tenantId)
        .where('entity_type', '=', 'file')
        .where('entity_id', '=', fileId)
        .execute()
    );
    expect(syncCreateRows.some((r) => r.action === 'file.synced' && r.folder_id === folderId)).toBe(
      true
    );

    // Activity projection uses displayName rather than email
    const timelineRes = await app.request(
      `${API_ORIGIN}/api/items/file/${encodeURIComponent(fileId)}/timeline?limit=10`,
      { headers: { Cookie: adminCookie } }
    );
    expect(timelineRes.status).toBe(200);
    const timelineText = await timelineRes.text();
    expect(timelineText).toContain('BFF Admin');
    expect(timelineText).not.toContain('admin@bff.test');

    // Viewer gets readonly snapshot + watermark; PUT denied (403)
    const viewerGet = await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}`, {
      headers: { Cookie: memberCookie },
    });
    expect(viewerGet.status).toBe(200);
    const viewerSnap = (await viewerGet.json()) as {
      permissions: { canEdit: boolean };
      requireWatermark: boolean;
    };
    expect(viewerSnap.permissions.canEdit).toBe(false);
    expect(viewerSnap.requireWatermark).toBe(true);

    const viewerPut = await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}`, {
      method: 'PUT',
      headers: { Cookie: memberCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ expectedVersion: 1, doc: created.note.doc }),
    });
    expect(viewerPut.status).toBe(403);

    // Unsafe external image URL rejected (422)
    const unsafeDoc = {
      ...created.note.doc,
      blocks: [
        {
          id: 'blk-unsafe',
          type: 'image',
          props: { src: 'https://evil.example.com/xss.png', alt: 'bad' },
        },
      ],
    };
    const unsafePut = await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}`, {
      method: 'PUT',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ expectedVersion: 1, doc: unsafeDoc }),
    });
    expect([400, 422]).toContain(unsafePut.status);

    // Save v2, then stale expectedVersion=1 returns 409 VERSION_CONFLICT
    const v2Doc = { ...created.note.doc, title: `UpdatedTitle-${suffix}` };
    const saveV2 = await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}`, {
      method: 'PUT',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ expectedVersion: 1, doc: v2Doc }),
    });
    expect(saveV2.status).toBe(200);
    expect(((await saveV2.json()) as { note: { currentVersionNum: number } }).note.currentVersionNum).toBe(
      2
    );

    const conflictPut = await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}`, {
      method: 'PUT',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ expectedVersion: 1, doc: created.note.doc }),
    });
    expect(conflictPut.status).toBe(409);
    const conflictBody = (await conflictPut.json()) as {
      code: string;
      currentVersionNum: number;
      currentDoc: Record<string, unknown>;
    };
    expect(conflictBody.code).toBe('VERSION_CONFLICT');
    expect(conflictBody.currentVersionNum).toBe(2);
    expect(conflictBody.currentDoc).toBeTruthy();

    // Versions list & restore v1 -> v3
    const versionsRes = await app.request(
      `${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}/versions`,
      { headers: { Cookie: adminCookie } }
    );
    expect(versionsRes.status).toBe(200);
    const versionsBody = (await versionsRes.json()) as {
      versions: Array<{ versionNum: number }>;
    };
    expect(versionsBody.versions.map((v) => v.versionNum)).toEqual([2, 1]);

    const restoreRes = await app.request(
      `${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}/versions/1/restore`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ expectedVersion: 2 }),
      }
    );
    expect(restoreRes.status).toBe(200);
    expect(
      ((await restoreRes.json()) as { note: { currentVersionNum: number } }).note.currentVersionNum
    ).toBe(3);

    // Regression (Codex 4995612568): renaming a note bumps files.version without bumping
    // note_documents.current_version_num; subsequent save must emit files.version as metaVersion.
    const renamedNoteName = `設計メモ改-${suffix}.nobita.json`;
    const renameNoteRes = await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(fileId)}`, {
      method: 'PATCH',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: renamedNoteName, expectedVersion: 3 }),
    });
    expect(renameNoteRes.status).toBe(200);
    expect(((await renameNoteRes.json()) as { file: { meta_version: number } }).file.meta_version).toBe(
      4
    );

    const saveAfterRename = await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}`, {
      method: 'PUT',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ expectedVersion: 3, doc: { ...v2Doc, title: `PostRename-${suffix}` } }),
    });
    expect(saveAfterRename.status).toBe(200);
    const afterRenameBody = (await saveAfterRename.json()) as {
      file: { meta_version: number };
      note: { currentVersionNum: number };
    };
    expect(afterRenameBody.note.currentVersionNum).toBe(4);
    expect(afterRenameBody.file.meta_version).toBe(5);

    const latestNoteSync = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('sync_changes')
        .select(['seq', 'action', 'payload_json'])
        .where('tenant_id', '=', tenantId)
        .where('entity_type', '=', 'file')
        .where('entity_id', '=', fileId)
        .where('action', '=', 'file.version_finalized')
        .orderBy('seq', 'desc')
        .limit(1)
        .executeTakeFirstOrThrow()
    );
    const latestPayload = latestNoteSync.payload_json as {
      currentVersionNum?: number;
      metaVersion?: number;
      sizeBytes?: number;
      mimeType?: string;
    };
    expect(latestPayload.currentVersionNum).toBe(4);
    expect(latestPayload.metaVersion).toBe(5);
    expect(typeof latestPayload.sizeBytes).toBe('number');
    expect(latestPayload.mimeType).toBe('application/vnd.files.nobita+json');

    // Verify GET /api/sync/delta projects the content-version event cleanly for Web clients
    const bootForNoteRes = await app.request(`${API_ORIGIN}/api/sync/bootstrap`, {
      headers: { Cookie: adminCookie },
    });
    expect(bootForNoteRes.status).toBe(200);
    const noteAuthzEpoch = encodeURIComponent(
      ((await bootForNoteRes.json()) as { authzEpoch: string }).authzEpoch
    );
    const sinceBeforeLatest = Math.max(0, Number(latestNoteSync.seq) - 1);
    const deltaRes = await app.request(
      `${API_ORIGIN}/api/sync/delta?sinceSeq=${sinceBeforeLatest}&authzEpoch=${noteAuthzEpoch}&limit=20`,
      { headers: { Cookie: adminCookie } }
    );
    expect(deltaRes.status).toBe(200);
    const deltaChanges = (
      (await deltaRes.json()) as {
        changes: Array<{ entityId: string; action: string; payload: Record<string, unknown> }>;
      }
    ).changes;
    const projectedSave = deltaChanges.find(
      (ch) => ch.entityId === fileId && ch.action === 'file.version_finalized'
    );
    expect(projectedSave).toBeDefined();
    expect(projectedSave?.payload.currentVersionNum).toBe(4);
    expect(projectedSave?.payload.metaVersion).toBe(5);
    expect(projectedSave?.payload.mimeType).toBe('application/vnd.files.nobita+json');
    expect(typeof projectedSave?.payload.sizeBytes).toBe('number');

    // Attachment upload: spoofed magic bytes rejected (415)
    const spoofedRes = await app.request(
      `${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}/attachments`,
      {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'image/png',
          'X-File-Name': 'fake.png',
        },
        body: Buffer.from('<script>alert(1)</script>', 'utf8'),
      }
    );
    expect(spoofedRes.status).toBe(415);

    // Attachment upload: valid PNG (raw binary) & GET security headers
    const pngBytes = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
      'base64'
    );
    const rawUpload = await app.request(
      `${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}/attachments`,
      {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'image/png',
          'X-File-Name': 'diagram.png',
          'Idempotency-Key': `att-${crypto.randomUUID()}`,
        },
        body: pngBytes,
      }
    );
    expect(rawUpload.status).toBe(201);
    const attMeta = (await rawUpload.json()) as {
      id: string;
      attachmentId: string;
      url: string;
      mimeType: string;
    };
    expect(attMeta.attachmentId).toBe(attMeta.id);
    expect(attMeta.url).toBe(`/api/notes/${encodeURIComponent(fileId)}/attachments/${attMeta.id}`);
    expect(attMeta.mimeType).toBe('image/png');

    // Multipart upload also supported
    const form = new FormData();
    form.append('file', new File([pngBytes], 'multi.png', { type: 'image/png' }));
    const multiUpload = await app.request(
      `${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}/attachments`,
      {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          Origin: APP_ORIGIN,
          'Idempotency-Key': `att-${crypto.randomUUID()}`,
        },
        body: form,
      }
    );
    expect(multiUpload.status).toBe(201);

    // Viewer can read attachment with strict headers; uploader (no access) denied
    const attGet = await app.request(`${API_ORIGIN}${attMeta.url}`, {
      headers: { Cookie: memberCookie },
    });
    expect(attGet.status).toBe(200);
    expect(attGet.headers.get('content-type')).toBe('image/png');
    expect(attGet.headers.get('x-content-type-options')).toBe('nosniff');
    expect(attGet.headers.get('content-security-policy')).toBe("default-src 'none'; sandbox");
    expect(attGet.headers.get('cache-control')).toBe('private, no-store');

    const uploaderCookie = await loginAs(uploaderId);
    const unauthAttGet = await app.request(`${API_ORIGIN}${attMeta.url}`, {
      headers: { Cookie: uploaderCookie },
    });
    expect([403, 404]).toContain(unauthAttGet.status);

    // Member (viewer only) DELETE note -> 403 + recordWebNoteDenial audit_logs row
    const memberDelNoteRes = await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}`, {
      method: 'DELETE',
      headers: { Cookie: memberCookie, Origin: APP_ORIGIN },
    });
    expect(memberDelNoteRes.status).toBe(403);
    const noteDeniedAudits = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'target_id'])
        .where('tenant_id', '=', tenantId)
        .where('action', '=', 'note.delete.denied')
        .where('target_id', '=', fileId)
        .execute()
    );
    expect(noteDeniedAudits).toHaveLength(1);
    expect(noteDeniedAudits[0]?.status).toBe('blocked');

    // Soft delete note + verify 404 afterwards + sync_changes file.deleted
    const delNoteCur = (await (
      await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}`, {
        headers: { Cookie: adminCookie },
      })
    ).json()) as { note: { currentVersionNum: number } };
    const delRes = await app.request(
      `${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}?expectedVersion=${delNoteCur.note.currentVersionNum}`,
      {
        method: 'DELETE',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN },
      }
    );
    expect(delRes.status).toBe(200);
    expect(((await delRes.json()) as { ok: boolean }).ok).toBe(true);

    const afterDelGet = await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(fileId)}`, {
      headers: { Cookie: adminCookie },
    });
    expect(afterDelGet.status).toBe(404);

    const syncAllRows = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('sync_changes')
        .select('action')
        .where('tenant_id', '=', tenantId)
        .where('entity_type', '=', 'file')
        .where('entity_id', '=', fileId)
        .execute()
    );
    expect(syncAllRows.map((r) => r.action)).toEqual(
      expect.arrayContaining(['file.synced', 'file.version_finalized', 'file.deleted'])
    );
  });

  it('[Phase 5 1c-3] Web BFF Draflow governance routes enforce authz, CSRF, display_name projection, approval commit/return/cancel, and AC-37 host re-authorization', async () => {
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

    const loginAs = async (userId: string): Promise<string> => {
      const loginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(loginRes.status).toBe(200);
      return `files_session_local=${encodeURIComponent(extractCookie(loginRes, 'files_session_local')!)}`;
    };

    const adminCookie = await loginAs(adminId);
    const memberCookie = await loginAs(memberId);

    // 1. CSRF Origin mismatch & member denied on rule publish/list
    const ruleId = `bff-gov-rule-${suffix}`;
    const workflowId = `bff-gov-wf-${suffix}`;
    const rulePayload = {
      schema: RULE_SCHEMA,
      schemaVersion: 1,
      id: ruleId,
      revision: 1,
      semanticsVersion: SEMANTICS_STRICT_1,
      title: `BFF Share Rule ${suffix}`,
      inputSchema: {
        id: 'gov-input',
        revision: 1,
        fields: {
          classification: { type: 'string', required: true, nullable: false },
          dlpMatchCount: { type: 'number', required: false, nullable: true, integer: true },
        },
      },
      when: {
        any: [
          { field: 'classification', op: 'eq', value: 'confidential' },
          { field: 'dlpMatchCount', op: 'gte', value: 1 },
        ],
      },
    };

    const csrfRuleRes = await app.request(`${API_ORIGIN}/api/governance/rules`, {
      method: 'POST',
      headers: {
        Cookie: adminCookie,
        Origin: 'https://evil.example',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ rule: rulePayload }),
    });
    expect(csrfRuleRes.status).toBe(403);

    const memberRuleRes = await app.request(`${API_ORIGIN}/api/governance/rules`, {
      method: 'POST',
      headers: { Cookie: memberCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ rule: rulePayload }),
    });
    expect(memberRuleRes.status).toBe(403);

    const memberRuleListRes = await app.request(`${API_ORIGIN}/api/governance/rules`, {
      headers: { Cookie: memberCookie },
    });
    expect(memberRuleListRes.status).toBe(403);

    // 2. Admin publishes immutable rule (201), duplicate revision (409), lists rules (200)
    const pubRuleRes = await app.request(`${API_ORIGIN}/api/governance/rules`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ rule: rulePayload }),
    });
    expect(pubRuleRes.status).toBe(201);
    expect(pubRuleRes.headers.get('cache-control')).toBe('private, no-store');

    const dupRuleRes = await app.request(`${API_ORIGIN}/api/governance/rules`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ rule: rulePayload }),
    });
    expect(dupRuleRes.status).toBe(409);

    const listRulesRes = await app.request(`${API_ORIGIN}/api/governance/rules?limit=50`, {
      headers: { Cookie: adminCookie },
    });
    expect(listRulesRes.status).toBe(200);
    const rulesJson = (await listRulesRes.json()) as {
      rules: Array<{ ruleId: string; revision: number }>;
    };
    expect(rulesJson.rules.some((r) => r.ruleId === ruleId && r.revision === 1)).toBe(true);

    // 3. Admin publishes pinned workflow & lists workflows
    const wfRes = await app.request(`${API_ORIGIN}/api/governance/workflows`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        definitionId: workflowId,
        revision: 1,
        name: `BFF Share Approval ${suffix}`,
        triggerEvent: 'file.share_requested',
        pinnedRuleId: ruleId,
        pinnedRuleRevision: 1,
        approvalPolicyId: `bff-pol-${suffix}`,
        approvalPolicyRevision: 1,
      }),
    });
    expect(wfRes.status).toBe(201);

    const memberWfListRes = await app.request(`${API_ORIGIN}/api/governance/workflows`, {
      headers: { Cookie: memberCookie },
    });
    expect(memberWfListRes.status).toBe(403);

    const listWfsRes = await app.request(`${API_ORIGIN}/api/governance/workflows?limit=50`, {
      headers: { Cookie: adminCookie },
    });
    expect(listWfsRes.status).toBe(200);
    const wfsJson = (await listWfsRes.json()) as {
      workflows: Array<{ definitionId: string; pinnedRuleId: string; pinnedRuleRevision: number }>;
    };
    expect(
      wfsJson.workflows.some(
        (w) =>
          w.definitionId === workflowId &&
          w.pinnedRuleId === ruleId &&
          w.pinnedRuleRevision === 1
      )
    ).toBe(true);

    // 4. Create isolated confidential root folder & upload target file; grant member editor
    const folderRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        parentId: null,
        name: `Gov1c3-${suffix}`,
        classification: 'confidential',
      }),
    });
    expect(folderRes.status).toBe(201);
    const folderId = ((await folderRes.json()) as { folder: { id: string } }).folder.id;

    const permRes = await app.request(`${API_ORIGIN}/api/permissions`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
      body: JSON.stringify({
        targetType: 'folder',
        targetId: folderId,
        granteeType: 'user',
        granteeId: memberId,
        role: 'editor',
      }),
    });
    expect(permRes.status).toBe(201);
    const memberPermId = ((await permRes.json()) as { id: string }).id;

    const uploadTarget = async (fileName: string): Promise<string> => {
      const bytes = Buffer.from(`secret content for ${fileName}`, 'utf8');
      const initRes = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          folderId,
          fileName,
          mimeType: 'text/plain',
          sizeBytes: bytes.byteLength,
        }),
      });
      expect(initRes.status).toBe(200);
      const init = (await initRes.json()) as {
        fileId: string;
        versionId: string;
        uploadUrl: string;
      };
      const putUrl = init.uploadUrl.startsWith('http')
        ? init.uploadUrl
        : `${API_ORIGIN}${init.uploadUrl}`;
      const putRes = await app.request(putUrl, {
        method: 'PUT',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
        body: bytes,
      });
      expect(putRes.status).toBe(200);
      const completeRes = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ fileId: init.fileId, versionId: init.versionId }),
      });
      expect(completeRes.status).toBe(201);
      return ((await completeRes.json()) as { file: { id: string } }).file.id;
    };

    const fileApproveId = await uploadTarget(`contract-approve-${suffix}.txt`);
    const fileReturnId = await uploadTarget(`contract-return-${suffix}.txt`);
    const fileCancelId = await uploadTarget(`contract-cancel-${suffix}.txt`);
    const fileRevokeId = await uploadTarget(`contract-revoke-${suffix}.txt`);

    const triggerShare = async (fileId: string, idemKey: string) => {
      const res = await app.request(`${API_ORIGIN}/api/governance/events`, {
        method: 'POST',
        headers: {
          Cookie: memberCookie,
          Origin: APP_ORIGIN,
          'Content-Type': 'application/json',
          'Idempotency-Key': idemKey,
        },
        body: JSON.stringify({
          triggerEvent: 'file.share_requested',
          targetFileId: fileId,
          purpose: 'share_allow',
          definitionId: workflowId,
          definitionRevision: 1,
          actionPayload: { scope: 'external_partner', expiresInHours: 48 },
          eventFacts: { classification: 'confidential' },
        }),
      });
      expect(res.status).toBe(201);
      return (await res.json()) as {
        operation: { id: string; status: string };
        approval: { id: string; status: string };
      };
    };

    const opApprove = await triggerShare(fileApproveId, `bff-gov-approve-${suffix}`);
    const opReturn = await triggerShare(fileReturnId, `bff-gov-return-${suffix}`);
    const opCancel = await triggerShare(fileCancelId, `bff-gov-cancel-${suffix}`);
    const opRevoke = await triggerShare(fileRevokeId, `bff-gov-revoke-${suffix}`);

    expect(opApprove.operation.status).toBe('pending_approval');

    // Before approval, file_share_grants MUST be empty
    const grantsBefore = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('file_share_grants')
        .selectAll()
        .where('tenant_id', '=', tenantId)
        .where('file_id', 'in', [fileApproveId, fileReturnId, fileCancelId, fileRevokeId])
        .execute()
    );
    expect(grantsBefore).toHaveLength(0);

    // 5. Member denied from approvals queue; admin sees enriched targetName & display_name (no raw email)
    const memberApprovalsRes = await app.request(`${API_ORIGIN}/api/governance/approvals`, {
      headers: { Cookie: memberCookie },
    });
    expect(memberApprovalsRes.status).toBe(403);

    const adminApprovalsRes = await app.request(
      `${API_ORIGIN}/api/governance/approvals?status=pending&limit=50`,
      { headers: { Cookie: adminCookie } }
    );
    expect(adminApprovalsRes.status).toBe(200);
    expect(adminApprovalsRes.headers.get('cache-control')).toBe('private, no-store');
    const approvalsBody = await adminApprovalsRes.text();
    expect(approvalsBody).not.toContain('member@bff.test');
    const approvalsJson = JSON.parse(approvalsBody) as {
      approvals: Array<{
        id: string;
        operationId: string;
        targetName: string | null;
        requestedByName: string | null;
      }>;
    };
    const approveRow = approvalsJson.approvals.find((a) => a.id === opApprove.approval.id);
    expect(approveRow?.targetName).toBe(`contract-approve-${suffix}.txt`);
    expect(approveRow?.requestedByName).toBe('BFF Member');

    // Operation detail also carries targetName & requestedByName
    const opDetailRes = await app.request(
      `${API_ORIGIN}/api/governance/operations/${encodeURIComponent(opApprove.operation.id)}`,
      { headers: { Cookie: adminCookie } }
    );
    expect(opDetailRes.status).toBe(200);
    const opDetailJson = (await opDetailRes.json()) as {
      operation: { targetName: string | null; requestedByName: string | null };
    };
    expect(opDetailJson.operation.targetName).toBe(`contract-approve-${suffix}.txt`);
    expect(opDetailJson.operation.requestedByName).toBe('BFF Member');

    // 6. Approve -> committed + file_share_grants created
    const approveDecideRes = await app.request(
      `${API_ORIGIN}/api/governance/approvals/${encodeURIComponent(opApprove.approval.id)}/decide`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
      }
    );
    expect(approveDecideRes.status).toBe(200);
    const approveDecideJson = (await approveDecideRes.json()) as {
      operation: { status: string };
      approval: { status: string; receiptDigest: string | null };
    };
    expect(approveDecideJson.operation.status).toBe('committed');
    expect(approveDecideJson.approval.status).toBe('approved');
    expect(approveDecideJson.approval.receiptDigest).toBeTruthy();

    const grantsAfterApprove = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('file_share_grants')
        .selectAll()
        .where('tenant_id', '=', tenantId)
        .where('file_id', '=', fileApproveId)
        .execute()
    );
    expect(grantsAfterApprove).toHaveLength(1);

    // 7. Reject with reason=returned -> rejected & no share grant
    const returnRes = await app.request(
      `${API_ORIGIN}/api/governance/approvals/${encodeURIComponent(opReturn.approval.id)}/decide`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision: 'rejected',
          reason: 'returned',
          expectedTargetVersion: '1',
        }),
      }
    );
    expect(returnRes.status).toBe(200);
    const returnJson = (await returnRes.json()) as {
      operation: { status: string };
      approval: { status: string; decisionReason: string | null };
    };
    expect(returnJson.operation.status).toBe('rejected');
    expect(returnJson.approval.decisionReason).toBe('returned');

    // 8. Requester cancels pending operation -> canceled
    const cancelRes = await app.request(
      `${API_ORIGIN}/api/governance/operations/${encodeURIComponent(opCancel.operation.id)}/cancel`,
      {
        method: 'POST',
        headers: { Cookie: memberCookie, Origin: APP_ORIGIN },
      }
    );
    expect(cancelRes.status).toBe(200);
    const cancelJson = (await cancelRes.json()) as { operation: { status: string } };
    expect(cancelJson.operation.status).toBe('canceled');

    // 9. AC-37 host final re-authorization: revoke member permission before approval -> refused & no grant
    const revokeRes = await app.request(
      `${API_ORIGIN}/api/permissions/${encodeURIComponent(memberPermId)}?expectedVersion=1`,
      {
        method: 'DELETE',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Idempotency-Key': crypto.randomUUID() },
      }
    );
    expect(revokeRes.status).toBe(200);

    const revokedApproveRes = await app.request(
      `${API_ORIGIN}/api/governance/approvals/${encodeURIComponent(opRevoke.approval.id)}/decide`,
      {
        method: 'POST',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
      }
    );
    expect(revokedApproveRes.status).toBe(200);
    const revokedApproveJson = (await revokedApproveRes.json()) as {
      operation: { status: string; failureCode: string | null };
      approval: { status: string; receiptDigest: string | null };
    };
    expect(revokedApproveJson.approval.status).toBe('approved');
    expect(revokedApproveJson.approval.receiptDigest).toBeTruthy();
    expect(revokedApproveJson.operation.status).toBe('refused');
    expect(revokedApproveJson.operation.failureCode).toBeTruthy();

    const grantsAfterRevoke = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx
        .selectFrom('file_share_grants')
        .selectAll()
        .where('tenant_id', '=', tenantId)
        .where('file_id', 'in', [fileReturnId, fileCancelId, fileRevokeId])
        .execute()
    );
    expect(grantsAfterRevoke).toHaveLength(0);
  });

  it('[Phase 5 PR #32] backend hardening regressions: delta authzEpoch reset, short principal search, quarantine guards, and active-only owner count', async () => {
    const syncObjectStore = createFsSyncObjectStore(storeDir);
    const noteAttachmentStore = createFsNoteAttachmentStore(storeDir);
    const app = createOltpApp({
      db: dbHandle.db,
      syncObjectStore,
      noteAttachmentStore,
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        defaultTenantId: tenantId,
        stateCookieKey: 'pr32-hardening-test-key-32-chars!!',
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });

    const loginAs = async (userId: string): Promise<string> => {
      const loginRes = await app.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(loginRes.status).toBe(200);
      return `files_session_local=${encodeURIComponent(extractCookie(loginRes, 'files_session_local')!)}`;
    };
    const adminCookie = await loginAs(adminId);

    // 1. H-9: GET /api/sync/delta with sinceSeq > 0 and missing authzEpoch returns resetRequired: true
    const missingEpochRes = await app.request(`${API_ORIGIN}/api/sync/delta?sinceSeq=1&limit=20`, {
      headers: { Cookie: adminCookie },
    });
    expect(missingEpochRes.status).toBe(200);
    const missingEpochBody = (await missingEpochRes.json()) as {
      resetRequired?: boolean;
      changes: unknown[];
    };
    expect(missingEpochBody.resetRequired).toBe(true);
    expect(missingEpochBody.changes).toEqual([]);

    // 2. GET /api/principals/search?q=a returns empty array (min length 2)
    const shortSearchRes = await app.request(`${API_ORIGIN}/api/principals/search?q=a`, {
      headers: { Cookie: adminCookie },
    });
    expect(shortSearchRes.status).toBe(200);
    expect(await shortSearchRes.json()).toEqual({ principals: [] });

    // 3. H-11: Quarantined file rename/delete and note read return 403 FILE_QUARANTINED
    const qFolderRes = await app.request(`${API_ORIGIN}/api/folders`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: null, name: `QHardening-${suffix}` }),
    });
    expect(qFolderRes.status).toBe(201);
    const qFolderId = ((await qFolderRes.json()) as { folder: { id: string } }).folder.id;

    const qNoteRes = await app.request(`${API_ORIGIN}/api/notes`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ folderId: qFolderId, name: `QNote-${suffix}` }),
    });
    expect(qNoteRes.status).toBe(201);
    const qNoteId = ((await qNoteRes.json()) as { file: { id: string } }).file.id;

    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('file_tags')
        .values({
          tenant_id: tenantId,
          file_id: qNoteId,
          tag: 'quarantined',
          applied_by: adminId,
        })
        .execute();
    });

    const qNoteGet = await app.request(`${API_ORIGIN}/api/notes/${encodeURIComponent(qNoteId)}`, {
      headers: { Cookie: adminCookie },
    });
    expect(qNoteGet.status).toBe(403);
    expect(((await qNoteGet.json()) as { code?: string }).code).toBe('FILE_QUARANTINED');

    const qFileRename = await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(qNoteId)}`, {
      method: 'PATCH',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `renamed-${suffix}.nobita.json`, expectedVersion: 1 }),
    });
    expect(qFileRename.status).toBe(403);
    expect(((await qFileRename.json()) as { code?: string }).code).toBe('FILE_QUARANTINED');

    const qFileDel = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(qNoteId)}?expectedVersion=1`,
      { method: 'DELETE', headers: { Cookie: adminCookie, Origin: APP_ORIGIN } }
    );
    expect(qFileDel.status).toBe(403);
    expect(((await qFileDel.json()) as { code?: string }).code).toBe('FILE_QUARANTINED');

    // 4. countEffectiveOwners ignores suspended owner users
    const suspendedOwnerId = `bff-susp-owner-${suffix}`;
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('users')
        .values({
          id: suspendedOwnerId,
          tenant_id: tenantId,
          email: `susp-owner-${suffix}@example.test`,
          display_name: 'Suspended Owner',
          role: 'member',
          user_type: 'member',
          status: 'suspended',
        })
        .execute();
      await tx
        .insertInto('permissions')
        .values({
          id: `perm-susp-owner-${suffix}`,
          tenant_id: tenantId,
          target_type: 'folder',
          target_id: qFolderId,
          grantee_type: 'user',
          grantee_id: suspendedOwnerId,
          role: 'owner',
          granted_by: adminId,
        })
        .execute();
      const ownerCount = await countEffectiveOwners(tx, tenantId, 'folder', qFolderId, null);
      expect(ownerCount).toBe(1);
    });

    // 5. Codex P2 (4996470474): renaming a note to a 245-char unsuffixed name returns 400 INVALID_NAME (not 500)
    const longNoteRes = await app.request(`${API_ORIGIN}/api/notes`, {
      method: 'POST',
      headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ folderId: qFolderId, name: `LongRename-${suffix}` }),
    });
    expect(longNoteRes.status).toBe(201);
    const longNoteId = ((await longNoteRes.json()) as { file: { id: string } }).file.id;
    const tooLongRename = await app.request(
      `${API_ORIGIN}/api/files/${encodeURIComponent(longNoteId)}`,
      {
        method: 'PATCH',
        headers: { Cookie: adminCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'a'.repeat(245), expectedVersion: 1 }),
      }
    );
    expect(tooLongRename.status).toBe(400);
    expect(((await tooLongRename.json()) as { code?: string }).code).toBe('INVALID_NAME');

    // 6. Codex P2 (4996470473): sole group owner with 2 active members cannot be deleted/demoted,
    //    while a redundant direct owner grant backed by inherited ownership can be removed.
    const ownerGroupId = `grp-sole-owner-${suffix}`;
    const grpOwnerUserA = `bff-grp-oa-${suffix}`;
    const grpOwnerUserB = `bff-grp-ob-${suffix}`;
    const grpFolderId = `bff-grp-folder-${suffix}`;
    const childInheritId = `bff-grp-child-${suffix}`;
    const groupOwnerPermId = `perm-grp-owner-${suffix}`;
    const redundantDirectPermId = `perm-child-redundant-${suffix}`;
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('users')
        .values([
          {
            id: grpOwnerUserA,
            tenant_id: tenantId,
            email: `grp-oa-${suffix}@example.test`,
            display_name: 'Group Owner A',
            role: 'member',
            user_type: 'member',
            status: 'active',
          },
          {
            id: grpOwnerUserB,
            tenant_id: tenantId,
            email: `grp-ob-${suffix}@example.test`,
            display_name: 'Group Owner B',
            role: 'member',
            user_type: 'member',
            status: 'active',
          },
        ])
        .execute();
      await tx
        .insertInto('groups')
        .values({
          id: ownerGroupId,
          tenant_id: tenantId,
          name: `SoleOwnerGroup-${suffix}`,
        })
        .execute();
      await tx
        .insertInto('group_members')
        .values([
          { tenant_id: tenantId, group_id: ownerGroupId, user_id: grpOwnerUserA },
          { tenant_id: tenantId, group_id: ownerGroupId, user_id: grpOwnerUserB },
        ])
        .execute();
      await tx
        .insertInto('folders')
        .values([
          {
            id: grpFolderId,
            tenant_id: tenantId,
            parent_id: null,
            name: `GrpOwnerRoot-${suffix}`,
            depth: 0,
            classification: 'internal',
            created_by: adminId,
          },
          {
            id: childInheritId,
            tenant_id: tenantId,
            parent_id: grpFolderId,
            name: `GrpOwnerChild-${suffix}`,
            depth: 1,
            classification: 'internal',
            created_by: adminId,
          },
        ])
        .execute();
      await tx
        .insertInto('folder_closures')
        .values([
          { tenant_id: tenantId, ancestor_id: grpFolderId, descendant_id: grpFolderId, depth: 0 },
          { tenant_id: tenantId, ancestor_id: childInheritId, descendant_id: childInheritId, depth: 0 },
          { tenant_id: tenantId, ancestor_id: grpFolderId, descendant_id: childInheritId, depth: 1 },
        ])
        .execute();
      await tx
        .insertInto('permissions')
        .values([
          {
            id: groupOwnerPermId,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: grpFolderId,
            grantee_type: 'group',
            grantee_id: ownerGroupId,
            role: 'owner',
            granted_by: adminId,
          },
          {
            id: redundantDirectPermId,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: childInheritId,
            grantee_type: 'user',
            grantee_id: grpOwnerUserA,
            role: 'owner',
            granted_by: adminId,
          },
        ])
        .execute();
    });

    // Deleting or demoting sole group owner permission MUST fail with 409 LAST_OWNER_LOCKOUT
    const grpOwnerACookie = await loginAs(grpOwnerUserA);
    const delSoleGrpRes = await app.request(
      `${API_ORIGIN}/api/permissions/${encodeURIComponent(groupOwnerPermId)}?expectedVersion=1`,
      { method: 'DELETE', headers: { Cookie: grpOwnerACookie, Origin: APP_ORIGIN, 'Idempotency-Key': crypto.randomUUID() } }
    );
    expect(delSoleGrpRes.status).toBe(409);
    expect(((await delSoleGrpRes.json()) as { code?: string }).code).toBe('LAST_OWNER_LOCKOUT');

    const demoteSoleGrpRes = await app.request(`${API_ORIGIN}/api/permissions`, {
      method: 'POST',
      headers: { Cookie: grpOwnerACookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
      body: JSON.stringify({
        targetType: 'folder',
        targetId: grpFolderId,
        granteeType: 'group',
        granteeId: ownerGroupId,
        role: 'editor',
        expectedPermissionId: groupOwnerPermId,
        expectedVersion: 1,
      }),
    });
    expect(demoteSoleGrpRes.status).toBe(409);
    expect(((await demoteSoleGrpRes.json()) as { code?: string }).code).toBe('LAST_OWNER_LOCKOUT');

    // Deleting redundant direct owner grant on child folder succeeds because user retains inherited ownership
    const delRedundantRes = await app.request(
      `${API_ORIGIN}/api/permissions/${encodeURIComponent(redundantDirectPermId)}?expectedVersion=1`,
      { method: 'DELETE', headers: { Cookie: grpOwnerACookie, Origin: APP_ORIGIN, 'Idempotency-Key': crypto.randomUUID() } }
    );
    expect(delRedundantRes.status).toBe(200);

    // 7. Codex P2 (4996470472): overlapping upload PUT attempts use isolated staging keys;
    //    a failing attempt must NOT delete a winning attempt's chunks.
    const seenSessionKeys: string[] = [];
    let failSecondAttempt = false;
    const baseStore = createFsSyncObjectStore(storeDir);
    const racingStore = {
      putChunk: async (sessionKey: string, chunkIndex: number, bytes: Uint8Array) => {
        seenSessionKeys.push(sessionKey);
        if (failSecondAttempt && seenSessionKeys.length >= 2) {
          throw new Error('simulated transient chunk write error');
        }
        return baseStore.putChunk(sessionKey, chunkIndex, bytes);
      },
      getChunk: (chunkKey: string) => baseStore.getChunk(chunkKey),
      deleteSessionChunks: (sessionKey: string) => baseStore.deleteSessionChunks(sessionKey),
      putObject: (objectKey: string, bytes: Uint8Array) => baseStore.putObject(objectKey, bytes),
      deleteObject: (objectKey: string) => baseStore.deleteObject(objectKey),
      getObjectSlice: (
        objectKey: string,
        offset: number,
        length: number,
        opts?: { ifMatchEtag?: string }
      ) => baseStore.getObjectSlice(objectKey, offset, length, opts),
    };
    const raceApp = createOltpApp({
      db: dbHandle.db,
      syncObjectStore: racingStore,
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        defaultTenantId: tenantId,
        stateCookieKey: 'pr32-hardening-test-key-32-chars!!',
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });
    const raceLoginRes = await raceApp.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: adminId }),
    });
    const raceCookie = `files_session_local=${encodeURIComponent(extractCookie(raceLoginRes, 'files_session_local')!)}`;
    const payloadBytes = Buffer.from(`race-safe-upload-${suffix}`, 'utf8');
    const initRes = await raceApp.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: { Cookie: raceCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        folderId: qFolderId,
        fileName: `race-${suffix}.txt`,
        sizeBytes: payloadBytes.byteLength,
        mimeType: 'text/plain',
      }),
    });
    expect(initRes.status).toBe(200);
    const initBody = (await initRes.json()) as { versionId: string; uploadUrl: string };
    const putOk = await raceApp.request(`${API_ORIGIN}${initBody.uploadUrl}`, {
      method: 'PUT',
      headers: { Cookie: raceCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
      body: payloadBytes,
    });
    expect(putOk.status).toBe(200);
    failSecondAttempt = true;
    const putFail = await raceApp.request(`${API_ORIGIN}${initBody.uploadUrl}`, {
      method: 'PUT',
      headers: { Cookie: raceCookie, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
      body: payloadBytes,
    });
    expect(putFail.status).toBe(500);
    expect(seenSessionKeys.length).toBe(2);
    expect(seenSessionKeys[0]).not.toBe(seenSessionKeys[1]);
    expect(seenSessionKeys[0]).toContain(`${tenantId}/${initBody.versionId}/`);
    expect(seenSessionKeys[1]).toContain(`${tenantId}/${initBody.versionId}/`);
    const completeRes = await raceApp.request(`${API_ORIGIN}/api/files/upload-complete`, {
      method: 'POST',
      headers: { Cookie: raceCookie, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ versionId: initBody.versionId }),
    });
    expect(completeRes.status).toBe(201);
  });

  it('Batch C-1: authz negative tests for auth, folders, files, permissions, principals, governance, and api-tokens', async () => {
    const suf = crypto.randomBytes(4).toString('hex');
    const cApp = createOltpApp({
      db: dbHandle.db,
      syncObjectStore: createFsSyncObjectStore(storeDir),
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        defaultTenantId: tenantId,
        stateCookieKey: 'batch-c1-test-key-32-characters!',
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });

    const mkId = (p: string) => `u-c1-${p}-${suf}`;
    const ownId = mkId('own');
    const coOwnId = mkId('co');
    const edId = mkId('ed');
    const vwId = mkId('vw');
    const pvId = mkId('pv');
    const upId = mkId('up');
    const outId = mkId('out');
    const pathOnlyId = mkId('path');
    const guestId = mkId('guest');
    const suspId = mkId('susp');

    const { rootF, childF, dstF, mvRepF, mvRepChild, repF, repChild, viewerPermId, ownerPermId } =
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('users')
          .values([
            { id: ownId, tenant_id: tenantId, email: `${ownId}@c1.test`, display_name: 'C1 Owner', role: 'member', user_type: 'member', status: 'active' },
            { id: coOwnId, tenant_id: tenantId, email: `${coOwnId}@c1.test`, display_name: 'C1 CoOwner', role: 'member', user_type: 'member', status: 'active' },
            { id: edId, tenant_id: tenantId, email: `${edId}@c1.test`, display_name: 'C1 Editor', role: 'member', user_type: 'member', status: 'active' },
            { id: vwId, tenant_id: tenantId, email: `${vwId}@c1.test`, display_name: 'C1 Viewer', role: 'member', user_type: 'member', status: 'active' },
            { id: pvId, tenant_id: tenantId, email: `${pvId}@c1.test`, display_name: 'C1 Previewer', role: 'member', user_type: 'member', status: 'active' },
            { id: upId, tenant_id: tenantId, email: `${upId}@c1.test`, display_name: 'C1 Uploader', role: 'member', user_type: 'member', status: 'active' },
            { id: outId, tenant_id: tenantId, email: `${outId}@c1.test`, display_name: 'C1 Outsider', role: 'member', user_type: 'member', status: 'active' },
            { id: pathOnlyId, tenant_id: tenantId, email: `${pathOnlyId}@c1.test`, display_name: 'C1 PathOnly', role: 'member', user_type: 'member', status: 'active' },
            { id: guestId, tenant_id: tenantId, email: `${guestId}@c1.test`, display_name: 'C1 Guest', role: 'member', user_type: 'member', status: 'active' },
            { id: suspId, tenant_id: tenantId, email: `${suspId}@c1.test`, display_name: 'C1 Suspended', role: 'member', user_type: 'member', status: 'suspended' },
          ])
          .execute();
        const rf = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: null, name: `C1Root-${suf}` })).folderId;
        const cf = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: rf, name: `C1Child-${suf}` })).folderId;
        const df = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: null, name: `C1Dst-${suf}` })).folderId;
        const mrf = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: null, name: `C1MvRep-${suf}` })).folderId;
        const mrc = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: mrf, name: `C1MvRepChild-${suf}` })).folderId;
        const rpfParent = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: null, name: `C1RepParent-${suf}` })).folderId;
        const vpId = crypto.randomUUID();
        const opId = crypto.randomUUID();
        await tx
          .insertInto('permissions')
          .values([
            { id: opId, tenant_id: tenantId, target_type: 'folder', target_id: rf, grantee_type: 'user', grantee_id: ownId, role: 'owner', granted_by: adminId },
            { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: rf, grantee_type: 'user', grantee_id: coOwnId, role: 'co_owner', granted_by: adminId },
            { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: rf, grantee_type: 'user', grantee_id: edId, role: 'editor', granted_by: adminId },
            { id: vpId, tenant_id: tenantId, target_type: 'folder', target_id: rf, grantee_type: 'user', grantee_id: vwId, role: 'viewer', granted_by: adminId },
            { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: rf, grantee_type: 'user', grantee_id: pvId, role: 'previewer', granted_by: adminId },
            { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: rf, grantee_type: 'user', grantee_id: upId, role: 'uploader', granted_by: adminId },
            { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: cf, grantee_type: 'user', grantee_id: pathOnlyId, role: 'viewer', granted_by: adminId },
            { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: df, grantee_type: 'user', grantee_id: ownId, role: 'editor', granted_by: adminId },
            { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: df, grantee_type: 'user', grantee_id: edId, role: 'viewer', granted_by: adminId },
            { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: mrf, grantee_type: 'user', grantee_id: ownId, role: 'editor', granted_by: adminId },
            { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: rpfParent, grantee_type: 'user', grantee_id: ownId, role: 'editor', granted_by: adminId },
          ])
          .execute();
        return { rootF: rf, childF: cf, dstF: df, mvRepF: mrf, mvRepChild: mrc, repF: rpfParent, repChild: '', viewerPermId: vpId, ownerPermId: opId };
      });
    void repChild;

    const login = async (userId: string) => {
      const r = await cApp.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(r.status).toBe(200);
      return `files_session_local=${encodeURIComponent(extractCookie(r, 'files_session_local')!)}`;
    };

    const ownC = await login(ownId);
    const coOwnC = await login(coOwnId);
    const edC = await login(edId);
    const vwC = await login(vwId);
    const pvC = await login(pvId);
    const outC = await login(outId);
    const pathC = await login(pathOnlyId);
    const guestC = await login(guestId);
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('users').set({ user_type: 'guest' }).where('tenant_id', '=', tenantId).where('id', '=', guestId).execute()
    );

    const req = (cookie: string, method: string, p: string, body?: unknown, extraHeaders?: Record<string, string>) =>
      cApp.request(`${API_ORIGIN}${p}`, {
        method,
        headers: {
          Cookie: cookie,
          Origin: APP_ORIGIN,
          ...(p.startsWith('/api/permissions') && (method === 'POST' || method === 'PATCH' || method === 'DELETE')
            ? { 'Idempotency-Key': crypto.randomUUID() }
            : {}),
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...extraHeaders,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });

    // Seed an active file in rootF
    const fileBytes = Buffer.from(`batch-c1-file-${suf}`, 'utf8');
    const initF = await req(ownC, 'POST', '/api/files/upload-init', {
      folderId: rootF,
      fileName: `c1-${suf}.txt`,
      sizeBytes: fileBytes.byteLength,
      mimeType: 'text/plain',
    });
    expect(initF.status).toBe(200);
    const initFJson = (await initF.json()) as { versionId: string; uploadUrl: string };
    expect((await cApp.request(`${API_ORIGIN}${initFJson.uploadUrl}`, { method: 'PUT', headers: { Cookie: ownC, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: fileBytes })).status).toBe(200);
    const compF = await req(ownC, 'POST', '/api/files/upload-complete', { versionId: initFJson.versionId });
    expect(compF.status).toBe(201);
    const activeFileId = ((await compF.json()) as { file: { id: string } }).file.id;

    // L1190 — invalid session token returns 401
    expect((await req('files_session_local=invalid-token-c1', 'GET', `/api/folders/${rootF}/breadcrumbs`)).status).toBe(401);

    // L1292 — unknown dev-login account returns 404 NOT_FOUND
    const badLogin = await cApp.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: `missing-dev-${suf}` }),
    });
    expect(badLogin.status).toBe(404);
    expect(await badLogin.json()).toMatchObject({ code: 'NOT_FOUND' });

    // L1816 & L1877 — outsider gets 404 on breadcrumbs & children
    expect((await req(outC, 'GET', `/api/folders/${rootF}/breadcrumbs`)).status).toBe(404);
    expect((await req(outC, 'GET', `/api/folders/${rootF}/children`)).status).toBe(404);

    // L2093 — POST /api/folders replay with accessMode === 'path' -> 403 FORBIDDEN
    const repKey = `c1-rep-${suf}`;
    const repCreate = await req(ownC, 'POST', '/api/folders', { parentId: repF, name: `RepTarget-${suf}` }, { 'Idempotency-Key': repKey });
    expect(repCreate.status).toBe(201);
    const repCreatedId = ((await repCreate.json()) as { folder: { id: string } }).folder.id;
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      const sub = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: repCreatedId, name: `RepSub-${suf}` })).folderId;
      await tx.deleteFrom('permissions').where('tenant_id', '=', tenantId).where('target_id', '=', repF).where('grantee_id', '=', ownId).execute();
      await tx.insertInto('permissions').values({ id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: sub, grantee_type: 'user', grantee_id: ownId, role: 'viewer', granted_by: adminId }).execute();
    });
    const repAgain = await req(ownC, 'POST', '/api/folders', { parentId: repF, name: `RepTarget-${suf}` }, { 'Idempotency-Key': repKey });
    expect(repAgain.status).toBe(403);
    expect(await repAgain.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L2128 — viewer cannot create folder under rootF
    const vwMkdir = await req(vwC, 'POST', '/api/folders', { parentId: rootF, name: 'denied-dir' });
    expect(vwMkdir.status).toBe(403);
    expect(await vwMkdir.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L2238 — pathOnlyU (accessMode 'path') cannot PATCH rootF
    const pathPatch = await req(pathC, 'PATCH', `/api/folders/${rootF}`, { name: 'nope' });
    expect(pathPatch.status).toBe(403);
    expect(await pathPatch.json()).toMatchObject({ code: 'FORBIDDEN', error: expect.stringContaining('folder write access') });

    // L2266 — viewer cannot change classification
    const vwCls = await req(vwC, 'PATCH', `/api/folders/${rootF}`, { classification: 'internal' });
    expect(vwCls.status).toBe(403);
    expect(await vwCls.json()).toMatchObject({ code: 'FORBIDDEN', error: expect.stringContaining('classification.edit') });

    // L2282 — viewer cannot pin/unpin folder
    const vwPin = await req(vwC, 'PATCH', `/api/folders/${rootF}`, { isPinned: true });
    expect(vwPin.status).toBe(403);
    expect(await vwPin.json()).toMatchObject({ code: 'FORBIDDEN', error: expect.stringContaining('folder.rename') });

    // L2583 — POST /api/folders/:folderId/move replay with accessMode === 'path' -> 403 FORBIDDEN
    const mvKey = `c1-mv-${suf}`;
    const mvOnce = await req(ownC, 'POST', `/api/folders/${mvRepF}/move`, { targetParentId: dstF, expectedVersion: 1 }, { 'Idempotency-Key': mvKey });
    expect(mvOnce.status).toBe(200);
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx.deleteFrom('permissions').where('tenant_id', '=', tenantId).where('target_id', 'in', [mvRepF, dstF]).where('grantee_id', '=', ownId).execute();
      await tx.insertInto('permissions').values({ id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: mvRepChild, grantee_type: 'user', grantee_id: ownId, role: 'viewer', granted_by: adminId }).execute();
    });
    const mvAgain = await req(ownC, 'POST', `/api/folders/${mvRepF}/move`, { targetParentId: dstF, expectedVersion: 1 }, { 'Idempotency-Key': mvKey });
    expect(mvAgain.status).toBe(403);
    expect(await mvAgain.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L2625 — viewer lacks folder.move on source
    const vwMove = await req(vwC, 'POST', `/api/folders/${childF}/move`, { targetParentId: dstF });
    expect(vwMove.status).toBe(403);
    expect(await vwMove.json()).toMatchObject({ code: 'FORBIDDEN', error: expect.stringContaining('folder.move required') });

    // L2636 — editor has editor on childF but only viewer on dstF
    expect((await req(edC, 'POST', `/api/folders/${childF}/move`, { targetParentId: dstF })).status).toBe(403);

    // L2646 — non-admin owner cannot promote childF to root (targetParentId: null)
    const rootPromo = await req(ownC, 'POST', `/api/folders/${childF}/move`, { targetParentId: null });
    expect(rootPromo.status).toBe(403);
    expect(await rootPromo.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L2768 — viewer lacks folder.delete; co_owner lacks folder.delete_root
    expect((await req(vwC, 'DELETE', `/api/folders/${childF}`)).status).toBe(403);
    expect((await req(coOwnC, 'DELETE', `/api/folders/${rootF}`)).status).toBe(403);

    // L5685 — viewer lacks item.delete
    const vwDelFile = await req(vwC, 'DELETE', `/api/files/${activeFileId}`);
    expect(vwDelFile.status).toBe(403);
    expect(await vwDelFile.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L6428 — previewer lacks permission.view & permission.invite
    const pvPerms = await req(pvC, 'GET', `/api/permissions?targetType=folder&targetId=${rootF}`);
    expect(pvPerms.status).toBe(403);
    expect(await pvPerms.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L6683 — granting permission to suspended user blocked
    const suspGrant = await req(ownC, 'POST', '/api/permissions', {
      targetType: 'folder',
      targetId: rootF,
      granteeType: 'user',
      granteeId: suspId,
      role: 'viewer',
    });
    expect(suspGrant.status).toBe(400);
    expect(await suspGrant.json()).toMatchObject({ code: 'SUSPENDED_USER_BLOCKED' });

    // L6690 — granting co_owner to guest blocked
    const guestGrant = await req(ownC, 'POST', '/api/permissions', {
      targetType: 'folder',
      targetId: rootF,
      granteeType: 'user',
      granteeId: guestId,
      role: 'co_owner',
    });
    expect(guestGrant.status).toBe(403);
    expect(await guestGrant.json()).toMatchObject({ code: 'GUEST_ROLE_RESTRICTED' });

    // L6727 — co_owner cannot grant owner
    const coGrantOwner = await req(coOwnC, 'POST', '/api/permissions', {
      targetType: 'folder',
      targetId: rootF,
      granteeType: 'user',
      granteeId: vwId,
      role: 'owner',
    });
    expect(coGrantOwner.status).toBe(403);
    expect(await coGrantOwner.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L6885 — editor cannot revoke permission
    const edRevoke = await req(edC, 'DELETE', `/api/permissions/${viewerPermId}`);
    expect(edRevoke.status).toBe(403);
    expect(await edRevoke.json()).toMatchObject({ code: 'MANAGE_PERMISSION_REQUIRED' });

    // L6894 — co_owner cannot revoke owner permission
    const coRevokeOwner = await req(coOwnC, 'DELETE', `/api/permissions/${ownerPermId}`);
    expect(coRevokeOwner.status).toBe(403);
    expect(await coRevokeOwner.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L6995 — guest cannot search principals
    const guestSearch = await req(guestC, 'GET', '/api/principals/search?q=a');
    expect(guestSearch.status).toBe(403);
    expect(await guestSearch.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L7745 & L7830 — non-admin denied governance rule/workflow publish BEFORE body validation
    const edRule = await req(edC, 'POST', '/api/governance/rules', {});
    expect(edRule.status).toBe(403);
    expect(await edRule.json()).toMatchObject({ code: 'FORBIDDEN' });
    const edWf = await cApp.request(`${API_ORIGIN}/api/governance/workflows`, {
      method: 'POST',
      headers: { Cookie: edC, Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
      body: 'not-json',
    });
    expect(edWf.status).toBe(403);
    expect(await edWf.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L8316 — missing API token returns 404 API_TOKEN_NOT_FOUND
    const missingTok = await req(ownC, 'GET', `/api/api-tokens/${crypto.randomUUID()}`);
    expect(missingTok.status).toBe(404);
    expect(await missingTok.json()).toMatchObject({ code: 'API_TOKEN_NOT_FOUND' });
  });

  it('Batch C-2: authz negative tests for upload-init, upload-put, upload-complete, content-url, and content', async () => {
    const suf = crypto.randomBytes(4).toString('hex');
    let revokeOnTx: { remaining: number; tokenId: string; fired: boolean } | null = null;
    let rebindOnTx: { remaining: number; sessionId: string; newTokenId: string; fired: boolean } | null = null;
    let downgradeOnExistingFileSelect: { targetFileId: string; folderId: string; userId: string; fired: boolean } | null = null;
    const existingFileSelectIds = new Set<string>();
    const queryHookPlugin: KyselyPlugin = {
      transformQuery(args) {
        if (
          downgradeOnExistingFileSelect &&
          !downgradeOnExistingFileSelect.fired &&
          args.node.kind === 'SelectQueryNode' &&
          JSON.stringify(args.node).includes('"files"') &&
          JSON.stringify(args.node).includes('"current_version_id"')
        ) {
          existingFileSelectIds.add(args.queryId.queryId);
        }
        return args.node;
      },
      async transformResult(args) {
        if (existingFileSelectIds.delete(args.queryId.queryId) && downgradeOnExistingFileSelect && !downgradeOnExistingFileSelect.fired) {
          const firstRow = args.result.rows[0] as { id?: string } | undefined;
          if (firstRow?.id === downgradeOnExistingFileSelect.targetFileId) {
            const cfg = downgradeOnExistingFileSelect;
            cfg.fired = true;
            await withTenantTransaction(dbHandle.db, tenantId, (stx) =>
              stx
                .updateTable('permissions')
                .set({ role: 'viewer' })
                .where('tenant_id', '=', tenantId)
                .where('target_type', '=', 'folder')
                .where('target_id', '=', cfg.folderId)
                .where('grantee_id', '=', cfg.userId)
                .execute()
            );
          }
        }
        return args.result;
      },
    };
    const hookedDb = dbHandle.db.withPlugin(queryHookPlugin);
    const proxyDb = new Proxy(hookedDb, {
      get(target, prop) {
        if (prop === 'transaction') {
          return () => {
            const builder = target.transaction();
            return new Proxy(builder, {
              get(bTarget, bProp) {
                if (bProp === 'execute') {
                  return async (fn: Parameters<typeof bTarget.execute>[0]) => {
                    if (revokeOnTx) {
                      revokeOnTx.remaining -= 1;
                      if (revokeOnTx.remaining === 0) {
                        const hook = revokeOnTx;
                        revokeOnTx = null;
                        hook.fired = true;
                        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
                          tx
                            .updateTable('api_tokens')
                            .set({ revoked_at: new Date() })
                            .where('tenant_id', '=', tenantId)
                            .where('id', '=', hook.tokenId)
                            .execute()
                        );
                      }
                    }
                    if (rebindOnTx) {
                      rebindOnTx.remaining -= 1;
                      if (rebindOnTx.remaining === 0) {
                        const hook = rebindOnTx;
                        rebindOnTx = null;
                        hook.fired = true;
                        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
                          tx
                            .updateTable('sync_upload_sessions')
                            .set({ api_token_id: hook.newTokenId })
                            .where('tenant_id', '=', tenantId)
                            .where('id', '=', hook.sessionId)
                            .execute()
                        );
                      }
                    }
                    return bTarget.execute(fn);
                  };
                }
                const bv = Reflect.get(bTarget, bProp, bTarget);
                return typeof bv === 'function' ? bv.bind(bTarget) : bv;
              },
            });
          };
        }
        const v = Reflect.get(target, prop, target);
        return typeof v === 'function' ? v.bind(target) : v;
      },
    });

    const baseStore = createFsSyncObjectStore(storeDir);
    let putChunkCalls = 0;
    let onBeforePutChunk: (() => Promise<void>) | null = null;
    const spyStore: typeof baseStore = {
      ...baseStore,
      async putChunk(sessionKey, chunkIndex, bytes) {
        putChunkCalls += 1;
        if (onBeforePutChunk) await onBeforePutChunk();
        return baseStore.putChunk(sessionKey, chunkIndex, bytes);
      },
    };

    const cApp = createOltpApp({
      db: proxyDb,
      syncObjectStore: spyStore,
      allowDevAuth: true,
      devAuthTenantId: tenantId,
      oidc: {
        appOrigin: APP_ORIGIN,
        defaultTenantId: tenantId,
        stateCookieKey: 'batch-c2-test-key-32-characters!',
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });

    const mkId = (p: string) => `u-c2-${p}-${suf}`;
    const ownId = mkId('own');
    const edId = mkId('ed');
    const vwId = mkId('vw');
    const pvId = mkId('pv');
    const upId = mkId('up');
    const pathId = mkId('path');

    const { fMain, fOther, noteFileId } = await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('users')
        .values([
          { id: ownId, tenant_id: tenantId, email: `${ownId}@c2.test`, display_name: 'C2 Owner', role: 'member', user_type: 'member', status: 'active' },
          { id: edId, tenant_id: tenantId, email: `${edId}@c2.test`, display_name: 'C2 Editor', role: 'member', user_type: 'member', status: 'active' },
          { id: vwId, tenant_id: tenantId, email: `${vwId}@c2.test`, display_name: 'C2 Viewer', role: 'member', user_type: 'member', status: 'active' },
          { id: pvId, tenant_id: tenantId, email: `${pvId}@c2.test`, display_name: 'C2 Previewer', role: 'member', user_type: 'member', status: 'active' },
          { id: upId, tenant_id: tenantId, email: `${upId}@c2.test`, display_name: 'C2 Uploader', role: 'member', user_type: 'member', status: 'active' },
          { id: pathId, tenant_id: tenantId, email: `${pathId}@c2.test`, display_name: 'C2 PathOnly', role: 'member', user_type: 'member', status: 'active' },
        ])
        .execute();
      const fm = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: null, name: `C2Main-${suf}` })).folderId;
      const fc = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: fm, name: `C2Child-${suf}` })).folderId;
      const fo = (await createFolder(tx, { tenantId, actorId: adminId, actorEmail: 'admin@bff.test', parentId: null, name: `C2Other-${suf}` })).folderId;
      const nf = crypto.randomUUID();
      await tx
        .insertInto('files')
        .values({
          id: nf,
          tenant_id: tenantId,
          folder_id: fm,
          name: `c2-note-${suf}.note`,
          extension: 'note',
          mime_type: 'application/vnd.files.nobita+json',
          size_bytes: '2',
          upload_state: 'active',
          classification: 'unset',
          version: '1',
          created_by: adminId,
          updated_by: adminId,
        })
        .execute();
      await tx
        .insertInto('permissions')
        .values([
          { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: fm, grantee_type: 'user', grantee_id: ownId, role: 'owner', granted_by: adminId },
          { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: fo, grantee_type: 'user', grantee_id: ownId, role: 'editor', granted_by: adminId },
          { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: fm, grantee_type: 'user', grantee_id: edId, role: 'editor', granted_by: adminId },
          { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: fo, grantee_type: 'user', grantee_id: edId, role: 'viewer', granted_by: adminId },
          { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: fm, grantee_type: 'user', grantee_id: vwId, role: 'viewer', granted_by: adminId },
          { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: fm, grantee_type: 'user', grantee_id: pvId, role: 'previewer', granted_by: adminId },
          { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: fm, grantee_type: 'user', grantee_id: upId, role: 'uploader', granted_by: adminId },
          { id: crypto.randomUUID(), tenant_id: tenantId, target_type: 'folder', target_id: fc, grantee_type: 'user', grantee_id: pathId, role: 'viewer', granted_by: adminId },
        ])
        .execute();
      return { fMain: fm, fOther: fo, noteFileId: nf };
    });

    const mkUser = (id: string): OltpAuthUser => ({
      id,
      tenantId,
      email: `${id}@c2.test`,
      role: 'member',
      userType: 'member',
      status: 'active',
    });
    const ownUser = mkUser(ownId);
    const edUser = mkUser(edId);
    const mint = (u: OltpAuthUser, scopes: Array<'files:create' | 'files:version:create' | 'files:content:read'>, folderIds: string[]) =>
      createApiToken(dbHandle.db, u, {
        name: `c2-${crypto.randomUUID().slice(0, 6)}`,
        scopes,
        folderIds,
        includeSubfolders: false,
        expiresInDays: 7,
      }, {});

    const createTok = await mint(ownUser, ['files:create'], [fMain]);
    const createTok2 = await mint(ownUser, ['files:create'], [fMain]);
    const bothTok = await mint(ownUser, ['files:create', 'files:version:create'], [fMain]);
    const otherScopeTok = await mint(ownUser, ['files:create', 'files:version:create'], [fOther]);
    const verOnlyTok = await mint(edUser, ['files:version:create'], [fMain]);
    const contentOtherTok = await mint(ownUser, ['files:content:read'], [fOther]);
    const tokToRevokeInitReplay = await mint(ownUser, ['files:create'], [fMain]);
    const tokToRevokeInitFresh = await mint(ownUser, ['files:create'], [fMain]);
    const tokToRevokeCompDone = await mint(ownUser, ['files:create'], [fMain]);
    const tokToRevokeCompOpen = await mint(ownUser, ['files:create'], [fMain]);
    const tokToRevokeContentUrl = await mint(ownUser, ['files:content:read'], [fMain]);
    const tokToRevokeContentDirect = await mint(ownUser, ['files:content:read'], [fMain]);
    const tokP1Rev = await mint(ownUser, ['files:create'], [fMain]);
    const tokP3Rev = await mint(ownUser, ['files:create'], [fMain]);

    const login = async (userId: string) => {
      const r = await cApp.request(`${API_ORIGIN}/auth/dev-login`, {
        method: 'POST',
        headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId }),
      });
      expect(r.status).toBe(200);
      return `files_session_local=${encodeURIComponent(extractCookie(r, 'files_session_local')!)}`;
    };
    const ownC = await login(ownId);
    const edC = await login(edId);
    const vwC = await login(vwId);
    const pvC = await login(pvId);
    const upC = await login(upId);
    const pathC = await login(pathId);

    const apiReq = (auth: { cookie?: string; token?: string }, method: string, p: string, body?: unknown) =>
      cApp.request(`${API_ORIGIN}${p}`, {
        method,
        headers: {
          ...(auth.token ? { Authorization: `Bearer ${auth.token}` } : { Cookie: auth.cookie!, Origin: APP_ORIGIN }),
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });

    const sha = (b: Buffer) => crypto.createHash('sha256').update(b).digest('hex');
    const bytes = Buffer.from(`batch-c2-data-${suf}`, 'utf8');

    // Seed existingFile in fMain
    const seedInit = await apiReq({ cookie: ownC }, 'POST', '/api/files/upload-init', {
      folderId: fMain,
      fileName: `c2-existing-${suf}.txt`,
      sizeBytes: bytes.byteLength,
      mimeType: 'text/plain',
    });
    expect(seedInit.status).toBe(200);
    const seedInitJ = (await seedInit.json()) as { versionId: string; uploadUrl: string };
    expect((await cApp.request(`${API_ORIGIN}${seedInitJ.uploadUrl}`, { method: 'PUT', headers: { Cookie: ownC, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: bytes })).status).toBe(200);
    const seedComp = await apiReq({ cookie: ownC }, 'POST', '/api/files/upload-complete', { versionId: seedInitJ.versionId });
    expect(seedComp.status).toBe(201);
    const existingFileId = ((await seedComp.json()) as { file: { id: string } }).file.id;
    const existingVersJ = (await (
      await apiReq({ cookie: ownC }, 'GET', `/api/files/${encodeURIComponent(existingFileId)}/versions`)
    ).json()) as { currentVersionId: string };
    const existingBaseVersionId = existingVersJ.currentVersionId;

    // Helper: create a session with optional operationId and bytes
    const openUpload = async (
      auth: { cookie?: string; token?: string },
      extra: Record<string, unknown> = {}
    ) => {
      const r = await apiReq(auth, 'POST', '/api/files/upload-init', {
        folderId: fMain,
        fileName: `c2-${crypto.randomUUID().slice(0, 6)}.txt`,
        sizeBytes: bytes.byteLength,
        mimeType: 'text/plain',
        ...extra,
      });
      expect(r.status).toBe(200);
      return (await r.json()) as { versionId: string; uploadUrl: string; operationId?: string };
    };

    const withRevokeAfterAuth = async (tokenId: string, fn: () => Response | Promise<Response>) => {
      // authenticateApiToken calls transaction() #1; route handler calls transaction() #2
      const hook = { remaining: 2, tokenId, fired: false };
      revokeOnTx = hook;
      try {
        const res = await fn();
        expect(hook.fired).toBe(true);
        expect(revokeOnTx).toBeNull();
        return res;
      } finally {
        revokeOnTx = null;
      }
    };

    const streamMutating = (payload: Buffer, mutate: () => Promise<void>) => {
      let sent = false;
      return new ReadableStream<Uint8Array>({
        async pull(controller) {
          if (!sent) {
            sent = true;
            controller.enqueue(payload);
            return;
          }
          await mutate();
          controller.close();
        },
      });
    };

    // --- A. upload-init replay checks ---
    const opNewId = crypto.randomUUID();
    await openUpload({ token: bothTok.token }, { operationId: opNewId, conflictPolicy: 'fail', fileName: `c2-opnew-${suf}.txt` });
    // L3042 — out-of-scope token replay -> 404 UPLOAD_OPERATION_NOT_FOUND
    const repOutScope = await apiReq({ token: otherScopeTok.token }, 'POST', '/api/files/upload-init', {
      folderId: fMain, fileName: `c2-opnew-${suf}.txt`, sizeBytes: bytes.byteLength, mimeType: 'text/plain', operationId: opNewId, conflictPolicy: 'fail',
    });
    expect(repOutScope.status).toBe(404);
    expect(await repOutScope.json()).toMatchObject({ code: 'UPLOAD_OPERATION_NOT_FOUND' });

    // L3032, L3041 — revoked token right after auth middleware
    const repRev = await withRevokeAfterAuth(tokToRevokeInitReplay.apiToken.id, () =>
      apiReq({ token: tokToRevokeInitReplay.token }, 'POST', '/api/files/upload-init', {
        folderId: fMain, fileName: `c2-opnew-${suf}.txt`, sizeBytes: bytes.byteLength, mimeType: 'text/plain', operationId: opNewId, conflictPolicy: 'fail',
      })
    );
    expect(repRev.status).toBe(401);
    expect(await repRev.json()).toMatchObject({ code: 'TOKEN_EXPIRED_OR_REVOKED' });

    // Open new_version operation as edC
    const opVerId = crypto.randomUUID();
    await openUpload({ cookie: edC }, { operationId: opVerId, conflictPolicy: 'new_version', targetFileId: existingFileId, expectedBaseVersionId: existingBaseVersionId });

    // L3061 — downgrade ownId on fMain and replay opNewId (no targetFileId) -> 403
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('permissions').set({ role: 'viewer' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', ownId).execute()
    );
    const repFldDeny = await apiReq({ cookie: ownC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: `c2-opnew-${suf}.txt`, sizeBytes: bytes.byteLength, mimeType: 'text/plain', operationId: opNewId, conflictPolicy: 'fail' });
    expect(repFldDeny.status).toBe(403);
    expect(await repFldDeny.json()).toMatchObject({ code: 'FORBIDDEN' });
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('permissions').set({ role: 'owner' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', ownId).execute()
    );

    // L3074, L3094 — quarantined file replay -> 403 FILE_QUARANTINED
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.insertInto('file_tags').values({ tenant_id: tenantId, file_id: existingFileId, tag: 'quarantined', applied_by: adminId, operation_id: null }).execute()
    );
    const repQ = await apiReq({ cookie: edC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: 'x.txt', sizeBytes: bytes.byteLength, operationId: opVerId, conflictPolicy: 'new_version', targetFileId: existingFileId, expectedBaseVersionId: existingBaseVersionId });
    expect(repQ.status).toBe(403);
    expect(await repQ.json()).toMatchObject({ code: 'FILE_QUARANTINED' });
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.deleteFrom('file_tags').where('tenant_id', '=', tenantId).where('file_id', '=', existingFileId).where('tag', '=', 'quarantined').execute()
    );

    // L3081 — move existingFile to fOther (edId is viewer there) -> 403 FORBIDDEN
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('files').set({ folder_id: fOther }).where('tenant_id', '=', tenantId).where('id', '=', existingFileId).execute()
    );
    const repMoved = await apiReq({ cookie: edC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: 'x.txt', sizeBytes: bytes.byteLength, operationId: opVerId, conflictPolicy: 'new_version', targetFileId: existingFileId, expectedBaseVersionId: existingBaseVersionId });
    expect(repMoved.status).toBe(403);
    expect(await repMoved.json()).toMatchObject({ code: 'FORBIDDEN' });
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('files').set({ folder_id: fMain }).where('tenant_id', '=', tenantId).where('id', '=', existingFileId).execute()
    );

    // L3276 — failed non-retryable operation replay -> 409
    const opFailId = crypto.randomUUID();
    const opFailFileName = `c2-fail-${suf}.txt`;
    await openUpload({ cookie: ownC }, { operationId: opFailId, conflictPolicy: 'fail', fileName: opFailFileName });
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('upload_operations').set({ status: 'failed', retryable: false, failure_code: 'FORBIDDEN' }).where('tenant_id', '=', tenantId).where('operation_id', '=', opFailId).execute()
    );
    const repFail = await apiReq({ cookie: ownC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: opFailFileName, sizeBytes: bytes.byteLength, mimeType: 'text/plain', operationId: opFailId, conflictPolicy: 'fail' });
    expect(repFail.status).toBe(409);
    expect(await repFail.json()).toMatchObject({ code: 'FORBIDDEN' });

    // --- A2. Fresh upload-init checks ---
    // L3304, L3307 — fresh upload-init revoked token right after auth
    const freshRev = await withRevokeAfterAuth(tokToRevokeInitFresh.apiToken.id, () =>
      apiReq({ token: tokToRevokeInitFresh.token }, 'POST', '/api/files/upload-init', {
        folderId: fMain, fileName: `c2-fr-${suf}.txt`, sizeBytes: bytes.byteLength, conflictPolicy: 'fail',
      })
    );
    expect(freshRev.status).toBe(401);
    expect(await freshRev.json()).toMatchObject({ code: 'TOKEN_EXPIRED_OR_REVOKED' });

    // L3324 — missing folderId -> 404
    const missF = await apiReq({ cookie: ownC }, 'POST', '/api/files/upload-init', { folderId: crypto.randomUUID(), fileName: 'x.txt', sizeBytes: 1 });
    expect(missF.status).toBe(404);
    expect(await missF.json()).toMatchObject({ code: 'FOLDER_NOT_FOUND' });

    // L3329 — pathOnlyU -> 403 full folder access required
    const pathInit = await apiReq({ cookie: pathC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: 'x.txt', sizeBytes: 1 });
    expect(pathInit.status).toBe(403);
    expect(await pathInit.json()).toMatchObject({ code: 'FORBIDDEN', error: expect.stringContaining('full folder access') });

    // L3347 — viewer cannot upload new (reuse existing file name so bypassing L3347 hits 409 FILE_CONFLICT instead of L3464 403)
    const vwUploadFail = await apiReq({ cookie: vwC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: `c2-existing-${suf}.txt`, sizeBytes: 1, conflictPolicy: 'fail' });
    expect(vwUploadFail.status).toBe(403);
    expect(await vwUploadFail.json()).toMatchObject({ code: 'FORBIDDEN', error: 'Forbidden: item.upload_new required' });

    // L3358 — uploader lacks item.upload_version with nonexistent targetFileId (bypassing hits 404 FILE_NOT_FOUND)
    const upVerMissing = await apiReq({ cookie: upC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: 'x.txt', sizeBytes: 1, conflictPolicy: 'new_version', targetFileId: crypto.randomUUID() });
    expect(upVerMissing.status).toBe(403);
    expect(await upVerMissing.json()).toMatchObject({ code: 'FORBIDDEN', error: 'Forbidden: item.upload_version required' });

    // L3371 — uploader lacks item.upload_version without targetFileId
    expect((await apiReq({ cookie: upC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: 'x.txt', sizeBytes: 1, conflictPolicy: 'new_version' })).status).toBe(403);

    // L3397 — nonexistent targetFileId -> 404 FILE_NOT_FOUND
    const missTarget = await apiReq({ cookie: edC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: 'x.txt', sizeBytes: 1, conflictPolicy: 'new_version', targetFileId: crypto.randomUUID() });
    expect(missTarget.status).toBe(404);
    expect(await missTarget.json()).toMatchObject({ code: 'FILE_NOT_FOUND' });

    // L3403 — native note target -> 409 NOTE_BINARY_SYNC_UNSUPPORTED
    const noteTarget = await apiReq({ cookie: edC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: 'x.note', sizeBytes: 1, conflictPolicy: 'new_version', targetFileId: noteFileId });
    expect(noteTarget.status).toBe(409);
    expect(await noteTarget.json()).toMatchObject({ code: 'NOTE_BINARY_SYNC_UNSUPPORTED' });

    // L3424 — quarantined targetFileId -> 403 FILE_QUARANTINED
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.insertInto('file_tags').values({ tenant_id: tenantId, file_id: existingFileId, tag: 'quarantined', applied_by: adminId, operation_id: null }).execute()
    );
    const qInit = await apiReq({ cookie: edC }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: 'x.txt', sizeBytes: 1, conflictPolicy: 'new_version', targetFileId: existingFileId });
    expect(qInit.status).toBe(403);
    expect(await qInit.json()).toMatchObject({ code: 'FILE_QUARANTINED' });
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.deleteFrom('file_tags').where('tenant_id', '=', tenantId).where('file_id', '=', existingFileId).where('tag', '=', 'quarantined').execute()
    );

    // L3457 — verOnlyTok (files:version:create only) creating brand-new file with new_version -> 403 TOKEN_SCOPE_INSUFFICIENT
    const voNew = await apiReq({ token: verOnlyTok.token }, 'POST', '/api/files/upload-init', { folderId: fMain, fileName: `brand-new-vo-${suf}.txt`, sizeBytes: 1, conflictPolicy: 'new_version' });
    expect(voNew.status).toBe(403);
    expect(await voNew.json()).toMatchObject({ code: 'TOKEN_SCOPE_INSUFFICIENT' });

    // --- B. upload-put Phase 0, 1, 2, 3, and catch-block fences ---
    const sOwn = await openUpload({ cookie: ownC });
    const sTok = await openUpload({ token: createTok.token });

    // L3817 & L3820 — Phase 0 owner & credential checks (Content-Length mismatch differentiates from 422)
    expect((await cApp.request(`${API_ORIGIN}${sOwn.uploadUrl}`, { method: 'PUT', headers: { Cookie: edC, Origin: APP_ORIGIN, 'Content-Length': '999' }, body: Buffer.alloc(0) })).status).toBe(403);
    expect((await cApp.request(`${API_ORIGIN}${sTok.uploadUrl}`, { method: 'PUT', headers: { Authorization: `Bearer ${createTok2.token}`, 'Content-Length': '999' }, body: Buffer.alloc(0) })).status).toBe(403);

    // Phase 1 checks via ReadableStream mutating DB between Phase 0 and Phase 1
    const sP1Actor = await openUpload({ cookie: ownC });
    putChunkCalls = 0;
    const p1ActorRes = await cApp.request(`${API_ORIGIN}${sP1Actor.uploadUrl}`, {
      method: 'PUT',
      headers: { Cookie: ownC, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
      body: streamMutating(bytes, async () => {
        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.updateTable('sync_upload_sessions').set({ actor_id: edId }).where('tenant_id', '=', tenantId).where('id', '=', sP1Actor.versionId).execute()
        );
      }),
      duplex: 'half',
    } as RequestInit);
    expect(p1ActorRes.status).toBe(403);
    expect(putChunkCalls).toBe(0);

    const sP1TokCred = await openUpload({ token: createTok.token });
    putChunkCalls = 0;
    const p1TokCredRes = await cApp.request(`${API_ORIGIN}${sP1TokCred.uploadUrl}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${createTok.token}`, 'Content-Type': 'text/plain' },
      body: streamMutating(bytes, async () => {
        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.updateTable('sync_upload_sessions').set({ api_token_id: createTok2.apiToken.id }).where('tenant_id', '=', tenantId).where('id', '=', sP1TokCred.versionId).execute()
        );
      }),
      duplex: 'half',
    } as RequestInit);
    expect(p1TokCredRes.status).toBe(403);
    expect(putChunkCalls).toBe(0);

    const sP1TokRev = await openUpload({ token: tokP1Rev.token });
    putChunkCalls = 0;
    const p1TokRevRes = await cApp.request(`${API_ORIGIN}${sP1TokRev.uploadUrl}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${tokP1Rev.token}`, 'Content-Type': 'text/plain' },
      body: streamMutating(bytes, async () => {
        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.updateTable('api_tokens').set({ revoked_at: new Date() }).where('tenant_id', '=', tenantId).where('id', '=', tokP1Rev.apiToken.id).execute()
        );
      }),
      duplex: 'half',
    } as RequestInit);
    expect(p1TokRevRes.status).toBe(401);
    expect(await p1TokRevRes.json()).toMatchObject({ code: 'TOKEN_EXPIRED_OR_REVOKED' });
    expect(putChunkCalls).toBe(0);

    const sP1Acl = await openUpload({ cookie: edC });
    putChunkCalls = 0;
    const p1AclRes = await cApp.request(`${API_ORIGIN}${sP1Acl.uploadUrl}`, {
      method: 'PUT',
      headers: { Cookie: edC, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' },
      body: streamMutating(bytes, async () => {
        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.updateTable('permissions').set({ role: 'viewer' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', edId).execute()
        );
      }),
      duplex: 'half',
    } as RequestInit);
    expect(p1AclRes.status).toBe(403);
    expect(putChunkCalls).toBe(0);
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('permissions').set({ role: 'editor' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', edId).execute()
    );

    // L3411 — upload-init new_version fileAccess revoked concurrently under READ COMMITTED between folderAccess and resolveTargetAccess('file', existing.id)
    {
      const hook = { targetFileId: existingFileId, folderId: fMain, userId: edId, fired: false };
      downgradeOnExistingFileSelect = hook;
      try {
        const fileAccessRevokedRes = await apiReq({ cookie: edC }, 'POST', '/api/files/upload-init', {
          folderId: fMain,
          fileName: `c2-existing-${suf}.txt`,
          targetFileId: existingFileId,
          conflictPolicy: 'new_version',
          sizeBytes: bytes.byteLength,
          mimeType: 'text/plain',
        });
        expect(hook.fired).toBe(true);
        expect(fileAccessRevokedRes.status).toBe(403);
        expect(await fileAccessRevokedRes.json()).toMatchObject({
          code: 'FORBIDDEN',
          error: expect.stringContaining('item.upload_version required on target file'),
        });
      } finally {
        downgradeOnExistingFileSelect = null;
        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx
            .updateTable('permissions')
            .set({ role: 'editor' })
            .where('tenant_id', '=', tenantId)
            .where('target_type', '=', 'folder')
            .where('target_id', '=', fMain)
            .where('grantee_id', '=', edId)
            .execute()
        );
      }
    }

    // L3987 — Phase 2 SHA-256 mismatch fence against concurrent credential rebinding (deterministic tx #4 hook, zero timers)
    const wrongBytes = Buffer.from(`batch-c2-BAD!-${suf}`, 'utf8');
    expect(wrongBytes.byteLength).toBe(bytes.byteLength);
    const sShaFence = await openUpload({ token: createTok.token }, { expectedSha256: sha(bytes) });
    // tx #1: authenticateApiToken, tx #2: Phase 0 size check, tx #3: Phase 1 prep, tx #4: Phase 2 SHA-mismatch cleanup
    const rebindHook = {
      remaining: 4,
      sessionId: sShaFence.versionId,
      newTokenId: createTok2.apiToken.id,
      fired: false,
    };
    rebindOnTx = rebindHook;
    try {
      const shaPutRes = await cApp.request(`${API_ORIGIN}${sShaFence.uploadUrl}`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${createTok.token}`, 'Content-Type': 'text/plain' },
        body: wrongBytes,
      });
      expect(rebindHook.fired).toBe(true);
      expect(rebindOnTx).toBeNull();
      expect(shaPutRes.status).toBe(422);
      expect(await shaPutRes.json()).toMatchObject({ code: 'FILE_HASH_MISMATCH' });
    } finally {
      rebindOnTx = null;
    }
    const shaRow = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.selectFrom('sync_upload_sessions').select('status').where('tenant_id', '=', tenantId).where('id', '=', sShaFence.versionId).executeTakeFirstOrThrow()
    );
    expect(shaRow.status).toBe('open');

    // Phase 3 checks (L4125, L4128, L4137, L4147, L4157) & catch-block fence (L4255)
    try {
      const sP3Actor = await openUpload({ cookie: ownC });
      putChunkCalls = 0;
      onBeforePutChunk = async () => {
        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.updateTable('sync_upload_sessions').set({ actor_id: edId }).where('tenant_id', '=', tenantId).where('id', '=', sP3Actor.versionId).execute()
        );
      };
      expect((await cApp.request(`${API_ORIGIN}${sP3Actor.uploadUrl}`, { method: 'PUT', headers: { Cookie: ownC, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: bytes })).status).toBe(403);
      expect(putChunkCalls).toBe(1);

      const p3CredOpId = crypto.randomUUID();
      const sP3TokCred = await openUpload({ token: createTok.token }, { operationId: p3CredOpId });
      putChunkCalls = 0;
      onBeforePutChunk = async () => {
        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.updateTable('sync_upload_sessions').set({ api_token_id: createTok2.apiToken.id }).where('tenant_id', '=', tenantId).where('id', '=', sP3TokCred.versionId).execute()
        );
      };
      expect((await cApp.request(`${API_ORIGIN}${sP3TokCred.uploadUrl}`, { method: 'PUT', headers: { Authorization: `Bearer ${createTok.token}`, 'Content-Type': 'text/plain' }, body: bytes })).status).toBe(403);
      expect(putChunkCalls).toBe(1);
      const p3CredRow = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('sync_upload_sessions').select('status').where('tenant_id', '=', tenantId).where('id', '=', sP3TokCred.versionId).executeTakeFirstOrThrow()
      );
      expect(p3CredRow.status).toBe('open');
      const p3CredOpRow = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.selectFrom('upload_operations').select('status').where('tenant_id', '=', tenantId).where('operation_id', '=', p3CredOpId).executeTakeFirstOrThrow()
      );
      expect(p3CredOpRow.status).toBe('pending');

      const sP3TokRev = await openUpload({ token: tokP3Rev.token });
      putChunkCalls = 0;
      onBeforePutChunk = async () => {
        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.updateTable('api_tokens').set({ revoked_at: new Date() }).where('tenant_id', '=', tenantId).where('id', '=', tokP3Rev.apiToken.id).execute()
        );
      };
      const p3TokRevRes = await cApp.request(`${API_ORIGIN}${sP3TokRev.uploadUrl}`, { method: 'PUT', headers: { Authorization: `Bearer ${tokP3Rev.token}`, 'Content-Type': 'text/plain' }, body: bytes });
      expect(p3TokRevRes.status).toBe(401);
      expect(await p3TokRevRes.json()).toMatchObject({ code: 'TOKEN_EXPIRED_OR_REVOKED' });
      expect(putChunkCalls).toBe(1);

      const sP3Acl = await openUpload({ cookie: edC });
      putChunkCalls = 0;
      onBeforePutChunk = async () => {
        await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
          tx.updateTable('permissions').set({ role: 'viewer' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', edId).execute()
        );
      };
      expect((await cApp.request(`${API_ORIGIN}${sP3Acl.uploadUrl}`, { method: 'PUT', headers: { Cookie: edC, Origin: APP_ORIGIN, 'Content-Type': 'text/plain' }, body: bytes })).status).toBe(403);
      expect(putChunkCalls).toBe(1);
    } finally {
      onBeforePutChunk = null;
      await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx.updateTable('permissions').set({ role: 'editor' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', edId).execute()
      );
    }

    // --- C. upload-complete checks ---
    // L4401 — nonexistent operationId -> 404
    const missOp = await apiReq({ cookie: ownC }, 'POST', '/api/files/upload-complete', { operationId: crypto.randomUUID() });
    expect(missOp.status).toBe(404);
    expect(await missOp.json()).toMatchObject({ code: 'UPLOAD_OPERATION_NOT_FOUND' });

    // Complete an operation opDone
    const opDoneId = crypto.randomUUID();
    const sDone = await openUpload({ token: createTok.token }, { operationId: opDoneId });
    expect((await cApp.request(`${API_ORIGIN}${sDone.uploadUrl}`, { method: 'PUT', headers: { Authorization: `Bearer ${createTok.token}`, 'Content-Type': 'text/plain' }, body: bytes })).status).toBe(200);
    expect((await apiReq({ token: createTok.token }, 'POST', '/api/files/upload-complete', { operationId: opDoneId })).status).toBe(201);

    // L4447 — out-of-scope token replay -> 404 UPLOAD_OPERATION_NOT_FOUND
    const doneOut = await apiReq({ token: otherScopeTok.token }, 'POST', '/api/files/upload-complete', { operationId: opDoneId });
    expect(doneOut.status).toBe(404);
    expect(await doneOut.json()).toMatchObject({ code: 'UPLOAD_OPERATION_NOT_FOUND' });

    // L4437, L4446 — revoked token right after auth
    const doneRev = await withRevokeAfterAuth(tokToRevokeCompDone.apiToken.id, () =>
      apiReq({ token: tokToRevokeCompDone.token }, 'POST', '/api/files/upload-complete', { operationId: opDoneId })
    );
    expect(doneRev.status).toBe(401);
    expect(await doneRev.json()).toMatchObject({ code: 'TOKEN_EXPIRED_OR_REVOKED' });

    // L4459 — downgraded folder grant on completed replay -> 403
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('permissions').set({ role: 'viewer' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', ownId).execute()
    );
    expect((await apiReq({ cookie: ownC }, 'POST', '/api/files/upload-complete', { operationId: opDoneId })).status).toBe(403);
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('permissions').set({ role: 'owner' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', ownId).execute()
    );

    // L4468 — mismatched versionId on completed replay -> 409 OPERATION_ID_CONFLICT
    const doneMismatch = await apiReq({ cookie: ownC }, 'POST', '/api/files/upload-complete', { operationId: opDoneId, versionId: crypto.randomUUID() });
    expect(doneMismatch.status).toBe(409);
    expect(await doneMismatch.json()).toMatchObject({ code: 'OPERATION_ID_CONFLICT' });

    // Open operation opOpen (uploaded, not yet completed)
    const opOpenId = crypto.randomUUID();
    const sOpen = await openUpload({ token: createTok.token }, { operationId: opOpenId });
    expect((await cApp.request(`${API_ORIGIN}${sOpen.uploadUrl}`, { method: 'PUT', headers: { Authorization: `Bearer ${createTok.token}`, 'Content-Type': 'text/plain' }, body: bytes })).status).toBe(200);

    // L4547 — mismatched versionId on open op -> 409
    const openMismatch = await apiReq({ token: createTok.token }, 'POST', '/api/files/upload-complete', { operationId: opOpenId, versionId: crypto.randomUUID() });
    expect(openMismatch.status).toBe(409);
    expect(await openMismatch.json()).toMatchObject({ code: 'OPERATION_ID_CONFLICT' });

    // L4554 — pending op with session_id = NULL -> 404 UPLOAD_SESSION_NOT_FOUND
    const opNoSessId = crypto.randomUUID();
    await openUpload({ cookie: ownC }, { operationId: opNoSessId });
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('upload_operations').set({ session_id: null }).where('tenant_id', '=', tenantId).where('operation_id', '=', opNoSessId).execute()
    );
    const noSessRes = await apiReq({ cookie: ownC }, 'POST', '/api/files/upload-complete', { operationId: opNoSessId });
    expect(noSessRes.status).toBe(404);
    expect(await noSessRes.json()).toMatchObject({ code: 'UPLOAD_SESSION_NOT_FOUND', error: 'Upload session not found' });

    // L4582 — out-of-scope token on open op -> 404
    const openOut = await apiReq({ token: otherScopeTok.token }, 'POST', '/api/files/upload-complete', { operationId: opOpenId });
    expect(openOut.status).toBe(404);
    expect(await openOut.json()).toMatchObject({ code: 'UPLOAD_OPERATION_NOT_FOUND' });

    // L4581 — revoked token right after auth on open op -> 401
    const openRev = await withRevokeAfterAuth(tokToRevokeCompOpen.apiToken.id, () =>
      apiReq({ token: tokToRevokeCompOpen.token }, 'POST', '/api/files/upload-complete', { operationId: opOpenId })
    );
    expect(openRev.status).toBe(401);
    expect(await openRev.json()).toMatchObject({ code: 'TOKEN_EXPIRED_OR_REVOKED' });

    // L4593 — downgraded folder grant on open op -> 403
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('permissions').set({ role: 'viewer' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', ownId).execute()
    );
    const openAclRes = await apiReq({ token: createTok.token }, 'POST', '/api/files/upload-complete', { operationId: opOpenId });
    expect(openAclRes.status).toBe(403);
    expect(await openAclRes.json()).toMatchObject({ code: 'FORBIDDEN', error: 'Forbidden: item.upload_new required' });
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('permissions').set({ role: 'owner' }).where('tenant_id', '=', tenantId).where('target_id', '=', fMain).where('grantee_id', '=', ownId).execute()
    );

    // Open new_version op opOpenVer on existingFile with bothTok (skip PUT so bypassing L4613 hits 400 MISSING_CHUNK instead of commitSyncUpload 403 FILE_QUARANTINED)
    const opOpenVerId = crypto.randomUUID();
    await openUpload({ token: bothTok.token }, { operationId: opOpenVerId, conflictPolicy: 'new_version', targetFileId: existingFileId, expectedBaseVersionId: existingBaseVersionId });

    // L4602, L4613 — quarantined target file on upload-complete -> 403 FILE_QUARANTINED
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.insertInto('file_tags').values({ tenant_id: tenantId, file_id: existingFileId, tag: 'quarantined', applied_by: adminId, operation_id: null }).execute()
    );
    const compQ = await apiReq({ token: bothTok.token }, 'POST', '/api/files/upload-complete', { operationId: opOpenVerId });
    expect(compQ.status).toBe(403);
    expect(await compQ.json()).toMatchObject({ code: 'FILE_QUARANTINED' });
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.deleteFrom('file_tags').where('tenant_id', '=', tenantId).where('file_id', '=', existingFileId).where('tag', '=', 'quarantined').execute()
    );

    // L4604 — existingFile moved to fOther (edId is viewer there) with edC/verOnlyTok -> 403 FORBIDDEN
    const opEdVerId = crypto.randomUUID();
    const sEdVer = await openUpload({ token: verOnlyTok.token }, { operationId: opEdVerId, conflictPolicy: 'new_version', targetFileId: existingFileId, expectedBaseVersionId: existingBaseVersionId });
    expect((await cApp.request(`${API_ORIGIN}${sEdVer.uploadUrl}`, { method: 'PUT', headers: { Authorization: `Bearer ${verOnlyTok.token}`, 'Content-Type': 'text/plain' }, body: bytes })).status).toBe(200);
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('files').set({ folder_id: fOther }).where('tenant_id', '=', tenantId).where('id', '=', existingFileId).execute()
    );
    const compMoved = await apiReq({ token: verOnlyTok.token }, 'POST', '/api/files/upload-complete', { operationId: opEdVerId });
    expect(compMoved.status).toBe(403);
    expect(await compMoved.json()).toMatchObject({ code: 'FORBIDDEN' });
    await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.updateTable('files').set({ folder_id: fMain }).where('tenant_id', '=', tenantId).where('id', '=', existingFileId).execute()
    );

    // L4808, L4822 — catch-block fence: revoked different token hitting terminal 401 on open op+session must NOT abort session OR fail upload_operations
    const tokFence2 = await mint(ownUser, ['files:create'], [fMain]);
    const sFenceOpId = crypto.randomUUID();
    const sFence = await openUpload({ token: createTok.token }, { operationId: sFenceOpId });
    const fenceRes = await withRevokeAfterAuth(tokFence2.apiToken.id, () =>
      apiReq({ token: tokFence2.token }, 'POST', '/api/files/upload-complete', { operationId: sFenceOpId, versionId: sFence.versionId })
    );
    expect(fenceRes.status).toBe(401);
    const fenceRow = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.selectFrom('sync_upload_sessions').select('status').where('tenant_id', '=', tenantId).where('id', '=', sFence.versionId).executeTakeFirstOrThrow()
    );
    expect(fenceRow.status).toBe('open');
    const fenceOpRow = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
      tx.selectFrom('upload_operations').select('status').where('tenant_id', '=', tenantId).where('operation_id', '=', sFenceOpId).executeTakeFirstOrThrow()
    );
    expect(fenceOpRow.status).toBe('pending');

    // --- D. content-url & content ---
    // L4997 — out-of-scope content-url -> 404 NOT_FOUND
    const cuOut = await apiReq({ token: contentOtherTok.token }, 'GET', `/api/files/${existingFileId}/content-url?intent=download`);
    expect(cuOut.status).toBe(404);
    expect(await cuOut.json()).toMatchObject({ code: 'NOT_FOUND' });

    // L4987, L4996 — revoked token right after auth on content-url -> 401
    const cuRev = await withRevokeAfterAuth(tokToRevokeContentUrl.apiToken.id, () =>
      apiReq({ token: tokToRevokeContentUrl.token }, 'GET', `/api/files/${existingFileId}/content-url?intent=download`)
    );
    expect(cuRev.status).toBe(401);
    expect(await cuRev.json()).toMatchObject({ code: 'TOKEN_EXPIRED_OR_REVOKED' });

    // L5009 — previewer cannot get download content-url
    const cuPv = await apiReq({ cookie: pvC }, 'GET', `/api/files/${existingFileId}/content-url?intent=download`);
    expect(cuPv.status).toBe(403);
    expect(await cuPv.json()).toMatchObject({ code: 'FORBIDDEN' });

    // L5211 — out-of-scope direct content -> 404 NOT_FOUND
    const cdOut = await apiReq({ token: contentOtherTok.token }, 'GET', `/api/files/${existingFileId}/content?intent=download`);
    expect(cdOut.status).toBe(404);
    expect(await cdOut.json()).toMatchObject({ code: 'NOT_FOUND' });

    // L5201, L5210 — revoked token right after auth on direct content -> 401
    const cdRev = await withRevokeAfterAuth(tokToRevokeContentDirect.apiToken.id, () =>
      apiReq({ token: tokToRevokeContentDirect.token }, 'GET', `/api/files/${existingFileId}/content?intent=download`)
    );
    expect(cdRev.status).toBe(401);
    expect(await cdRev.json()).toMatchObject({ code: 'TOKEN_EXPIRED_OR_REVOKED' });
  });
});
