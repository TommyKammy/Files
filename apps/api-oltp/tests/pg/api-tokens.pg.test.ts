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
import { verifyDeliveryTicket } from '../../src/domain/data-plane-ticket.js';
import { sha256Hex } from '../../src/domain/oidc.js';
import { listApiTokens, revokeApiToken, verifyApiTokenLiveInTx } from '../../src/repositories/api-token-repository.js';
import type { OltpAuthUser } from '../../src/repositories/authorization-repository.js';
import { reauthorizeDelivery } from '../../src/repositories/delivery-repository.js';
import { createFolder, moveFolderSubtree } from '../../src/repositories/folder-repository.js';
import { downloadSyncChunk } from '../../src/repositories/sync-repository.js';
import {
  createFsSyncObjectStore,
  type SyncObjectStore,
} from '../../src/repositories/sync-object-store.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_apitok';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const TICKET_SECRET = 'issue1-data-plane-ticket-secret-32bytes-min!';
const INTERNAL_TOKEN = 'issue1-internal-bearer-token-32bytes-min!!';

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

describe.skipIf(!ADMIN_URL)('Issue #1: Scoped API tokens (0016_api_tokens, FORCE RLS 42 tables, AccessKit v0.1.0)', () => {
  let adminPool: Pool;
  let dbHandle: OltpDbHandle;
  let tempDir: string;
  let syncStore: SyncObjectStore;
  let app: ReturnType<typeof createOltpApp>;

  const tenantA = `tenant-tok-a-${crypto.randomUUID().slice(0, 8)}`;
  const tenantB = `tenant-tok-b-${crypto.randomUUID().slice(0, 8)}`;
  const allTenants = [tenantA, tenantB];

  const userAdminA: OltpAuthUser = {
    id: `admin-a-${crypto.randomUUID().slice(0, 6)}`,
    tenantId: tenantA,
    email: 'admin-a@example.com',
    role: 'sys_admin',
    userType: 'member',
    status: 'active',
  };
  const userEditorA: OltpAuthUser = {
    id: `editor-a-${crypto.randomUUID().slice(0, 6)}`,
    tenantId: tenantA,
    email: 'editor-a@example.com',
    role: 'member',
    userType: 'member',
    status: 'active',
  };
  const userViewerA: OltpAuthUser = {
    id: `viewer-a-${crypto.randomUUID().slice(0, 6)}`,
    tenantId: tenantA,
    email: 'viewer-a@example.com',
    role: 'member',
    userType: 'member',
    status: 'active',
  };
  const userGuestA: OltpAuthUser = {
    id: `guest-a-${crypto.randomUUID().slice(0, 6)}`,
    tenantId: tenantA,
    email: 'guest-a@example.com',
    role: 'member',
    userType: 'guest',
    status: 'active',
  };
  const userAdminB: OltpAuthUser = {
    id: `admin-b-${crypto.randomUUID().slice(0, 6)}`,
    tenantId: tenantB,
    email: 'admin-b@example.com',
    role: 'sys_admin',
    userType: 'member',
    status: 'active',
  };

  let folderAId = '';
  let folderASubId = '';
  let folderBId = '';
  let folderOtherTenantId = '';
  let fileAId = '';
  let fileASubId = '';
  let fileBId = '';
  let fileOtherTenantId = '';
  let fileAContentSha = '';
  const sharedName = 'quarterly-report.txt';

  function sessionHeaders(user: OltpAuthUser): Record<string, string> {
    return {
      'Content-Type': 'application/json',
      'X-Oltp-Tenant-Id': user.tenantId,
      'X-Oltp-User-Id': user.id,
    };
  }

  function bearerHeaders(rawToken: string, extra?: Record<string, string>): Record<string, string> {
    return {
      Authorization: `Bearer ${rawToken}`,
      ...extra,
    };
  }

  async function seedUser(user: OltpAuthUser, displayName: string): Promise<void> {
    await withTenantTransaction(dbHandle.db, user.tenantId, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: user.tenantId, name: user.tenantId, slug: user.tenantId })
        .onConflict((oc) => oc.column('id').doNothing())
        .execute();
      await tx
        .insertInto('users')
        .values({
          id: user.id,
          tenant_id: user.tenantId,
          email: user.email,
          display_name: displayName,
          role: user.role,
          user_type: user.userType,
          status: user.status,
        })
        .onConflict((oc) => oc.columns(['tenant_id', 'id']).doNothing())
        .execute();
    });
  }

  async function grantFolderRole(
    tenantId: string,
    folderId: string,
    userId: string,
    role: 'owner' | 'editor' | 'viewer',
    createdBy: string
  ): Promise<void> {
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('permissions')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantId,
          target_type: 'folder',
          target_id: folderId,
          grantee_type: 'user',
          grantee_id: userId,
          role,
          granted_by: createdBy,
        })
        .onConflict((oc) =>
          oc
            .columns(['tenant_id', 'target_type', 'target_id', 'grantee_type', 'grantee_id'])
            .doUpdateSet({
              role,
              granted_by: createdBy,
              updated_at: sql`now()`,
            })
        )
        .execute();
      await tx
        .updateTable('users')
        .set({ permission_epoch: sql<string>`permission_epoch + 1` })
        .where('tenant_id', '=', tenantId)
        .where('id', '=', userId)
        .execute();
    });
  }

  async function seedFileWithVersion(input: {
    tenantId: string;
    folderId: string;
    name: string;
    content: string;
    createdBy: string;
    version?: string;
  }): Promise<{ fileId: string; sha256: string; objectKey: string }> {
    const fileId = crypto.randomUUID();
    const version = input.version ?? '1';
    const bytes = Buffer.from(input.content, 'utf8');
    const sha256 = await sha256Hex(input.content);
    const objectKey = `tenants/${input.tenantId}/objects/${fileId}/v${version}`;
    await syncStore.putObject(objectKey, bytes);

    await withTenantTransaction(dbHandle.db, input.tenantId, async (tx) => {
      await tx
        .insertInto('files')
        .values({
          id: fileId,
          tenant_id: input.tenantId,
          folder_id: input.folderId,
          name: input.name,
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: String(bytes.byteLength),
          classification: 'internal',
          upload_state: 'active',
          version,
          created_by: input.createdBy,
          updated_by: input.createdBy,
        })
        .execute();
      await tx
        .insertInto('file_objects')
        .values({
          tenant_id: input.tenantId,
          file_id: fileId,
          file_version: version,
          object_key: objectKey,
          content_sha256: sha256,
          size_bytes: String(bytes.byteLength),
          created_by: input.createdBy,
        })
        .execute();
    });
    return { fileId, sha256, objectKey };
  }

  async function issueTokenViaApi(
    issuer: OltpAuthUser,
    body: Record<string, unknown>
  ): Promise<{ status: number; json: Record<string, unknown> }> {
    const res = await app.request('/v1/oltp/api-tokens', {
      method: 'POST',
      headers: sessionHeaders(issuer),
      body: JSON.stringify(body),
    });
    return {
      status: res.status,
      json: (await res.json()) as Record<string, unknown>,
    };
  }

  beforeAll(async () => {
    adminPool = new Pool({ connectionString: ADMIN_URL! });
    await runOltpMigrations(adminPool, { installPgBoss: true });
    await provisionAppRuntimeRole(adminPool, {
      roleName: APP_ROLE,
      password: APP_PASSWORD,
    });
    dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD));
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-apitok-test-'));
    syncStore = createFsSyncObjectStore(tempDir);

    app = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore: syncStore,
      dataPlane: {
        gatewayBaseUrl: 'http://127.0.0.1:18080',
        ticketSecret: TICKET_SECRET,
        internalToken: INTERNAL_TOKEN,
        ticketTtlSeconds: 60,
      },
    });

    await seedUser(userAdminA, 'Admin A');
    await seedUser(userEditorA, 'Editor A');
    await seedUser(userViewerA, 'Viewer A');
    await seedUser(userGuestA, 'Guest A');
    await seedUser(userAdminB, 'Admin B');

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const folderA = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userAdminA.id,
        name: 'FolderA',
        parentId: null,
        idempotencyKey: `init-fa-${crypto.randomUUID()}`,
      });
      folderAId = folderA.folderId;

      const folderASub = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userAdminA.id,
        name: 'FolderASub',
        parentId: folderAId,
        idempotencyKey: `init-fasub-${crypto.randomUUID()}`,
      });
      folderASubId = folderASub.folderId;

      const folderB = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userAdminA.id,
        name: 'FolderB',
        parentId: null,
        idempotencyKey: `init-fb-${crypto.randomUUID()}`,
      });
      folderBId = folderB.folderId;
    });

    await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
      const folderB = await createFolder(tx, {
        tenantId: tenantB,
        actorId: userAdminB.id,
        name: 'FolderOther',
        parentId: null,
        idempotencyKey: `init-fother-${crypto.randomUUID()}`,
      });
      folderOtherTenantId = folderB.folderId;
    });

    // Editor A has editor on FolderA and FolderB (so we can verify token scope restricts to A only!)
    await grantFolderRole(tenantA, folderAId, userEditorA.id, 'editor', userAdminA.id);
    await grantFolderRole(tenantA, folderBId, userEditorA.id, 'editor', userAdminA.id);
    // Viewer A has viewer on FolderA only
    await grantFolderRole(tenantA, folderAId, userViewerA.id, 'viewer', userAdminA.id);

    // Seed identically named files in FolderA, FolderA/Sub, FolderB, and Tenant B
    const fA = await seedFileWithVersion({
      tenantId: tenantA,
      folderId: folderAId,
      name: sharedName,
      content: 'Report v1 content in FolderA',
      createdBy: userAdminA.id,
    });
    fileAId = fA.fileId;
    fileAContentSha = fA.sha256;

    const fASub = await seedFileWithVersion({
      tenantId: tenantA,
      folderId: folderASubId,
      name: sharedName,
      content: 'Report v1 content in FolderASub',
      createdBy: userAdminA.id,
    });
    fileASubId = fASub.fileId;

    const fB = await seedFileWithVersion({
      tenantId: tenantA,
      folderId: folderBId,
      name: sharedName,
      content: 'Report v1 content in FolderB',
      createdBy: userAdminA.id,
    });
    fileBId = fB.fileId;

    const fOther = await seedFileWithVersion({
      tenantId: tenantB,
      folderId: folderOtherTenantId,
      name: sharedName,
      content: 'Report v1 content in TenantB',
      createdBy: userAdminB.id,
    });
    fileOtherTenantId = fOther.fileId;
  });

  afterAll(async () => {
    try {
      for (const t of allTenants) {
        await withTenantTransaction(dbHandle.db, t, async (tx) => {
          await tx.deleteFrom('tenants').where('id', '=', t).execute();
        }).catch(() => undefined);
      }
    } finally {
      await dbHandle.close().catch(() => undefined);
      await adminPool.end().catch(() => undefined);
      if (tempDir) {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    }
  });

  it('Scenario 1: folder A version-metadata-only token allows A list/meta/versions and denies content, write, and management', async () => {
    const minted = await issueTokenViaApi(userAdminA, {
      name: 'FolderA Version Reader',
      purpose: 'Verify archived version metadata',
      scopes: ['folders:read', 'files:metadata:read', 'files:versions:read'],
      folderIds: [folderAId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    expect(minted.status).toBe(201);
    const rawToken = minted.json.token as string;
    const tokenObj = minted.json.apiToken as Record<string, unknown>;
    expect(rawToken.startsWith('fls_')).toBe(true);
    expect(JSON.stringify(tokenObj)).not.toContain(rawToken);
    expect(tokenObj).not.toHaveProperty('tokenHash');

    // Allowed: Folder A children & file A metadata & versions (no object_key or signedUrl leaked)
    const listRes = await app.request(`/api/folders/${folderAId}/children`, {
      headers: bearerHeaders(rawToken),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { files: Array<{ id: string }> };
    expect(listJson.files.map((f) => f.id)).toEqual([fileAId]);

    const metaRes = await app.request(`/api/files/${fileAId}`, {
      headers: bearerHeaders(rawToken),
    });
    expect(metaRes.status).toBe(200);

    const verRes = await app.request(`/api/files/${fileAId}/versions`, {
      headers: bearerHeaders(rawToken),
    });
    expect(verRes.status).toBe(200);
    const verJson = (await verRes.json()) as {
      fileId: string;
      currentVersion: number;
      versions: Array<Record<string, unknown>>;
    };
    expect(verJson.fileId).toBe(fileAId);
    expect(verJson.currentVersion).toBe(1);
    expect(verJson.versions[0]?.contentSha256).toBe(fileAContentSha);
    expect(verJson.versions[0]).not.toHaveProperty('object_key');
    expect(verJson.versions[0]).not.toHaveProperty('objectKey');

    const v1VerRes = await app.request(`/v1/oltp/files/${fileAId}/versions`, {
      headers: bearerHeaders(rawToken),
    });
    expect(v1VerRes.status).toBe(200);

    // Denied: content read, delivery ticket, write, delete, ACL, token self-management
    const deniedCalls: Array<[string, string, Record<string, unknown>?]> = [
      ['GET', `/api/files/${fileAId}/content-url`],
      ['GET', `/api/files/${fileAId}/content`],
      ['POST', `/v1/oltp/files/${fileAId}/delivery-ticket`, { intent: 'download' }],
      ['POST', '/api/files/upload-init', { folderId: folderAId, fileName: 'x.txt', sizeBytes: 1 }],
      ['DELETE', `/api/files/${fileAId}`],
      ['POST', '/api/permissions', { targetType: 'file', targetId: fileAId }],
      ['GET', '/api/api-tokens'],
      ['POST', '/v1/oltp/api-tokens', { name: 'self-mint' }],
      ['GET', '/v1/oltp/storage/stats'],
    ];
    for (const [method, url, body] of deniedCalls) {
      const res = await app.request(url, {
        method,
        headers: bearerHeaders(rawToken, body ? { 'Content-Type': 'application/json' } : undefined),
        body: body ? JSON.stringify(body) : undefined,
      });
      expect(res.status, `${method} ${url}`).toBe(403);
    }

    // Audit records denied attempts without raw token or hash
    const denials = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'api_token.access.denied')
        .where('target_id', '=', tokenObj.id as string)
        .execute()
    );
    expect(denials.length).toBeGreaterThanOrEqual(deniedCalls.length);
    for (const row of denials) {
      const serialized = JSON.stringify(row.metadata_json);
      expect(serialized).not.toContain(rawToken);
      expect(serialized).not.toContain('tokenHash');
    }
  });

  it('Scenario 2: folder A create-only token uploads new file, rejects new_version overwrite and folder B writes', async () => {
    const minted = await issueTokenViaApi(userEditorA, {
      name: 'FolderA Dropzone Creator',
      purpose: 'Create new reports only',
      scopes: ['files:create'],
      folderIds: [folderAId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    expect(minted.status).toBe(201);
    const rawToken = minted.json.token as string;

    const payload = Buffer.from('new report bytes', 'utf8');
    const initRes = await app.request('/api/files/upload-init', {
      method: 'POST',
      headers: bearerHeaders(rawToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        folderId: folderAId,
        fileName: 'created-by-token.txt',
        mimeType: 'text/plain',
        sizeBytes: payload.byteLength,
      }),
    });
    expect(initRes.status).toBe(200);
    const initJson = (await initRes.json()) as { versionId: string; uploadUrl: string };

    const putRes = await app.request(initJson.uploadUrl, {
      method: 'PUT',
      headers: bearerHeaders(rawToken, { 'Content-Type': 'text/plain' }),
      body: payload,
    });
    expect(putRes.status).toBe(200);

    const completeRes = await app.request('/api/files/upload-complete', {
      method: 'POST',
      headers: bearerHeaders(rawToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ versionId: initJson.versionId }),
    });
    expect(completeRes.status).toBe(201);

    // Reject new_version overwrite of existing file in FolderA
    const overwriteRes = await app.request('/api/files/upload-init', {
      method: 'POST',
      headers: bearerHeaders(rawToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        folderId: folderAId,
        fileName: sharedName,
        mimeType: 'text/plain',
        sizeBytes: payload.byteLength,
        conflictPolicy: 'new_version',
      }),
    });
    expect(overwriteRes.status).toBe(403);
    expect(((await overwriteRes.json()) as { code: string }).code).toBe('TOKEN_SCOPE_INSUFFICIENT');

    // Reject saving to sibling FolderB (indistinguishable 404)
    const otherFolderRes = await app.request('/api/files/upload-init', {
      method: 'POST',
      headers: bearerHeaders(rawToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        folderId: folderBId,
        fileName: 'escape.txt',
        mimeType: 'text/plain',
        sizeBytes: payload.byteLength,
      }),
    });
    expect(otherFolderRes.status).toBe(404);
  });

  it('Scenario 3: sibling folder and cross-tenant same-name files do not leak in search counts, direct reads, or subfolder boundary', async () => {
    const strictTokenRes = await issueTokenViaApi(userAdminA, {
      name: 'FolderA NoSub Search',
      scopes: ['folders:read', 'files:metadata:read', 'files:versions:read', 'search:read'],
      folderIds: [folderAId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    expect(strictTokenRes.status).toBe(201);
    const strictToken = strictTokenRes.json.token as string;

    // Search counts strictly FolderA only (excludes FolderASub, FolderB, and TenantB)
    const searchStrict = await app.request(`/v1/oltp/files/search?q=quarterly-report`, {
      headers: bearerHeaders(strictToken),
    });
    expect(searchStrict.status).toBe(200);
    const searchStrictJson = (await searchStrict.json()) as {
      totalCount: number;
      items: Array<{ id: string }>;
    };
    expect(searchStrictJson.totalCount).toBe(1);
    expect(searchStrictJson.items.map((i) => i.id)).toEqual([fileAId]);

    // Direct reference to FolderASub, FolderB, TenantB all return identical 404
    for (const deniedFileId of [fileASubId, fileBId, fileOtherTenantId]) {
      const meta = await app.request(`/api/files/${deniedFileId}`, {
        headers: bearerHeaders(strictToken),
      });
      expect(meta.status).toBe(404);
      const ver = await app.request(`/api/files/${deniedFileId}/versions`, {
        headers: bearerHeaders(strictToken),
      });
      expect(ver.status).toBe(404);
    }

    // With includeSubfolders: true, FolderA + FolderASub are visible (2), still excluding FolderB & TenantB
    const subTokenRes = await issueTokenViaApi(userAdminA, {
      name: 'FolderA WithSub Search',
      scopes: ['folders:read', 'search:read'],
      folderIds: [folderAId],
      includeSubfolders: true,
      expiresInDays: 7,
    });
    expect(subTokenRes.status).toBe(201);
    const subToken = subTokenRes.json.token as string;
    const searchSub = await app.request(`/v1/oltp/files/search?q=quarterly-report`, {
      headers: bearerHeaders(subToken),
    });
    expect(searchSub.status).toBe(200);
    const searchSubJson = (await searchSub.json()) as {
      totalCount: number;
      items: Array<{ id: string }>;
    };
    expect(searchSubJson.totalCount).toBe(2);
    expect(searchSubJson.items.map((i) => i.id).sort()).toEqual([fileAId, fileASubId].sort());
  });

  it('Scenario 4: mid-transfer folder move, issuer downgrade, and token revocation block commit/reauthz and reclaim staged chunks', async () => {
    // Prepare a dedicated subtree folder inside FolderA to move out to FolderB mid-upload
    let movableFolderId = '';
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const created = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userAdminA.id,
        name: `Movable-${crypto.randomUUID().slice(0, 6)}`,
        parentId: folderAId,
        idempotencyKey: `mv-sub-${crypto.randomUUID()}`,
      });
      movableFolderId = created.folderId;
    });

    const uploadTokenRes = await issueTokenViaApi(userAdminA, {
      name: 'Movable Subtree Uploader',
      scopes: ['files:create', 'files:content:read'],
      folderIds: [folderAId],
      includeSubfolders: true,
      expiresInDays: 7,
    });
    expect(uploadTokenRes.status).toBe(201);
    const uploadToken = uploadTokenRes.json.token as string;
    const uploadTokenId = (uploadTokenRes.json.apiToken as { id: string }).id;

    // 4a. Start upload in Movable -> PUT bytes -> move Movable under FolderB -> commit must fail & reclaim chunks
    const bytes1 = Buffer.from('staged payload before move', 'utf8');
    const init1 = await app.request('/api/files/upload-init', {
      method: 'POST',
      headers: bearerHeaders(uploadToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        folderId: movableFolderId,
        fileName: 'moved-mid-upload.txt',
        sizeBytes: bytes1.byteLength,
      }),
    });
    expect(init1.status).toBe(200);
    const init1Json = (await init1.json()) as { versionId: string; uploadUrl: string };
    expect(
      (
        await app.request(init1Json.uploadUrl, {
          method: 'PUT',
          headers: bearerHeaders(uploadToken, { 'Content-Type': 'text/plain' }),
          body: bytes1,
        })
      ).status
    ).toBe(200);
    const sessionDir1 = path.join(tempDir, '_chunks', tenantA, init1Json.versionId);
    expect(fs.existsSync(sessionDir1)).toBe(true);

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await moveFolderSubtree(tx, {
        tenantId: tenantA,
        actorId: userAdminA.id,
        folderId: movableFolderId,
        targetParentId: folderBId,
        expectedVersion: 1,
        idempotencyKey: `mv-out-${crypto.randomUUID()}`,
      });
    });

    const commit1 = await app.request('/api/files/upload-complete', {
      method: 'POST',
      headers: bearerHeaders(uploadToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ versionId: init1Json.versionId }),
    });
    expect(commit1.status).toBe(403);
    expect(((await commit1.json()) as { code: string }).code).toBe('TOKEN_FOLDER_OUT_OF_SCOPE');
    expect(fs.existsSync(sessionDir1)).toBe(false);

    // 4b. Issue a delivery ticket with uploadToken, then revoke the token -> gateway reauthorize rejects!
    const ticketRes = await app.request(`/v1/oltp/files/${fileAId}/delivery-ticket`, {
      method: 'POST',
      headers: bearerHeaders(uploadToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ intent: 'download' }),
    });
    expect(ticketRes.status).toBe(201);
    const ticketJson = (await ticketRes.json()) as { ticket: string };
    const verified = verifyDeliveryTicket(ticketJson.ticket, TICKET_SECRET);
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;
    expect(verified.payload.apiTokenId).toBe(uploadTokenId);

    const revokeRes = await app.request(`/v1/oltp/api-tokens/${uploadTokenId}`, {
      method: 'DELETE',
      headers: sessionHeaders(userAdminA),
    });
    expect(revokeRes.status).toBe(200);

    const revokeAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'api_token.revoked')
        .where('target_id', '=', uploadTokenId)
        .execute()
    );
    expect(revokeAudit).toHaveLength(1);
    expect(revokeAudit[0]?.status).toBe('allowed');

    const reauthzDecision = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      reauthorizeDelivery(tx, {
        ticketJti: verified.payload.jti,
        tenantId: verified.payload.tenantId,
        actorId: verified.payload.actorId,
        fileId: verified.payload.fileId,
        fileVersion: verified.payload.fileVersion,
        authzEpoch: verified.payload.authzEpoch,
        intent: verified.payload.intent,
        apiTokenId: verified.payload.apiTokenId,
      })
    );
    expect(reauthzDecision.allowed).toBe(false);

    // 4c. Issuer permission downgrade (editor -> viewer) mid-upload aborts commit & reclaims chunks
    const downgradeUser: OltpAuthUser = {
      id: `downgrade-${crypto.randomUUID().slice(0, 6)}`,
      tenantId: tenantA,
      email: 'downgrade@example.com',
      role: 'member',
      userType: 'member',
      status: 'active',
    };
    await seedUser(downgradeUser, 'Downgrade User');
    await grantFolderRole(tenantA, folderAId, downgradeUser.id, 'editor', userAdminA.id);

    const dgTokenRes = await issueTokenViaApi(downgradeUser, {
      name: 'Downgrade Uploader',
      scopes: ['files:create'],
      folderIds: [folderAId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    expect(dgTokenRes.status).toBe(201);
    const dgToken = dgTokenRes.json.token as string;

    const bytes2 = Buffer.from('staged payload before downgrade', 'utf8');
    const init2 = await app.request('/api/files/upload-init', {
      method: 'POST',
      headers: bearerHeaders(dgToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        folderId: folderAId,
        fileName: 'downgraded-upload.txt',
        sizeBytes: bytes2.byteLength,
      }),
    });
    expect(init2.status).toBe(200);
    const init2Json = (await init2.json()) as { versionId: string; uploadUrl: string };
    expect(
      (
        await app.request(init2Json.uploadUrl, {
          method: 'PUT',
          headers: bearerHeaders(dgToken, { 'Content-Type': 'text/plain' }),
          body: bytes2,
        })
      ).status
    ).toBe(200);
    const sessionDir2 = path.join(tempDir, '_chunks', tenantA, init2Json.versionId);
    expect(fs.existsSync(sessionDir2)).toBe(true);

    // Downgrade editor -> viewer
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .updateTable('permissions')
        .set({ role: 'viewer' })
        .where('tenant_id', '=', tenantA)
        .where('target_type', '=', 'folder')
        .where('target_id', '=', folderAId)
        .where('grantee_id', '=', downgradeUser.id)
        .execute();
      await tx
        .updateTable('users')
        .set({ permission_epoch: sql<string>`permission_epoch + 1` })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', downgradeUser.id)
        .execute();
    });

    const commit2 = await app.request('/api/files/upload-complete', {
      method: 'POST',
      headers: bearerHeaders(dgToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ versionId: init2Json.versionId }),
    });
    expect(commit2.status).toBe(409);
    expect(((await commit2.json()) as { code: string }).code).toBe('AUTHZ_EPOCH_STALE');
    expect(fs.existsSync(sessionDir2)).toBe(false);
  });

  it('Scenario 5: issuer escalation does not widen token, rotation invalidates old token, guest & over-scoped issuance denied, AccessKit omits tokenHash', async () => {
    // Viewer cannot mint files:create token on folder A
    const overScoped = await issueTokenViaApi(userViewerA, {
      name: 'Should Fail',
      scopes: ['files:create'],
      folderIds: [folderAId],
      expiresInDays: 7,
    });
    expect(overScoped.status).toBe(403);

    // Guest cannot mint, list, or revoke API tokens (AccessKit mandatoryDenies + host guard)
    const guestMint = await issueTokenViaApi(userGuestA, {
      name: 'Guest Fail',
      scopes: ['folders:read'],
      folderIds: [folderAId],
      expiresInDays: 7,
    });
    expect(guestMint.status).toBe(403);
    const guestList = await app.request('/v1/oltp/api-tokens', { headers: sessionHeaders(userGuestA) });
    expect(guestList.status).toBe(403);

    // Viewer mints narrow versions-only token
    const narrowRes = await issueTokenViaApi(userViewerA, {
      name: 'Viewer Narrow Token',
      scopes: ['files:versions:read'],
      folderIds: [folderAId],
      expiresInDays: 7,
    });
    expect(narrowRes.status).toBe(201);
    const oldToken = narrowRes.json.token as string;
    const oldTokenId = (narrowRes.json.apiToken as { id: string }).id;

    // Promote viewer -> owner and member -> sys_admin
    await grantFolderRole(tenantA, folderAId, userViewerA.id, 'owner', userAdminA.id);
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .updateTable('users')
        .set({ role: 'sys_admin' })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', userViewerA.id)
        .execute();
    });

    // Existing token STILL cannot download content or delete or access admin routes
    expect(
      (
        await app.request(`/api/files/${fileAId}/content-url`, {
          headers: bearerHeaders(oldToken),
        })
      ).status
    ).toBe(403);
    expect(
      (
        await app.request(`/api/files/${fileAId}/versions`, {
          headers: bearerHeaders(oldToken),
        })
      ).status
    ).toBe(200);

    // Rotate token -> old token immediately returns 401, new token works
    const promotedViewer: OltpAuthUser = { ...userViewerA, role: 'sys_admin' };
    const rotateRes = await app.request(`/v1/oltp/api-tokens/${oldTokenId}/rotate`, {
      method: 'POST',
      headers: sessionHeaders(promotedViewer),
    });
    expect(rotateRes.status).toBe(200);
    const rotateJson = (await rotateRes.json()) as { token: string; revokedTokenId: string };
    expect(rotateJson.revokedTokenId).toBe(oldTokenId);

    expect(
      (
        await app.request(`/api/files/${fileAId}/versions`, {
          headers: bearerHeaders(oldToken),
        })
      ).status
    ).toBe(401);
    expect(
      (
        await app.request(`/api/files/${fileAId}/versions`, {
          headers: bearerHeaders(rotateJson.token),
        })
      ).status
    ).toBe(200);

    // AccessKit listPresenterOf never exposes tokenHash
    const listed = await listApiTokens(dbHandle.db, promotedViewer);
    expect(listed.tokens.length).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(listed)).not.toContain('tokenHash');
    expect(JSON.stringify(listed)).not.toContain('token_hash');
    expect(JSON.stringify(listed)).not.toContain(oldToken);
    expect(JSON.stringify(listed)).not.toContain(rotateJson.token);

    // Lifecycle audit_logs rows persisted for tokens created and rotated in this scenario
    const createdAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'api_token.created')
        .where('target_id', '=', oldTokenId)
        .execute()
    );
    expect(createdAudit).toHaveLength(1);
    expect(createdAudit[0]?.status).toBe('allowed');

    const rotatedAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'api_token.rotated')
        .where(sql`metadata_json->>'revokedTokenId'`, '=', oldTokenId)
        .execute()
    );
    expect(rotatedAudit).toHaveLength(1);
    expect(rotatedAudit[0]?.status).toBe('allowed');
  });

  it('Scenario 6 (Plan A regressions): owner-only rotate, expired rotate 409, folders:read children isolation, FK ON DELETE SET NULL, soft-deleted intermediate subfolder, sync upload scope/oracle, parentName leak, quarantine block, and non-fls Bearer 401', async () => {
    // H-1: Admin cannot rotate another user's token (returns 404), but can revoke it
    const memberTokRes = await issueTokenViaApi(userEditorA, {
      name: 'Member Self-Rotate Only',
      scopes: ['folders:read'],
      folderIds: [folderAId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    expect(memberTokRes.status).toBe(201);
    const memberTok = memberTokRes.json.token as string;
    const memberTokId = (memberTokRes.json.apiToken as { id: string }).id;

    const adminRotateRes = await app.request(`/v1/oltp/api-tokens/${memberTokId}/rotate`, {
      method: 'POST',
      headers: sessionHeaders(userAdminA),
    });
    expect(adminRotateRes.status).toBe(404);

    // H-2 + Codex P2: folders:read-only token lists FolderA on folder endpoints, while children leaks ZERO file metadata
    const oltpFoldersRes = await app.request('/v1/oltp/folders', {
      headers: bearerHeaders(memberTok),
    });
    expect(oltpFoldersRes.status).toBe(200);
    const oltpFoldersJson = (await oltpFoldersRes.json()) as { items: Array<{ id: string }> };
    expect(oltpFoldersJson.items.map((f) => f.id)).toContain(folderAId);

    const rootsRes = await app.request('/api/folders/roots', {
      headers: bearerHeaders(memberTok),
    });
    expect(rootsRes.status).toBe(200);
    const rootsJson = (await rootsRes.json()) as { folders: Array<{ id: string }> };
    expect(rootsJson.folders.map((f) => f.id)).toContain(folderAId);

    const childrenRes = await app.request(`/api/folders/${folderAId}/children`, {
      headers: bearerHeaders(memberTok),
    });
    expect(childrenRes.status).toBe(200);
    const childrenJson = (await childrenRes.json()) as { files: unknown[] };
    expect(childrenJson.files).toEqual([]);

    // M-1: Rotating an expired token returns 409 API_TOKEN_EXPIRED
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await sql`
        UPDATE api_tokens
           SET created_at = now() - interval '10 days',
               expires_at = now() - interval '1 day'
         WHERE tenant_id = ${tenantA}
           AND id = ${memberTokId}
      `.execute(tx);
    });
    const expiredRotate = await app.request(`/v1/oltp/api-tokens/${memberTokId}/rotate`, {
      method: 'POST',
      headers: sessionHeaders(userEditorA),
    });
    expect(expiredRotate.status).toBe(409);
    expect(((await expiredRotate.json()) as { code: string }).code).toBe('API_TOKEN_EXPIRED');

    // H-3: Deleting a revoked_by user and a rotated_from token sets columns to NULL without tenant_id NOT NULL failure
    const ephemeralUserId = `ephem-${crypto.randomUUID().slice(0, 6)}`;
    const ephemeralUser: OltpAuthUser = {
      id: ephemeralUserId,
      tenantId: tenantA,
      email: `${ephemeralUserId}@example.com`,
      role: 'sys_admin',
      userType: 'member',
      status: 'active',
    };
    await seedUser(ephemeralUser, 'Ephemeral Admin');
    const revokeByEphem = await app.request(`/v1/oltp/api-tokens/${memberTokId}`, {
      method: 'DELETE',
      headers: sessionHeaders(ephemeralUser),
    });
    expect(revokeByEphem.status).toBe(200);
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .deleteFrom('users')
        .where('tenant_id', '=', tenantA)
        .where('id', '=', ephemeralUserId)
        .execute();
      const row = await tx
        .selectFrom('api_tokens')
        .select(['tenant_id', 'revoked_by'])
        .where('tenant_id', '=', tenantA)
        .where('id', '=', memberTokId)
        .executeTakeFirstOrThrow();
      expect(row.tenant_id).toBe(tenantA);
      expect(row.revoked_by).toBeNull();
    });

    const rotOrigRes = await issueTokenViaApi(userAdminA, {
      name: 'Rotate Chain Parent',
      scopes: ['folders:read'],
      folderIds: [folderAId],
      expiresInDays: 7,
    });
    const rotOrigId = (rotOrigRes.json.apiToken as { id: string }).id;
    const rotNextRes = await app.request(`/v1/oltp/api-tokens/${rotOrigId}/rotate`, {
      method: 'POST',
      headers: sessionHeaders(userAdminA),
    });
    expect(rotNextRes.status).toBe(200);
    const rotNextId = ((await rotNextRes.json()) as { apiToken: { id: string } }).apiToken.id;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .deleteFrom('api_tokens')
        .where('tenant_id', '=', tenantA)
        .where('id', '=', rotOrigId)
        .execute();
      const nextRow = await tx
        .selectFrom('api_tokens')
        .select(['tenant_id', 'rotated_from_id'])
        .where('tenant_id', '=', tenantA)
        .where('id', '=', rotNextId)
        .executeTakeFirstOrThrow();
      expect(nextRow.tenant_id).toBe(tenantA);
      expect(nextRow.rotated_from_id).toBeNull();
    });

    // H-4: includeSubfolders:true rejects soft-deleted intermediate folder & leaf on verifyApiTokenLiveInTx & authz/check
    let midFolderId = '';
    let leafFolderId = '';
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const mid = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userAdminA.id,
        name: `MidDel-${crypto.randomUUID().slice(0, 6)}`,
        parentId: folderAId,
        idempotencyKey: `mid-${crypto.randomUUID()}`,
      });
      midFolderId = mid.folderId;
      const leaf = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userAdminA.id,
        name: `LeafDel-${crypto.randomUUID().slice(0, 6)}`,
        parentId: midFolderId,
        idempotencyKey: `leaf-${crypto.randomUUID()}`,
      });
      leafFolderId = leaf.folderId;
      await tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', midFolderId)
        .execute();
    });
    const subTokRes = await issueTokenViaApi(userAdminA, {
      name: 'Subtree Checker',
      scopes: ['folders:read'],
      folderIds: [folderAId],
      includeSubfolders: true,
      expiresInDays: 7,
    });
    const subTok = subTokRes.json.token as string;
    const subTokId = (subTokRes.json.apiToken as { id: string }).id;
    const liveLeaf = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      verifyApiTokenLiveInTx(tx, {
        tenantId: tenantA,
        tokenId: subTokId,
        userId: userAdminA.id,
        requiredScope: 'folders:read',
        folderId: leafFolderId,
      })
    );
    expect(liveLeaf.ok).toBe(false);
    const authzMid = await app.request('/v1/oltp/authz/check', {
      method: 'POST',
      headers: bearerHeaders(subTok, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ targetType: 'folder', targetId: midFolderId }),
    });
    expect(authzMid.status).toBe(404);

    // H-5: files:create-only token works on /v1/oltp/sync/uploads/* & blocks includeSubfolders:false subfolder probe
    const syncCreatorRes = await issueTokenViaApi(userAdminA, {
      name: 'Sync Create Only',
      scopes: ['files:create'],
      folderIds: [folderAId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    expect(syncCreatorRes.status).toBe(201);
    const syncCreatorTok = syncCreatorRes.json.token as string;

    const probeSub = await app.request('/v1/oltp/sync/uploads/init', {
      method: 'POST',
      headers: bearerHeaders(syncCreatorTok, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        folderId: folderAId,
        relativePath: 'FolderASub/secret.txt',
        totalSizeBytes: 5,
        chunkSizeBytes: 1024 * 1024,
        chunkCount: 1,
        expectedSha256: await sha256Hex('hello'),
        mimeType: 'text/plain',
      }),
    });
    expect(probeSub.status).toBe(403);
    expect(((await probeSub.json()) as { code: string }).code).toBe('TOKEN_FOLDER_OUT_OF_SCOPE');

    const syncBytes = Buffer.from('sync create only payload', 'utf8');
    const syncSha = await sha256Hex(syncBytes.toString('utf8'));
    const syncInit = await app.request('/v1/oltp/sync/uploads/init', {
      method: 'POST',
      headers: bearerHeaders(syncCreatorTok, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        folderId: folderAId,
        relativePath: `sync-create-${crypto.randomUUID().slice(0, 6)}.txt`,
        totalSizeBytes: syncBytes.byteLength,
        chunkSizeBytes: 1024 * 1024,
        chunkCount: 1,
        expectedSha256: syncSha,
        mimeType: 'text/plain',
      }),
    });
    expect(syncInit.status).toBe(201);
    const syncInitJson = (await syncInit.json()) as { sessionId: string };
    const syncPut = await app.request(
      `/v1/oltp/sync/uploads/${syncInitJson.sessionId}/chunks/0`,
      {
        method: 'PUT',
        headers: bearerHeaders(syncCreatorTok, {
          'Content-Type': 'application/octet-stream',
          'X-Chunk-Sha256': syncSha,
        }),
        body: syncBytes,
      }
    );
    expect(syncPut.status).toBe(200);
    const syncCommit = await app.request(
      `/v1/oltp/sync/uploads/${syncInitJson.sessionId}/commit`,
      {
        method: 'POST',
        headers: bearerHeaders(syncCreatorTok),
      }
    );
    expect(syncCommit.status).toBe(200);

    // M-4: GET /api/search?type=folder hides out-of-scope parent folder name
    const searchSubTokRes = await issueTokenViaApi(userAdminA, {
      name: 'Subfolder Searcher',
      scopes: ['search:read'],
      folderIds: [folderASubId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    const searchSubTok = searchSubTokRes.json.token as string;
    const searchParentRes = await app.request('/api/search?q=FolderASub&type=folder', {
      headers: bearerHeaders(searchSubTok),
    });
    expect(searchParentRes.status).toBe(200);
    const searchParentJson = (await searchParentRes.json()) as {
      folders: Array<{ id: string; parentName: string | null }>;
    };
    const foundSub = searchParentJson.folders.find((f) => f.id === folderASubId);
    expect(foundSub?.parentName).toBeNull();

    // M-5: Admin-owned files:content:read API token cannot preview quarantined file
    const adminContentTokRes = await issueTokenViaApi(userAdminA, {
      name: 'Admin Content Tok',
      scopes: ['files:content:read'],
      folderIds: [folderAId],
      expiresInDays: 7,
    });
    const adminContentTok = adminContentTokRes.json.token as string;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('file_tags')
        .values({
          tenant_id: tenantA,
          file_id: fileAId,
          tag: 'quarantined',
          applied_by: userAdminA.id,
          operation_id: null,
        })
        .execute();
    });
    try {
      const qTicket = await app.request(`/v1/oltp/files/${fileAId}/delivery-ticket`, {
        method: 'POST',
        headers: bearerHeaders(adminContentTok, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ intent: 'preview' }),
      });
      expect(qTicket.status).toBe(403);
      expect(((await qTicket.json()) as { code: string }).code).toBe('FILE_QUARANTINED');
    } finally {
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await tx
          .deleteFrom('file_tags')
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', fileAId)
          .where('tag', '=', 'quarantined')
          .execute();
      });
    }

    // L-4: Non-fls Authorization: Bearer header returns 401 fail-closed
    const badBearer = await app.request('/v1/oltp/folders', {
      headers: { Authorization: 'Bearer not_an_fls_token' },
    });
    expect(badBearer.status).toBe(401);
    const badBearerBff = await app.request('/api/folders/roots', {
      headers: { Authorization: 'Bearer not_an_fls_token' },
    });
    expect(badBearerBff.status).toBe(401);
  });

  it('Scenario 7 (Codex PR #42 regressions): out-of-scope token cannot abort another credential session, and FOR SHARE serializes live verification with revocation', async () => {
    const tokARes = await issueTokenViaApi(userAdminA, {
      name: 'FolderA Uploader',
      scopes: ['files:create'],
      folderIds: [folderAId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    const tokBRes = await issueTokenViaApi(userAdminA, {
      name: 'FolderB Uploader',
      scopes: ['files:create'],
      folderIds: [folderBId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    expect(tokARes.status).toBe(201);
    expect(tokBRes.status).toBe(201);
    const tokA = tokARes.json.token as string;
    const tokB = tokBRes.json.token as string;
    const tokBId = (tokBRes.json.apiToken as { id: string }).id;

    // Create an open upload session in FolderB bound to tokB and upload chunk 0
    const payload = Buffer.from('folder B protected upload payload', 'utf8');
    const sha = await sha256Hex(payload.toString('utf8'));
    const initB = await app.request('/v1/oltp/sync/uploads/init', {
      method: 'POST',
      headers: bearerHeaders(tokB, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        folderId: folderBId,
        relativePath: `protected-${crypto.randomUUID().slice(0, 6)}.txt`,
        totalSizeBytes: payload.byteLength,
        chunkSizeBytes: 1024 * 1024,
        chunkCount: 1,
        expectedSha256: sha,
        mimeType: 'text/plain',
      }),
    });
    expect(initB.status).toBe(201);
    const { sessionId: sessionBId } = (await initB.json()) as { sessionId: string };
    expect(
      (
        await app.request(`/v1/oltp/sync/uploads/${sessionBId}/chunks/0`, {
          method: 'PUT',
          headers: bearerHeaders(tokB, {
            'Content-Type': 'application/octet-stream',
            'X-Chunk-Sha256': sha,
          }),
          body: payload,
        })
      ).status
    ).toBe(200);

    // tokA (same user, scoped to FolderA) attempts chunk PUT and commit on FolderB session -> 403 and sessionB MUST stay open!
    const hijackPut = await app.request(`/v1/oltp/sync/uploads/${sessionBId}/chunks/0`, {
      method: 'PUT',
      headers: bearerHeaders(tokA, {
        'Content-Type': 'application/octet-stream',
        'X-Chunk-Sha256': sha,
      }),
      body: payload,
    });
    expect(hijackPut.status).toBe(403);
    const hijackCommit = await app.request(`/v1/oltp/sync/uploads/${sessionBId}/commit`, {
      method: 'POST',
      headers: bearerHeaders(tokA),
    });
    expect(hijackCommit.status).toBe(403);

    const sessionRow = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('sync_upload_sessions')
        .select(['status', 'api_token_id'])
        .where('tenant_id', '=', tenantA)
        .where('id', '=', sessionBId)
        .executeTakeFirstOrThrow()
    );
    expect(sessionRow.status).toBe('open');
    expect(sessionRow.api_token_id).toBe(tokBId);

    // tokB can still commit its intact session
    const commitB = await app.request(`/v1/oltp/sync/uploads/${sessionBId}/commit`, {
      method: 'POST',
      headers: bearerHeaders(tokB),
    });
    expect(commitB.status).toBe(200);

    // Codex P1: verifyApiTokenLiveInTx(..., lockMode: 'share') blocks concurrent revokeApiToken until tx commits
    let releaseHolder!: () => void;
    let holderAcquired!: () => void;
    const holderReady = new Promise<void>((r) => {
      holderAcquired = r;
    });
    const holderGate = new Promise<void>((r) => {
      releaseHolder = r;
    });

    let revokeFinished = false;
    const holderPromise = withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const verified = await verifyApiTokenLiveInTx(tx, {
        tenantId: tenantA,
        tokenId: tokBId,
        userId: userAdminA.id,
        requiredScope: 'files:create',
        folderId: folderBId,
        lockMode: 'share',
      });
      expect(verified.ok).toBe(true);
      holderAcquired();
      await holderGate;
    });

    await holderReady;
    const revokePromise = revokeApiToken(dbHandle.db, userAdminA, tokBId, {}).then((res) => {
      revokeFinished = true;
      return res;
    });
    await new Promise((r) => setTimeout(r, 150));
    expect(revokeFinished).toBe(false);

    releaseHolder();
    await holderPromise;
    await revokePromise;
    expect(revokeFinished).toBe(true);

    const postRevoke = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      verifyApiTokenLiveInTx(tx, {
        tenantId: tenantA,
        tokenId: tokBId,
        userId: userAdminA.id,
        requiredScope: 'files:create',
        folderId: folderBId,
        lockMode: 'share',
      })
    );
    expect(postRevoke.ok).toBe(false);
    if (!postRevoke.ok) {
      expect(postRevoke.code).toBe('TOKEN_EXPIRED_OR_REVOKED');
    }

    // Codex PR #42 round 2 P1: direct content-delivery paths (downloadSyncChunk & fallback /api/files/:fileId/content)
    // hold FOR SHARE on api_tokens and serialize with revokeApiToken.
    const dlTokRes = await issueTokenViaApi(userAdminA, {
      name: 'Direct Content Serialization Token',
      scopes: ['files:content:read'],
      folderIds: [folderAId],
      includeSubfolders: false,
      expiresInDays: 7,
    });
    expect(dlTokRes.status).toBe(201);
    const dlTok = dlTokRes.json.token as string;
    const dlTokId = (dlTokRes.json.apiToken as { id: string }).id;
    const dlUser: OltpAuthUser = {
      ...userAdminA,
      apiToken: {
        id: dlTokId,
        tokenPrefix: dlTok.slice(0, 12),
        scopes: ['files:content:read'],
        folderIds: [folderAId],
        includeSubfolders: false,
        expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
      },
    };

    let dlRevokeDone = false;
    let dlRevokePromise!: Promise<unknown>;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const chunk = await downloadSyncChunk(tx, dlUser, syncStore, {
        fileId: fileAId,
        offset: 0,
        length: 64,
      });
      expect(chunk.bytes.byteLength).toBeGreaterThan(0);
      dlRevokePromise = revokeApiToken(dbHandle.db, userAdminA, dlTokId, {}).then((r) => {
        dlRevokeDone = true;
        return r;
      });
      await new Promise((r) => setTimeout(r, 150));
      expect(dlRevokeDone).toBe(false);
    });
    await dlRevokePromise;
    expect(dlRevokeDone).toBe(true);

    // After revocation commits, direct /api/files/:fileId/content without gateway refuses immediately
    const noGwApp = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore: syncStore,
    });
    const deniedDirect = await noGwApp.request(`/api/files/${fileAId}/content?intent=download`, {
      headers: bearerHeaders(dlTok),
    });
    expect(deniedDirect.status).toBe(401);
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        downloadSyncChunk(tx, dlUser, syncStore, { fileId: fileAId, offset: 0, length: 64 })
      )
    ).rejects.toMatchObject({ code: 'TOKEN_EXPIRED_OR_REVOKED' });
  });
});
