import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
let vrAuthorizeCallCount = 0;
let forceVrAuthorizeDenyAfterCount: number | null = null;
let forceVrProtectReadFail = false;
vi.mock('@accesskit/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@accesskit/core')>();
  return {
    ...actual,
    authorize: (...args: Parameters<typeof actual.authorize>) => {
      const req = args[1] as { action?: string } | undefined;
      if (forceVrAuthorizeDenyAfterCount !== null && req?.action === 'version_retention_read') {
        const idx = vrAuthorizeCallCount++;
        if (idx >= forceVrAuthorizeDenyAfterCount) {
          return {
            outcome: 'deny',
            reasonCode: 'SIMULATED_VR_AUTHZ_DENY',
            allowedFields: [],
          } as unknown as ReturnType<typeof actual.authorize>;
        }
      }
      return actual.authorize(...args);
    },
  };
});
vi.mock('@accesskit/protector-json', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@accesskit/protector-json')>();
  return {
    ...actual,
    protectRead: (...args: Parameters<typeof actual.protectRead>) => {
      if (forceVrProtectReadFail) {
        forceVrProtectReadFail = false;
        return {
          status: 'rejected',
          reasonCode: 'SIMULATED_VR_PROTECT_FAIL',
        } as unknown as ReturnType<typeof actual.protectRead>;
      }
      return actual.protectRead(...args);
    },
  };
});
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { createApiToken } from '../../src/repositories/api-token-repository.js';
import { manualClassifyFile } from '../../src/repositories/ai-governance-repository.js';
import type { OltpAuthUser } from '../../src/repositories/authorization-repository.js';
import { purgeTrashedFileInTx } from '../../src/repositories/cas-repository.js';
import { createFolder, moveFolderSubtree } from '../../src/repositories/folder-repository.js';
import { createFsSyncObjectStore } from '../../src/repositories/sync-object-store.js';
import {
  backfillVersionRetentions,
  executeBulkOrFolderPurge,
  getFileVersionMetadata,
  getPurgeJob,
  listFileVersionsWithRetention,
  previewFileVersionRestore,
  previewTrashRestore,
  pruneOldFileVersions,
  restoreFileVersion,
  restoreFromTrash,
  runScheduledTrashPurgeCycle,
} from '../../src/repositories/version-retention-repository.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_ver_ret';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

const describePg = ADMIN_URL ? describe : describe.skip;

describePg('Issue #4: per-version retention snapshots, verified restore, and unified purge control (PG + FORCE RLS)', () => {
  let adminPool: Pool;
  let dbHandle: OltpDbHandle;
  let tempDir: string;
  let syncObjectStore: ReturnType<typeof createFsSyncObjectStore>;

  const tenantA = `tenant-vr-a-${crypto.randomUUID().slice(0, 8)}`;
  const tenantB = `tenant-vr-b-${crypto.randomUUID().slice(0, 8)}`;
  const adminA = 'u-vr-admin-a';
  const memberA = 'u-vr-member-a';
  const viewerA = 'u-vr-viewer-a';
  const adminB = 'u-vr-admin-b';

  let readOnlyToken = '';
  let folderProtectedId = '';
  let folderMixedParentId = '';
  let folderMixedChildId = '';
  let folderDestId = '';
  let app: ReturnType<typeof createOltpApp>;

  async function uploadViaSync(
    userId: string,
    folderId: string,
    name: string,
    bytes: Buffer,
    expected?: { fileId: string; version: string }
  ): Promise<{ fileId: string; version: string; versionId: string }> {
    const initRes = await app.request('/v1/oltp/sync/uploads/init', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': userId,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        folderId,
        relativePath: name,
        expectedSha256: sha256Hex(bytes),
        ...(expected ? { expectedFileId: expected.fileId, expectedVersion: expected.version } : {}),
        totalSizeBytes: bytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(initRes.status).toBe(201);
    const { sessionId } = (await initRes.json()) as { sessionId: string };

    const putRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/chunks/0`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': userId,
        'x-chunk-sha256': sha256Hex(bytes),
        'content-type': 'application/octet-stream',
      },
      body: new Uint8Array(bytes),
    });
    expect(putRes.status).toBe(200);

    const commitRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/commit`, {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': userId,
      },
    });
    expect(commitRes.status).toBe(200);
    const json = (await commitRes.json()) as {
      fileId: string;
      version: string;
      versionId?: string;
    };
    const versionId =
      json.versionId ??
      (
        await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
          tx
            .selectFrom('file_objects')
            .select('version_id')
            .where('tenant_id', '=', tenantA)
            .where('file_id', '=', json.fileId)
            .where('file_version', '=', json.version)
            .executeTakeFirstOrThrow()
        )
      ).version_id;
    return { fileId: json.fileId, version: json.version, versionId };
  }

  beforeAll(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-oltp-vr-'));
    syncObjectStore = createFsSyncObjectStore(path.join(tempDir, 'sync'));

    adminPool = new Pool({ connectionString: ADMIN_URL, max: 4 });
    await runOltpMigrations(adminPool, { installPgBoss: true });
    await provisionAppRuntimeRole(adminPool, {
      roleName: APP_ROLE,
      password: APP_PASSWORD,
    });
    dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD), { max: 8 });

    app = createOltpApp({
      db: dbHandle.db,
      syncObjectStore,
      allowTestHeaderAuth: true,
    });

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantA, name: 'Tenant VR A', slug: `vr-a-${tenantA.slice(-6)}` })
        .execute();
      await tx.insertInto('tenant_policies').values({ tenant_id: tenantA, trash_retention_days: 30 }).execute();
      await tx
        .insertInto('users')
        .values([
          { id: adminA, tenant_id: tenantA, email: 'admin@vr.test', display_name: 'Admin A', role: 'sys_admin' },
          { id: memberA, tenant_id: tenantA, email: 'member@vr.test', display_name: 'Member A', role: 'member' },
          { id: viewerA, tenant_id: tenantA, email: 'viewer@vr.test', display_name: 'Viewer A', role: 'member' },
        ])
        .execute();

      folderProtectedId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@vr.test',
          parentId: null,
          name: 'RetainedContracts',
          classification: 'internal',
        })
      ).folderId;
      folderMixedParentId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@vr.test',
          parentId: null,
          name: 'MixedParent',
          classification: 'unset',
        })
      ).folderId;
      folderMixedChildId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@vr.test',
          parentId: folderMixedParentId,
          name: 'MixedChild',
          classification: 'unset',
        })
      ).folderId;
      folderDestId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@vr.test',
          parentId: null,
          name: 'UnprotectedDest',
          classification: 'public',
        })
      ).folderId;

      for (const fid of [folderProtectedId, folderMixedParentId, folderMixedChildId, folderDestId]) {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantA,
              target_type: 'folder',
              target_id: fid,
              grantee_type: 'user',
              grantee_id: memberA,
              role: 'editor',
              granted_by: adminA,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantA,
              target_type: 'folder',
              target_id: fid,
              grantee_type: 'user',
              grantee_id: viewerA,
              role: 'viewer',
              granted_by: adminA,
            },
          ])
          .execute();
      }
    });

    await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantB, name: 'Tenant VR B', slug: `vr-b-${tenantB.slice(-6)}` })
        .execute();
      await tx
        .insertInto('users')
        .values({ id: adminB, tenant_id: tenantB, email: 'admin@vrb.test', display_name: 'Admin B', role: 'sys_admin' })
        .execute();
    });

    const tok = await createApiToken(
      dbHandle.db,
      {
        id: memberA,
        tenantId: tenantA,
        email: 'member@vr.test',
        role: 'member',
        userType: 'member',
        status: 'active',
      },
      {
        name: 'ro-versions',
        scopes: ['files:versions:read'],
        folderIds: [folderProtectedId],
        includeSubfolders: true,
        expiresInDays: 30,
      },
      {}
    );
    readOnlyToken = tok.token;
  });

  afterAll(async () => {
    await dbHandle?.close().catch(() => undefined);
    await adminPool?.end();
    if (tempDir) fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('AC-1: restores an older version via verified CoW while preserving source & previous current references', async () => {
    const v1Bytes = Buffer.from('contract-draft-version-1');
    const v2Bytes = Buffer.from('contract-draft-version-2-revised');

    const v1 = await uploadViaSync(memberA, folderDestId, 'restore-test.txt', v1Bytes);
    const v2 = await uploadViaSync(memberA, folderDestId, 'restore-test.txt', v2Bytes, {
      fileId: v1.fileId,
      version: v1.version,
    });
    expect(v2.versionId).not.toBe(v1.versionId);

    // Viewer cannot preview/execute restore; guarantee scope is exposed via /versions
    const viewerPreview = await app.request(
      `/v1/oltp/files/${v1.fileId}/versions/${v1.versionId}/restore-preview`,
      { headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': viewerA } }
    );
    expect(viewerPreview.status).toBe(403);

    const previewRes = await app.request(
      `/v1/oltp/files/${v1.fileId}/versions/${v1.versionId}/restore-preview`,
      { headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': memberA } }
    );
    expect(previewRes.status).toBe(200);
    const previewJson = (await previewRes.json()) as {
      sourceVersionId: string;
      currentVersionId: string;
      nextVersionNum: number;
      guaranteeScope: { storageLifecycleDependency: string };
    };
    expect(previewJson.sourceVersionId).toBe(v1.versionId);
    expect(previewJson.currentVersionId).toBe(v2.versionId);
    expect(previewJson.nextVersionNum).toBe(3);
    expect(previewJson.guaranteeScope.storageLifecycleDependency).toBe('unknown_no_guarantee');

    const restoreRes = await app.request(
      `/v1/oltp/files/${v1.fileId}/versions/${v1.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': memberA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ reason: 'rollback to approved v1', expectedVersion: 2 }),
      }
    );
    expect(restoreRes.status).toBe(200);
    const restored = (await restoreRes.json()) as {
      ok: true;
      sourceVersionId: string;
      previousCurrentVersionId: string;
      restoredVersionId: string;
      restoredVersionNum: number;
      sha256Verified: true;
      contentSha256: string;
    };
    expect(restored.sourceVersionId).toBe(v1.versionId);
    expect(restored.previousCurrentVersionId).toBe(v2.versionId);
    expect(restored.restoredVersionNum).toBe(3);
    expect(restored.sha256Verified).toBe(true);
    expect(restored.contentSha256).toBe(sha256Hex(v1Bytes));

    // All 3 versions remain traceable via GET /versions
    const listRes = await app.request(`/v1/oltp/files/${v1.fileId}/versions`, {
      headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': memberA },
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      currentVersionId: string;
      versions: Array<{
        versionId: string;
        restoredFromVersionId: string | null;
        isCurrent: boolean;
      }>;
    };
    expect(listJson.currentVersionId).toBe(restored.restoredVersionId);
    expect(listJson.versions.map((v) => v.versionId)).toEqual([
      restored.restoredVersionId,
      v2.versionId,
      v1.versionId,
    ]);
    expect(listJson.versions[0]?.restoredFromVersionId).toBe(v1.versionId);

    const audits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('target_id', '=', v1.fileId)
        .where('action', '=', 'file.version_restored')
        .execute()
    );
    expect(audits).toHaveLength(1);
    const meta = audits[0]!.metadata_json as Record<string, unknown>;
    expect(meta.sourceVersionId).toBe(v1.versionId);
    expect(meta.previousCurrentVersionId).toBe(v2.versionId);
    expect(meta.sha256Verified).toBe(true);
  });

  it('AC-2 & AC-3: enforces fixed-clock boundaries, DB non-shortening trigger, disabled policy respect, and non-widening trash restore', async () => {
    // Create a 10-day retention policy on folderProtectedId
    const policyRes = await app.request('/v1/oltp/governance/retention-policies', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
        'Idempotency-Key': `rp-${crypto.randomUUID()}`,
      },
      body: JSON.stringify({
        name: 'Contracts 10d',
        targetType: 'folder',
        targetValue: folderProtectedId,
        retentionDays: 10,
        enabled: true,
      }),
    });
    expect(policyRes.status).toBe(201);
    const { retentionPolicy: policy } = (await policyRes.json()) as {
      retentionPolicy: { id: string };
    };

    // Upload v1 (snapshotted at 10 days), then v2
    const v1 = await uploadViaSync(memberA, folderProtectedId, 'retained.txt', Buffer.from('v1-retained'));
    const v2 = await uploadViaSync(memberA, folderProtectedId, 'retained.txt', Buffer.from('v2-retained'), {
      fileId: v1.fileId,
      version: v1.version,
    });

    // API token with files:versions:read can inspect retention metadata but cannot restore/prune/purge
    const tokVersions = await app.request(`/v1/oltp/files/${v1.fileId}/versions`, {
      headers: { authorization: `Bearer ${readOnlyToken}` },
    });
    expect(tokVersions.status).toBe(200);
    const tokJson = (await tokVersions.json()) as {
      versions: Array<{
        versionId: string;
        restorable: boolean;
        retention: { retainUntil: string | null; status: string; objectKey?: unknown };
      }>;
    };
    const v1Snap = tokJson.versions.find((v) => v.versionId === v1.versionId)!;
    expect(v1Snap.retention.retainUntil).toBeTruthy();
    expect(v1Snap.retention.status).toBe('protected');
    expect(v1Snap.retention.objectKey).toBeUndefined();
    expect(v1Snap.restorable).toBe(false);

    const tokRestore = await app.request(
      `/v1/oltp/files/${v1.fileId}/versions/${v1.versionId}/restore`,
      { method: 'POST', headers: { authorization: `Bearer ${readOnlyToken}` } }
    );
    expect(tokRestore.status).toBe(403);

    const retainUntilDate = new Date(v1Snap.retention.retainUntil!);

    // DB trigger rejects shortening retain_until or modifying anchored_at
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .updateTable('file_version_retentions')
          .set({ retain_until: new Date(retainUntilDate.getTime() - 1000) })
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', v1.fileId)
          .where('version_id', '=', v1.versionId)
          .execute()
      )
    ).rejects.toThrow(/cannot be shortened/i);

    // Disable & shorten retention policy (simulating feature stop / policy relaxation)
    const relaxRes = await app.request(`/v1/oltp/governance/retention-policies/${policy.id}`, {
      method: 'PATCH',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 1, retentionDays: 1, enabled: false }),
    });
    expect(relaxRes.status).toBe(200);

    // Move file into trash
    const trashAt = new Date(retainUntilDate.getTime() - 31 * 86_400_000);
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ deleted_at: trashAt })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', v1.fileId)
        .execute()
    );

    const adminUser = {
      id: adminA,
      tenantId: tenantA,
      email: 'admin@vr.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    // Fixed clock: -1ms before retain_until -> PROTECTED on manual purge, version prune, and scheduled purge!
    const beforeMs = new Date(retainUntilDate.getTime() - 1);
    const manualBlocked = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      purgeTrashedFileInTx(tx, adminUser, { fileId: v1.fileId, now: beforeMs })
    );
    expect(manualBlocked.purged).toBe(false);

    const pruneBlocked = await pruneOldFileVersions(
      dbHandle.db,
      adminUser,
      { fileId: v1.fileId, versionIds: [v1.versionId] },
      { now: beforeMs }
    );
    expect(pruneBlocked.prunedCount).toBe(0);
    expect(pruneBlocked.skippedCount).toBe(1);

    const schedBlocked = await runScheduledTrashPurgeCycle(dbHandle.db, adminUser, {
      now: beforeMs,
    });
    expect(schedBlocked.purgedCount).toBe(0);
    expect(schedBlocked.skippedCount).toBeGreaterThanOrEqual(1);

    // Trash restore preview & restore dynamically detect newer folder permissions relative to back-dated trashAt
    const trashPreview = await app.request('/v1/oltp/trash/restore-preview', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: v1.fileId }),
    });
    expect(trashPreview.status).toBe(200);
    const trashPreviewJson = (await trashPreview.json()) as { expandsSharingScope: boolean };
    expect(trashPreviewJson.expandsSharingScope).toBe(true);

    const trashRestore = await app.request('/v1/oltp/trash/restore', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: v1.fileId }),
    });
    expect(trashRestore.status).toBe(200);
    expect(((await trashRestore.json()) as { expandsSharingScope: boolean }).expandsSharingScope).toBe(
      true
    );

    const fileRestoreAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_type', 'target_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'trash.restore')
        .where('target_type', '=', 'file')
        .where('target_id', '=', v1.fileId)
        .execute()
    );
    expect(fileRestoreAudits).toHaveLength(1);
    expect(fileRestoreAudits[0]?.status).toBe('allowed');

    // Fixed clock: exact retain_until -> v1 becomes eligible for version prune (v2 current stays)
    const v2Snap = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('file_version_retentions')
        .select('retain_until')
        .where('tenant_id', '=', tenantA)
        .where('file_id', '=', v1.fileId)
        .where('version_id', '=', v2.versionId)
        .executeTakeFirstOrThrow()
    );
    const pruneAtExact = await pruneOldFileVersions(
      dbHandle.db,
      adminUser,
      { fileId: v1.fileId, versionIds: [v1.versionId] },
      { now: new Date(retainUntilDate.getTime()) }
    );
    expect(pruneAtExact.prunedCount).toBe(1);
    expect(pruneAtExact.prunedVersionIds).toEqual([v1.versionId]);

    const pruneAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('target_id', '=', v1.fileId)
        .where('action', 'in', ['file.versions_pruned', 'file.versions_prune_blocked'])
        .execute()
    );
    expect(pruneAudits.some((r) => (r.metadata_json as { prunedCount?: number } | null)?.prunedCount === 1)).toBe(true);

    // Fixed clock: +1ms after v2 retain_until -> manual purge succeeds once trashed
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ deleted_at: trashAt })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', v1.fileId)
        .execute()
    );
    const manualAfter = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      purgeTrashedFileInTx(tx, adminUser, {
        fileId: v1.fileId,
        now: new Date(v2Snap.retain_until.getTime() + 1),
      })
    );
    expect(manualAfter.purged).toBe(true);
  });

  it('AC-4: fails closed with incidentId and zero substitution on missing object or SHA-256 mismatch', async () => {
    const v1 = await uploadViaSync(memberA, folderDestId, 'corrupt.txt', Buffer.from('good-v1'));
    await uploadViaSync(memberA, folderDestId, 'corrupt.txt', Buffer.from('good-v2'), {
      fileId: v1.fileId,
      version: v1.version,
    });

    const v1Obj = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('file_objects')
        .select('object_key')
        .where('tenant_id', '=', tenantA)
        .where('file_id', '=', v1.fileId)
        .where('version_id', '=', v1.versionId)
        .executeTakeFirstOrThrow()
    );

    const adminUser = {
      id: adminA,
      tenantId: tenantA,
      email: 'admin@vr.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    // Corrupt bytes in place with different length -> 422 VERSION_HASH_MISMATCH (size check branch) + incidentId
    await syncObjectStore.putObject(v1Obj.object_key, Buffer.from('tamper-different-length!'));
    const mismatchRes = await restoreFileVersion(
      dbHandle.db,
      adminUser,
      { fileId: v1.fileId, versionId: v1.versionId },
      { syncObjectStore }
    );
    expect(mismatchRes.ok).toBe(false);
    if (!mismatchRes.ok) {
      expect(mismatchRes.status).toBe(422);
      expect(mismatchRes.code).toBe('VERSION_HASH_MISMATCH');
      expect(mismatchRes.incidentId).toMatch(/^inc-/);
    }

    // Same-size tampered bytes -> 422 VERSION_HASH_MISMATCH (SHA-256 mismatch branch)
    await syncObjectStore.putObject(v1Obj.object_key, Buffer.from('XXXX-v1'));
    const shaMismatchRes = await restoreFileVersion(
      dbHandle.db,
      adminUser,
      { fileId: v1.fileId, versionId: v1.versionId },
      { syncObjectStore }
    );
    expect(shaMismatchRes.ok).toBe(false);
    if (!shaMismatchRes.ok) {
      expect(shaMismatchRes.status).toBe(422);
      expect(shaMismatchRes.code).toBe('VERSION_HASH_MISMATCH');
      expect(shaMismatchRes.incidentId).toMatch(/^inc-/);
    }

    // Delete object -> 409 VERSION_OBJECT_MISSING + incidentId
    await syncObjectStore.deleteObject(v1Obj.object_key);
    const missingRes = await restoreFileVersion(
      dbHandle.db,
      adminUser,
      { fileId: v1.fileId, versionId: v1.versionId },
      { syncObjectStore }
    );
    expect(missingRes.ok).toBe(false);
    if (!missingRes.ok) {
      expect(missingRes.status).toBe(409);
      expect(missingRes.code).toBe('VERSION_OBJECT_MISSING');
      expect(missingRes.incidentId).toMatch(/^inc-/);
    }

    const restoreFailAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('target_id', '=', v1.fileId)
        .where('action', '=', 'file.version_restore_failed')
        .execute()
    );
    expect(restoreFailAudits.length).toBeGreaterThanOrEqual(3);
    expect(
      restoreFailAudits.some(
        (r) => (r.metadata_json as { code?: string } | null)?.code === 'VERSION_OBJECT_MISSING'
      )
    ).toBe(true);
    expect(
      restoreFailAudits.some(
        (r) =>
          (r.metadata_json as { actualSizeBytes?: number } | null)?.actualSizeBytes ===
          Buffer.from('good-v1').byteLength + 1
      )
    ).toBe(true);
    expect(
      restoreFailAudits.some(
        (r) => Boolean((r.metadata_json as { actualSha256?: string } | null)?.actualSha256)
      )
    ).toBe(true);

    // Current version remained v2 (no silent substitution)
    const fileAfter = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('files')
        .select('version')
        .where('tenant_id', '=', tenantA)
        .where('id', '=', v1.fileId)
        .executeTakeFirstOrThrow()
    );
    expect(String(fileAfter.version)).toBe('2');
  });

  it('AC-5: supports dryRun, resumable idempotent bulk/folder purge with zero duplicate counting, and FORCE RLS isolation', async () => {
    const f1 = await uploadViaSync(memberA, folderMixedChildId, 'bulk-1.txt', Buffer.from('b1'));
    const f2 = await uploadViaSync(memberA, folderMixedChildId, 'bulk-2.txt', Buffer.from('b2'));

    // Explicitly protect f2 via folder retention policy + backfill
    const polRes = await app.request('/v1/oltp/governance/retention-policies', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
        'Idempotency-Key': `rp-${crypto.randomUUID()}`,
      },
      body: JSON.stringify({
        name: 'Mixed Child 5d',
        targetType: 'folder',
        targetValue: folderMixedChildId,
        retentionDays: 5,
        enabled: true,
      }),
    });
    expect(polRes.status).toBe(201);
    const { retentionPolicy: mixedPol } = (await polRes.json()) as {
      retentionPolicy: { id: string };
    };
    const backfillRes = await app.request('/v1/oltp/governance/version-retentions/backfill', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ fileIds: [f2.fileId] }),
    });
    expect(backfillRes.status).toBe(200);
    expect(((await backfillRes.json()) as { snapshottedCount: number }).snapshottedCount).toBe(1);

    // Disable the dynamic policy so only f2 remains protected via its immutable snapshot (true mixed folder)
    const disableMixedRes = await app.request(
      `/v1/oltp/governance/retention-policies/${mixedPol.id}`,
      {
        method: 'PATCH',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': adminA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 1, enabled: false }),
      }
    );
    expect(disableMixedRes.status).toBe(200);

    // Trash files & folder
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .updateTable('files')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', 'in', [f1.fileId, f2.fileId])
        .execute();
      await tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', 'in', [folderMixedParentId, folderMixedChildId])
        .execute();
    });

    const adminUser = {
      id: adminA,
      tenantId: tenantA,
      email: 'admin@vr.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    // Dry-run reports 1 eligible + 1 skipped without deleting either
    const dryRes = await executeBulkOrFolderPurge(dbHandle.db, adminUser, {
      operationId: 'bulk-dry-1',
      jobKind: 'folder_purge',
      targetFolderId: folderMixedParentId,
      dryRun: true,
    });
    expect(dryRes.totalCount).toBe(2);
    expect(dryRes.purgedCount).toBe(1);
    expect(dryRes.skippedCount).toBe(1);
    expect(dryRes.resultSummary.folderDeleted).toBe(false);

    // Pass 1 processes only 1 item (partial)
    const pass1 = await executeBulkOrFolderPurge(dbHandle.db, adminUser, {
      operationId: 'bulk-resume-1',
      jobKind: 'folder_purge',
      targetFolderId: folderMixedParentId,
      maxItemsPerPass: 1,
    });
    expect(pass1.status).toBe('partial');
    expect(pass1.processedItemIds).toHaveLength(1);

    // Pass 2 resumes cleanly; total counts never double-count item 1; folder stays because f2 is protected
    const pass2 = await executeBulkOrFolderPurge(dbHandle.db, adminUser, {
      operationId: 'bulk-resume-1',
      jobKind: 'folder_purge',
      targetFolderId: folderMixedParentId,
      maxItemsPerPass: 1,
    });
    expect(pass2.status).toBe('completed');
    expect(pass2.processedItemIds).toHaveLength(2);
    expect(pass2.purgedCount + pass2.skippedCount + pass2.rejectedCount).toBe(2);
    expect(pass2.resultSummary.folderDeleted).toBe(false);

    // Idempotent replay of completed job returns identical counts
    const replay = await executeBulkOrFolderPurge(dbHandle.db, adminUser, {
      operationId: 'bulk-resume-1',
      jobKind: 'folder_purge',
      targetFolderId: folderMixedParentId,
    });
    expect(replay.id).toBe(pass2.id);
    expect(replay.purgedCount).toBe(pass2.purgedCount);
    expect(replay.skippedCount).toBe(pass2.skippedCount);

    // FORCE RLS: tenant B sees zero snapshots/purge jobs from tenant A
    const tenantBSnaps = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx.selectFrom('file_version_retentions').select('file_id').execute()
    );
    const tenantBJobs = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx.selectFrom('purge_jobs').select('id').execute()
    );
    expect(tenantBSnaps).toEqual([]);
    expect(tenantBJobs).toEqual([]);
  });

  it('Plan A Review Regressions (C-1..C-5, H-1..H-10, M-1..M-6): authz, dryRun non-persistence, IDOR, TOCTOU, trigger delete/PK guard, guest isolation, quarantine, folder restore, scheduled parent-trash purge', async () => {
    const guestId = 'u-vr-guest-a';
    const outsiderId = 'u-vr-outsider-a';
    let secretFolderId = '';
    let emptyTrashFolderId = '';
    let confFolderId = '';
    let trashAncParentId = '';
    let trashAncChildId = '';
    let trashAncFileId = '';

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('users')
        .values([
          { id: guestId, tenant_id: tenantA, email: 'guest@vr.test', display_name: 'Guest A', role: 'member', user_type: 'guest' },
          { id: outsiderId, tenant_id: tenantA, email: 'outsider@vr.test', display_name: 'Outsider A', role: 'member', user_type: 'member' },
        ])
        .execute();

      secretFolderId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@vr.test',
          parentId: null,
          name: 'SecretAdminOnly',
          classification: 'confidential',
        })
      ).folderId;
      emptyTrashFolderId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@vr.test',
          parentId: null,
          name: 'EmptyTrashedFolder',
          classification: 'unset',
        })
      ).folderId;
      confFolderId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@vr.test',
          parentId: null,
          name: 'ConfGuestCheck',
          classification: 'confidential',
        })
      ).folderId;
      trashAncParentId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@vr.test',
          parentId: null,
          name: 'SchedTrashParent',
          classification: 'unset',
        })
      ).folderId;
      trashAncChildId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@vr.test',
          parentId: trashAncParentId,
          name: 'SchedTrashChild',
          classification: 'unset',
        })
      ).folderId;

      await tx
        .insertInto('permissions')
        .values([
          {
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: confFolderId,
            grantee_type: 'user',
            grantee_id: guestId,
            role: 'viewer',
            granted_by: adminA,
          },
          {
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: emptyTrashFolderId,
            grantee_type: 'user',
            grantee_id: viewerA,
            role: 'viewer',
            granted_by: adminA,
          },
        ])
        .execute();
    });

    const secretFile = await uploadViaSync(adminA, secretFolderId, 'secret.txt', Buffer.from('top-secret'));
    const confFile = await uploadViaSync(adminA, confFolderId, 'conf.txt', Buffer.from('conf-body'));
    const ancestorFile = await uploadViaSync(adminA, trashAncChildId, 'nested-trash.txt', Buffer.from('nested'));
    trashAncFileId = ancestorFile.fileId;

    // Trash emptyTrashFolderId
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', emptyTrashFolderId)
        .execute()
    );

    // C-1: unauthorized outsider gets 404 on folder purge & cannot destroy empty trashed folder
    const outsiderFolderPurge = await app.request(`/v1/oltp/folders/${emptyTrashFolderId}/purge`, {
      method: 'DELETE',
      headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': outsiderId },
    });
    expect(outsiderFolderPurge.status).toBe(404);

    // C-1: dryRun bulk-purge does NOT leak active secret file existence/protection to outsider
    const outsiderDryBulk = await app.request('/v1/oltp/trash/bulk-purge', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': outsiderId,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        operationId: 'outsider-probe-1',
        fileIds: [secretFile.fileId],
        dryRun: true,
      }),
    });
    expect(outsiderDryBulk.status).toBe(200);
    const outsiderDryJson = (await outsiderDryBulk.json()) as {
      purgedCount: number;
      resultSummary: { skippedReasons: Array<{ id: string; code: string }> };
    };
    expect(outsiderDryJson.purgedCount).toBe(0);
    expect(outsiderDryJson.resultSummary.skippedReasons[0]?.code).toBe('FILE_NOT_FOUND');

    // C-5: dryRun folder purge does NOT persist or block subsequent real delete, and real delete emits audit + cleans permissions
    const dryFolder = await app.request(
      `/v1/oltp/folders/${emptyTrashFolderId}/purge?dryRun=true&operationId=fp-reusable`,
      {
        method: 'DELETE',
        headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': adminA },
      }
    );
    expect(dryFolder.status).toBe(200);
    expect(((await dryFolder.json()) as { resultSummary: { folderDeleted: boolean } }).resultSummary.folderDeleted).toBe(true);

    const realFolder = await app.request(
      `/v1/oltp/folders/${emptyTrashFolderId}/purge?operationId=fp-reusable`,
      {
        method: 'DELETE',
        headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': adminA },
      }
    );
    expect(realFolder.status).toBe(200);
    const realFolderJson = (await realFolder.json()) as {
      resultSummary: { folderDeleted: boolean };
    };
    expect(realFolderJson.resultSummary.folderDeleted).toBe(true);

    // H-10: orphaned permissions cleaned and folder.purged audit recorded
    const orphanPerms = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('permissions')
        .select('id')
        .where('tenant_id', '=', tenantA)
        .where('target_type', '=', 'folder')
        .where('target_id', '=', emptyTrashFolderId)
        .execute()
    );
    expect(orphanPerms).toEqual([]);

    const folderAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select('action')
        .where('tenant_id', '=', tenantA)
        .where('target_id', '=', emptyTrashFolderId)
        .where('action', '=', 'folder.purged')
        .execute()
    );
    expect(folderAudit).toHaveLength(1);

    // C-1 / C-5: outsider cannot hijack admin operationId or replay with mismatched params
    const hijackRes = await app.request('/v1/oltp/trash/bulk-purge', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': outsiderId,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        operationId: 'fp-reusable',
        fileIds: [],
      }),
    });
    expect(hijackRes.status).toBe(409);

    const mismatchRes = await app.request('/v1/oltp/trash/bulk-purge', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        operationId: 'fp-reusable',
        fileIds: [secretFile.fileId],
      }),
    });
    expect(mismatchRes.status).toBe(409);

    // C-2: cross-folder destinationFolderId in trash restore preview rejected (400)
    const ownFile = await uploadViaSync(memberA, folderDestId, 'own-trash.txt', Buffer.from('own'));
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', ownFile.fileId)
        .execute()
    );
    const idorPreview = await app.request('/v1/oltp/trash/restore-preview', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': memberA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        targetType: 'file',
        targetId: ownFile.fileId,
        destinationFolderId: secretFolderId,
      }),
    });
    expect(idorPreview.status).toBe(400);

    // Same-folder preview on freshly trashed file reports expandsSharingScope: false
    const ownValidPreview = await app.request('/v1/oltp/trash/restore-preview', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': memberA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        targetType: 'file',
        targetId: ownFile.fileId,
      }),
    });
    expect(ownValidPreview.status).toBe(200);
    expect(
      ((await ownValidPreview.json()) as { expandsSharingScope: boolean }).expandsSharingScope
    ).toBe(false);

    // H-6: guest denied confidential /versions and /governance/retention-guarantees
    const guestVersions = await app.request(`/v1/oltp/files/${confFile.fileId}/versions`, {
      headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': guestId },
    });
    expect(guestVersions.status).toBe(403);
    const guestGuarantees = await app.request('/v1/oltp/governance/retention-guarantees', {
      headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': guestId },
    });
    expect(guestGuarantees.status).toBe(403);

    // H-5: outsider gets 404 (not 403) on pruneOldFileVersions & trash/restore
    const outsiderPrune = await app.request(`/v1/oltp/files/${secretFile.fileId}/versions/prune`, {
      method: 'POST',
      headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': outsiderId },
    });
    expect(outsiderPrune.status).toBe(404);
    const outsiderRestore = await app.request('/v1/oltp/trash/restore', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': outsiderId,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: ownFile.fileId }),
    });
    expect(outsiderRestore.status).toBe(404);

    // H-3: quarantined file blocks non-admin version restore
    const qFile = await uploadViaSync(memberA, folderDestId, 'q.txt', Buffer.from('q-v1'));
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .insertInto('file_tags')
        .values({ tenant_id: tenantA, file_id: qFile.fileId, tag: 'quarantined', applied_by: adminA, operation_id: null })
        .execute()
    );
    const qRestore = await app.request(
      `/v1/oltp/files/${qFile.fileId}/versions/${qFile.versionId}/restore`,
      {
        method: 'POST',
        headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': memberA },
      }
    );
    expect(qRestore.status).toBe(403);

    // M-1 & M-2: 0-byte restore succeeds, expectedVersion conflict returns 409, trailing bytes return 422
    const emptyFile = await uploadViaSync(memberA, folderDestId, 'zero.txt', Buffer.alloc(0));
    const zeroRestore = await app.request(
      `/v1/oltp/files/${emptyFile.fileId}/versions/${emptyFile.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': memberA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 1 }),
      }
    );
    expect(zeroRestore.status).toBe(200);

    const staleRestore = await app.request(
      `/v1/oltp/files/${emptyFile.fileId}/versions/${emptyFile.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': memberA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 1 }),
      }
    );
    expect(staleRestore.status).toBe(409);

    const extFile = await uploadViaSync(memberA, folderDestId, 'ext.txt', Buffer.from('abc'));
    const extObj = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('file_objects')
        .select('object_key')
        .where('tenant_id', '=', tenantA)
        .where('file_id', '=', extFile.fileId)
        .where('version_id', '=', extFile.versionId)
        .executeTakeFirstOrThrow()
    );
    await syncObjectStore.putObject(extObj.object_key, Buffer.from('abc-extra'));
    const extRestore = await app.request(
      `/v1/oltp/files/${extFile.fileId}/versions/${extFile.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': memberA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 1 }),
      }
    );
    expect(extRestore.status).toBe(422);

    // H-1: DB trigger blocks direct DELETE and identity-column UPDATE on file_version_retentions
    const snapPolRes = await app.request('/v1/oltp/governance/retention-policies', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
        'Idempotency-Key': `rp-${crypto.randomUUID()}`,
      },
      body: JSON.stringify({
        name: 'TriggerTest 7d',
        targetType: 'folder',
        targetValue: secretFolderId,
        retentionDays: 7,
        enabled: true,
      }),
    });
    expect(snapPolRes.status).toBe(201);
    const snapFile = await uploadViaSync(adminA, secretFolderId, 'snap.txt', Buffer.from('snap'));
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .deleteFrom('file_version_retentions')
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', snapFile.fileId)
          .where('version_id', '=', snapFile.versionId)
          .execute()
      )
    ).rejects.toThrow(/cannot be directly deleted/i);
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .updateTable('file_version_retentions')
          .set({ version_id: 'fake-ver' })
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', snapFile.fileId)
          .where('version_id', '=', snapFile.versionId)
          .execute()
      )
    ).rejects.toThrow(/immutable/i);

    // H-9: runScheduledTrashPurgeCycle picks up file inside trashed parent folder (files.deleted_at IS NULL)
    const oldTrashAt = new Date(Date.now() - 35 * 86_400_000);
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: oldTrashAt })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', trashAncParentId)
        .execute()
    );
    const schedRes = await app.request('/v1/oltp/governance/trash-purge/run', {
      method: 'POST',
      headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': adminA },
    });
    expect(schedRes.status).toBe(200);
    const remainingNested = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('files')
        .select('id')
        .where('tenant_id', '=', tenantA)
        .where('id', '=', trashAncFileId)
        .executeTakeFirst()
    );
    expect(remainingNested).toBeUndefined();
  });

  it('PR #57 Codex regressions: 0-byte sentinel read, longer dynamic policy visibility, deleted folder-purge replay, complete scheduled-purge filtering, and in-tx trash expiry revalidation', async () => {
    const tenantC = crypto.randomUUID();
    const adminC = crypto.randomUUID();
    const heldUserC = crypto.randomUUID();
    const adminCallerC = {
      id: adminC,
      tenantId: tenantC,
      email: 'admin@vrc.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    const uploadC = async (userId: string, folderId: string, name: string, content: Buffer) => {
      const initRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantC,
          'X-Oltp-User-Id': userId,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId,
          relativePath: name,
          expectedSha256: sha256Hex(content),
          totalSizeBytes: content.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(initRes.status).toBe(201);
      const { sessionId } = (await initRes.json()) as { sessionId: string };
      const chunkRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/chunks/0`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantC,
          'X-Oltp-User-Id': userId,
          'content-type': 'application/octet-stream',
          'x-chunk-sha256': sha256Hex(content),
        },
        body: new Uint8Array(content),
      });
      expect(chunkRes.status).toBe(200);
      const commitRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/commit`, {
        method: 'POST',
        headers: { 'X-Oltp-Tenant-Id': tenantC, 'X-Oltp-User-Id': userId },
      });
      expect(commitRes.status).toBe(200);
      const json = (await commitRes.json()) as { fileId: string; version: string; versionId?: string };
      const obj = await withTenantTransaction(dbHandle.db, tenantC, (tx) =>
        tx
          .selectFrom('file_objects')
          .select(['version_id', 'object_key'])
          .where('tenant_id', '=', tenantC)
          .where('file_id', '=', json.fileId)
          .where('file_version', '=', json.version)
          .executeTakeFirstOrThrow()
      );
      return { fileId: json.fileId, version: json.version, versionId: obj.version_id, objectKey: obj.object_key };
    };

    await withTenantTransaction(dbHandle.db, tenantC, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantC, name: 'Tenant VR C', slug: `vr-c-${tenantC.slice(-6)}` })
        .execute();
      await tx.insertInto('tenant_policies').values({ tenant_id: tenantC, trash_retention_days: 30 }).execute();
      await tx
        .insertInto('users')
        .values([
          { id: adminC, tenant_id: tenantC, email: 'admin@vrc.test', display_name: 'Admin C', role: 'sys_admin' },
          { id: heldUserC, tenant_id: tenantC, email: 'held@vrc.test', display_name: 'Held User C', role: 'member' },
        ])
        .execute();
    });
    const { rootCId, dynFolderCId, replayFolderCId, heldFolderCId, dynBlockFolderCId } =
      await withTenantTransaction(dbHandle.db, tenantC, async (tx) => {
        const mk = async (name: string, parentId: string | null) =>
          (
            await createFolder(tx, {
              tenantId: tenantC,
              actorId: adminC,
              actorEmail: 'admin@vrc.test',
              parentId,
              name,
              classification: 'internal',
            })
          ).folderId;
        const rId = await mk('RootC', null);
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantC,
            target_type: 'folder',
            target_id: rId,
            grantee_type: 'user',
            grantee_id: heldUserC,
            role: 'editor',
            granted_by: adminC,
          })
          .execute();
        return {
          rootCId: rId,
          dynFolderCId: await mk('DynExtC', rId),
          replayFolderCId: await mk('ReplayPurgeC', rId),
          heldFolderCId: await mk('HeldFolderC', rId),
          dynBlockFolderCId: await mk('DynBlockC', rId),
        };
      });
    const rootC = { id: rootCId };
    const dynFolderC = { id: dynFolderCId };
    const replayFolderC = { id: replayFolderCId };
    const heldFolderC = { id: heldFolderCId };
    const dynBlockFolderC = { id: dynBlockFolderCId };

    // 1. Codex 5051691365: 0-byte version with unexpected appended bytes fails closed with 422
    const emptyFile = await uploadC(adminC, rootC.id, 'empty.txt', Buffer.alloc(0));
    await syncObjectStore.putObject(emptyFile.objectKey, Buffer.from('unexpected'));
    const emptyRestore = await app.request(
      `/v1/oltp/files/${emptyFile.fileId}/versions/${emptyFile.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantC,
          'X-Oltp-User-Id': adminC,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 1 }),
      }
    );
    expect(emptyRestore.status).toBe(422);
    const emptyRestoreBody = (await emptyRestore.json()) as { code: string };
    expect(emptyRestoreBody.code).toBe('VERSION_HASH_MISMATCH');

    // 2. Codex 5051691380: GET /versions reflects longer active dynamic policy even when snapshot expires
    const createPolRes = await app.request('/v1/oltp/governance/retention-policies', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantC,
        'X-Oltp-User-Id': adminC,
        'content-type': 'application/json',
        'Idempotency-Key': `rp-${crypto.randomUUID()}`,
      },
      body: JSON.stringify({
        name: 'ExtPolicy',
        targetType: 'folder',
        targetValue: dynFolderC.id,
        retentionDays: 7,
        enabled: true,
      }),
    });
    expect(createPolRes.status).toBe(201);
    const { retentionPolicy } = (await createPolRes.json()) as { retentionPolicy: { id: string } };
    const snapFile = await uploadC(adminC, dynFolderC.id, 'ext.txt', Buffer.from('hello'));
    // Backdate creation so the original 7d snapshot is near expiry while the extended 90d policy dominates.
    const twentyDaysAgo = new Date(Date.now() - 20 * 86_400_000);
    await withTenantTransaction(dbHandle.db, tenantC, async (tx) => {
      await tx
        .updateTable('file_objects')
        .set({ created_at: twentyDaysAgo })
        .where('tenant_id', '=', tenantC)
        .where('file_id', '=', snapFile.fileId)
        .execute();
      await tx
        .updateTable('files')
        .set({ created_at: twentyDaysAgo })
        .where('tenant_id', '=', tenantC)
        .where('id', '=', snapFile.fileId)
        .execute();
      // Drop/recreate snapshot is blocked by trigger; instead extend the policy to 90d while
      // leaving the 7d snapshot row intact and assert GET /versions reports the 90d protection.
      const row = await tx
        .selectFrom('file_version_retentions')
        .select('retain_until')
        .where('tenant_id', '=', tenantC)
        .where('file_id', '=', snapFile.fileId)
        .where('version_id', '=', snapFile.versionId)
        .executeTakeFirstOrThrow();
      expect(row.retain_until.getTime()).toBeLessThan(Date.now() + 10 * 86_400_000);
    });
    const patchPolRes = await app.request(`/v1/oltp/governance/retention-policies/${retentionPolicy.id}`, {
      method: 'PATCH',
      headers: {
        'X-Oltp-Tenant-Id': tenantC,
        'X-Oltp-User-Id': adminC,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 1, retentionDays: 90 }),
    });
    expect(patchPolRes.status).toBe(200);
    const origSnapBefore = await withTenantTransaction(dbHandle.db, tenantC, (tx) =>
      tx
        .selectFrom('file_version_retentions')
        .select('retain_until')
        .where('tenant_id', '=', tenantC)
        .where('file_id', '=', snapFile.fileId)
        .where('version_id', '=', snapFile.versionId)
        .executeTakeFirstOrThrow()
    );
    const verListRes = await app.request(`/v1/oltp/files/${snapFile.fileId}/versions`, {
      headers: { 'X-Oltp-Tenant-Id': tenantC, 'X-Oltp-User-Id': adminC },
    });
    expect(verListRes.status).toBe(200);
    const verListJson = (await verListRes.json()) as {
      versions: Array<{ versionId: string; retention: { status: string; retainUntil: string | null } }>;
    };
    const vEntry = verListJson.versions.find((v) => v.versionId === snapFile.versionId);
    expect(vEntry?.retention.status).toBe('protected');
    // 20d ago + 90d = ~70d from now (strictly longer than the original 7d snapshot).
    expect(new Date(vEntry!.retention.retainUntil!).getTime()).toBeGreaterThan(
      origSnapBefore.retain_until.getTime() + 5 * 86_400_000
    );
    // Verify immutable DB snapshot row was NOT modified.
    const origSnapAfter = await withTenantTransaction(dbHandle.db, tenantC, (tx) =>
      tx
        .selectFrom('file_version_retentions')
        .select('retain_until')
        .where('tenant_id', '=', tenantC)
        .where('file_id', '=', snapFile.fileId)
        .where('version_id', '=', snapFile.versionId)
        .executeTakeFirstOrThrow()
    );
    expect(origSnapAfter.retain_until.getTime()).toBe(origSnapBefore.retain_until.getTime());

    // 3. Codex 5051691375: Completed folder-purge replays persisted outcome after folder deletion
    const replayOpId = `replay-del-folder-${crypto.randomUUID()}`;
    await withTenantTransaction(dbHandle.db, tenantC, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: new Date(Date.now() - 40 * 86_400_000) })
        .where('tenant_id', '=', tenantC)
        .where('id', '=', replayFolderC.id)
        .execute()
    );
    const firstPurge = await executeBulkOrFolderPurge(dbHandle.db, adminCallerC, {
      operationId: replayOpId,
      jobKind: 'folder_purge',
      targetFolderId: replayFolderC.id,
      dryRun: false,
    });
    expect(firstPurge.status).toBe('completed');
    expect(firstPurge.resultSummary.folderDeleted).toBe(true);
    const secondPurge = await executeBulkOrFolderPurge(dbHandle.db, adminCallerC, {
      operationId: replayOpId,
      jobKind: 'folder_purge',
      targetFolderId: replayFolderC.id,
      dryRun: false,
    });
    expect(secondPurge.id).toBe(firstPurge.id);
    expect(secondPurge.status).toBe('completed');
    expect(secondPurge.resultSummary.folderDeleted).toBe(true);

    // 4. Codex 5051691370: Ancestor-folder hold, user hold, and dynamic policy (no snapshot) do NOT starve eligible file
    const fAncHeld = await uploadC(adminC, heldFolderC.id, 'anc-held.txt', Buffer.from('a'));
    const fUserHeld = await uploadC(heldUserC, rootC.id, 'user-held.txt', Buffer.from('b'));
    const fDynBlocked = await uploadC(adminC, dynBlockFolderC.id, 'dyn-blocked.txt', Buffer.from('c'));
    const fEligible = await uploadC(adminC, rootC.id, 'eligible.txt', Buffer.from('d'));

    await withTenantTransaction(dbHandle.db, tenantC, async (tx) => {
      await tx
        .insertInto('legal_holds')
        .values([
          {
            id: crypto.randomUUID(),
            tenant_id: tenantC,
            name: 'FolderHold',
            target_type: 'folder',
            target_id: heldFolderC.id,
            status: 'active',
            created_by: adminC,
          },
          {
            id: crypto.randomUUID(),
            tenant_id: tenantC,
            name: 'UserHold',
            target_type: 'user',
            target_id: heldUserC,
            status: 'active',
            created_by: adminC,
          },
        ])
        .execute();
      await tx
        .insertInto('retention_policies')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantC,
          name: 'DynamicNoSnapshot',
          target_type: 'folder',
          target_value: dynBlockFolderC.id,
          retention_days: 365,
          enabled: true,
          created_by: adminC,
        })
        .execute();
      // Make all three protected files OLDER in trash than fEligible.
      const day60 = new Date(Date.now() - 60 * 86_400_000);
      const day55 = new Date(Date.now() - 55 * 86_400_000);
      const day50 = new Date(Date.now() - 50 * 86_400_000);
      const day35 = new Date(Date.now() - 35 * 86_400_000);
      await tx.updateTable('files').set({ deleted_at: day60 }).where('id', '=', fAncHeld.fileId).execute();
      await tx.updateTable('files').set({ deleted_at: day55 }).where('id', '=', fUserHeld.fileId).execute();
      await tx.updateTable('files').set({ deleted_at: day50 }).where('id', '=', fDynBlocked.fileId).execute();
      await tx.updateTable('files').set({ deleted_at: day35 }).where('id', '=', fEligible.fileId).execute();
    });

    const schedJob = await runScheduledTrashPurgeCycle(dbHandle.db, adminCallerC, { maxItems: 1 });
    expect(schedJob.purgedCount).toBe(1);
    expect(Number(schedJob.resultSummary.protectedWaitingCount)).toBe(3);
    const remainingFiles = await withTenantTransaction(dbHandle.db, tenantC, (tx) =>
      tx
        .selectFrom('files')
        .select('id')
        .where('tenant_id', '=', tenantC)
        .where('id', 'in', [fAncHeld.fileId, fUserHeld.fileId, fDynBlocked.fileId, fEligible.fileId])
        .execute()
    );
    const remainingIds = remainingFiles.map((r) => r.id).sort();
    expect(remainingIds).toEqual(
      [fAncHeld.fileId, fUserHeld.fileId, fDynBlocked.fileId].sort()
    );

    // 5. Codex 5051691384: Revalidate trash-expiry cutoff inside deletion tx
    const reTrashedFile = await uploadC(adminC, rootC.id, 'retrashed.txt', Buffer.from('keep'));
    await withTenantTransaction(dbHandle.db, tenantC, (tx) =>
      tx
        .updateTable('files')
        .set({ deleted_at: new Date(Date.now() - 2 * 86_400_000) }) // freshly re-trashed
        .where('tenant_id', '=', tenantC)
        .where('id', '=', reTrashedFile.fileId)
        .execute()
    );
    const racePurge = await executeBulkOrFolderPurge(dbHandle.db, adminCallerC, {
      operationId: `sched-race-${crypto.randomUUID()}`,
      jobKind: 'scheduled_trash_purge',
      fileIds: [reTrashedFile.fileId],
      dryRun: false,
    });
    expect(racePurge.purgedCount).toBe(0);
    expect(racePurge.skippedCount).toBe(1);
    const stillExists = await withTenantTransaction(dbHandle.db, tenantC, (tx) =>
      tx
        .selectFrom('files')
        .select('id')
        .where('tenant_id', '=', tenantC)
        .where('id', '=', reTrashedFile.fileId)
        .executeTakeFirst()
    );
    expect(stillExists).toBeDefined();
  });

  it('PR #57 Codex round-2 regressions: version_restored delta metadata, file.restore action, empty-folder purge filtering, and classification retention preservation on trash restore', async () => {
    const tenantD = crypto.randomUUID();
    const adminD = crypto.randomUUID();
    const adminCallerD = {
      id: adminD,
      tenantId: tenantD,
      email: 'admin@vrd.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    const uploadD = async (
      folderId: string,
      name: string,
      content: Buffer,
      expected?: { fileId: string; version: string }
    ) => {
      const initRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantD,
          'X-Oltp-User-Id': adminD,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId,
          relativePath: name,
          expectedSha256: sha256Hex(content),
          ...(expected ? { expectedFileId: expected.fileId, expectedVersion: expected.version } : {}),
          totalSizeBytes: content.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(initRes.status).toBe(201);
      const { sessionId } = (await initRes.json()) as { sessionId: string };
      const chunkRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/chunks/0`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantD,
          'X-Oltp-User-Id': adminD,
          'content-type': 'application/octet-stream',
          'x-chunk-sha256': sha256Hex(content),
        },
        body: new Uint8Array(content),
      });
      expect(chunkRes.status).toBe(200);
      const commitRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/commit`, {
        method: 'POST',
        headers: { 'X-Oltp-Tenant-Id': tenantD, 'X-Oltp-User-Id': adminD },
      });
      expect(commitRes.status).toBe(200);
      const json = (await commitRes.json()) as { fileId: string; version: string };
      const obj = await withTenantTransaction(dbHandle.db, tenantD, (tx) =>
        tx
          .selectFrom('file_objects')
          .select(['version_id'])
          .where('tenant_id', '=', tenantD)
          .where('file_id', '=', json.fileId)
          .where('file_version', '=', json.version)
          .executeTakeFirstOrThrow()
      );
      return { fileId: json.fileId, version: json.version, versionId: obj.version_id };
    };

    await withTenantTransaction(dbHandle.db, tenantD, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantD, name: 'Tenant VR D', slug: `vr-d-${tenantD.slice(-6)}` })
        .execute();
      await tx.insertInto('tenant_policies').values({ tenant_id: tenantD, trash_retention_days: 30 }).execute();
      await tx
        .insertInto('users')
        .values({ id: adminD, tenant_id: tenantD, email: 'admin@vrd.test', display_name: 'Admin D', role: 'sys_admin' })
        .execute();
    });

    const { rootDId, heldEmptyId, eligibleEmptyId, classFolderId } = await withTenantTransaction(
      dbHandle.db,
      tenantD,
      async (tx) => {
        const mk = async (name: string, parentId: string | null, classification: 'unset' | 'public' = 'unset') =>
          (
            await createFolder(tx, {
              tenantId: tenantD,
              actorId: adminD,
              actorEmail: 'admin@vrd.test',
              parentId,
              name,
              classification,
            })
          ).folderId;
        const rId = await mk('RootD', null);
        return {
          rootDId: rId,
          heldEmptyId: await mk('HeldEmptyD', rId),
          eligibleEmptyId: await mk('EligibleEmptyD', rId),
          classFolderId: await mk('ClassEscalateD', rId, 'unset'),
        };
      }
    );

    // 1. Codex 5051774292: file.version_restored sync_changes includes sizeBytes, mimeType, currentVersionNum, metaVersion, folderId, updatedAt
    const v1 = await uploadD(rootDId, 'delta.txt', Buffer.from('short'));
    await withTenantTransaction(dbHandle.db, tenantD, (tx) =>
      tx
        .updateTable('file_objects')
        .set({ mime_type: 'text/plain' })
        .where('tenant_id', '=', tenantD)
        .where('file_id', '=', v1.fileId)
        .where('version_id', '=', v1.versionId)
        .execute()
    );
    const v2 = await uploadD(rootDId, 'delta.txt', Buffer.from('much-longer-content'), {
      fileId: v1.fileId,
      version: v1.version,
    });
    expect(Number(v2.version)).toBe(2);
    const restoreRes = await app.request(`/v1/oltp/files/${v1.fileId}/versions/${v1.versionId}/restore`, {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantD,
        'X-Oltp-User-Id': adminD,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 2 }),
    });
    expect(restoreRes.status).toBe(200);
    const restoredDelta = await withTenantTransaction(dbHandle.db, tenantD, (tx) =>
      tx
        .selectFrom('sync_changes')
        .select(['payload_json', 'folder_id'])
        .where('tenant_id', '=', tenantD)
        .where('entity_id', '=', v1.fileId)
        .where('action', '=', 'file.version_restored')
        .orderBy('seq', 'desc')
        .executeTakeFirstOrThrow()
    );
    const deltaPayload = restoredDelta.payload_json as Record<string, unknown>;
    expect(deltaPayload.folderId).toBe(rootDId);
    expect(deltaPayload.sizeBytes).toBe(5);
    expect(deltaPayload.mimeType).toBe('text/plain');
    expect(deltaPayload.currentVersionNum).toBe(3);
    expect(deltaPayload.metaVersion).toBe(3);
    expect(typeof deltaPayload.updatedAt).toBe('string');

    // 2. Codex 5051774303: Trash restore emits `file.restore` recognized by apps/web delta.ts
    const trashFile = await uploadD(rootDId, 'restore-delta.txt', Buffer.from('hi'));
    await withTenantTransaction(dbHandle.db, tenantD, (tx) =>
      tx
        .updateTable('files')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantD)
        .where('id', '=', trashFile.fileId)
        .execute()
    );
    const trashRestoreRes = await app.request('/v1/oltp/trash/restore', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantD,
        'X-Oltp-User-Id': adminD,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: trashFile.fileId }),
    });
    expect(trashRestoreRes.status).toBe(200);
    const restoreDelta = await withTenantTransaction(dbHandle.db, tenantD, (tx) =>
      tx
        .selectFrom('sync_changes')
        .select('action')
        .where('tenant_id', '=', tenantD)
        .where('entity_id', '=', trashFile.fileId)
        .where('action', '=', 'file.restore')
        .executeTakeFirst()
    );
    expect(restoreDelta).toBeDefined();

    // 3. Codex 5051774311: Protected empty expired folder does NOT starve eligible empty expired folder
    await withTenantTransaction(dbHandle.db, tenantD, async (tx) => {
      await tx
        .insertInto('legal_holds')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantD,
          name: 'EmptyFolderHold',
          target_type: 'folder',
          target_id: heldEmptyId,
          status: 'active',
          created_by: adminD,
        })
        .execute();
      await tx
        .updateTable('folders')
        .set({ deleted_at: new Date(Date.now() - 60 * 86_400_000) })
        .where('tenant_id', '=', tenantD)
        .where('id', '=', heldEmptyId)
        .execute();
      await tx
        .updateTable('folders')
        .set({ deleted_at: new Date(Date.now() - 35 * 86_400_000) })
        .where('tenant_id', '=', tenantD)
        .where('id', '=', eligibleEmptyId)
        .execute();
    });
    await runScheduledTrashPurgeCycle(dbHandle.db, adminCallerD, { maxItems: 1 });
    const foldersLeft = await withTenantTransaction(dbHandle.db, tenantD, (tx) =>
      tx
        .selectFrom('folders')
        .select('id')
        .where('tenant_id', '=', tenantD)
        .where('id', 'in', [heldEmptyId, eligibleEmptyId])
        .execute()
    );
    expect(foldersLeft.map((f) => f.id)).toEqual([heldEmptyId]);

    // 4. Codex 5051774321: Trash restore rejects classification upgrade that would detach active dynamic retention
    const pubFile = await uploadD(classFolderId, 'public-retained.txt', Buffer.from('pub'));
    await withTenantTransaction(dbHandle.db, tenantD, async (tx) => {
      await tx
        .updateTable('files')
        .set({ classification: 'public', deleted_at: new Date() })
        .where('tenant_id', '=', tenantD)
        .where('id', '=', pubFile.fileId)
        .execute();
      await tx
        .insertInto('retention_policies')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantD,
          name: 'PublicRetain90d',
          target_type: 'classification',
          target_value: 'public',
          retention_days: 90,
          enabled: true,
          created_by: adminD,
        })
        .execute();
      // Folder classification escalated to confidential while the public file was in trash (no snapshot).
      await tx
        .updateTable('folders')
        .set({ classification: 'confidential' })
        .where('tenant_id', '=', tenantD)
        .where('id', '=', classFolderId)
        .execute();
    });
    const blockedRestoreRes = await app.request('/v1/oltp/trash/restore', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantD,
        'X-Oltp-User-Id': adminD,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: pubFile.fileId }),
    });
    expect(blockedRestoreRes.status).toBe(423);
    const blockedBody = (await blockedRestoreRes.json()) as { code: string };
    expect(blockedBody.code).toBe('RETENTION_POLICY_ACTIVE');
    const pubStillTrashed = await withTenantTransaction(dbHandle.db, tenantD, (tx) =>
      tx
        .selectFrom('files')
        .select(['classification', 'deleted_at'])
        .where('tenant_id', '=', tenantD)
        .where('id', '=', pubFile.fileId)
        .executeTakeFirstOrThrow()
    );
    expect(pubStillTrashed.classification).toBe('public');
    expect(pubStillTrashed.deleted_at).not.toBeNull();
  });

  it('PR #57 Codex round-3 regressions: version-based anchor in detachment guards and dynamic retention in restore preview', async () => {
    const tenantE = crypto.randomUUID();
    const adminE = crypto.randomUUID();
    const adminCallerE = {
      id: adminE,
      tenantId: tenantE,
      email: 'admin@vre.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    const uploadE = async (folderId: string, name: string, content: Buffer) => {
      const initRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantE,
          'X-Oltp-User-Id': adminE,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId,
          relativePath: name,
          expectedSha256: sha256Hex(content),
          totalSizeBytes: content.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(initRes.status).toBe(201);
      const { sessionId } = (await initRes.json()) as { sessionId: string };
      const chunkRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/chunks/0`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantE,
          'X-Oltp-User-Id': adminE,
          'content-type': 'application/octet-stream',
          'x-chunk-sha256': sha256Hex(content),
        },
        body: new Uint8Array(content),
      });
      expect(chunkRes.status).toBe(200);
      const commitRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/commit`, {
        method: 'POST',
        headers: { 'X-Oltp-Tenant-Id': tenantE, 'X-Oltp-User-Id': adminE },
      });
      expect(commitRes.status).toBe(200);
      const json = (await commitRes.json()) as { fileId: string; version: string };
      const obj = await withTenantTransaction(dbHandle.db, tenantE, (tx) =>
        tx
          .selectFrom('file_objects')
          .select(['version_id'])
          .where('tenant_id', '=', tenantE)
          .where('file_id', '=', json.fileId)
          .where('file_version', '=', json.version)
          .executeTakeFirstOrThrow()
      );
      return { fileId: json.fileId, version: json.version, versionId: obj.version_id };
    };

    await withTenantTransaction(dbHandle.db, tenantE, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantE, name: 'Tenant VR E', slug: `vr-e-${tenantE.slice(-6)}` })
        .execute();
      await tx.insertInto('tenant_policies').values({ tenant_id: tenantE, trash_retention_days: 30 }).execute();
      await tx
        .insertInto('users')
        .values({ id: adminE, tenant_id: tenantE, email: 'admin@vre.test', display_name: 'Admin E', role: 'sys_admin' })
        .execute();
    });

    const rootEId = await withTenantTransaction(
      dbHandle.db,
      tenantE,
      async (tx) =>
        (
          await createFolder(tx, {
            tenantId: tenantE,
            actorId: adminE,
            actorEmail: 'admin@vre.test',
            parentId: null,
            name: 'RootE',
            classification: 'unset',
          })
        ).folderId
    );

    const f = await uploadE(rootEId, 'old-file-new-ver.txt', Buffer.from('v-recent'));
    // Backdate files.created_at past the 30d window while keeping file_objects.created_at recent (no snapshot).
    await withTenantTransaction(dbHandle.db, tenantE, async (tx) => {
      await tx
        .updateTable('files')
        .set({
          classification: 'public',
          created_at: new Date(Date.now() - 120 * 86_400_000),
        })
        .where('tenant_id', '=', tenantE)
        .where('id', '=', f.fileId)
        .execute();
      await tx
        .insertInto('retention_policies')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantE,
          name: 'PublicDynamic30d',
          target_type: 'classification',
          target_value: 'public',
          retention_days: 30,
          enabled: true,
          created_by: adminE,
        })
        .execute();
    });

    // 1. Codex 5051832286: manualClassifyFile must consider file_objects.created_at and reject with 423
    await expect(
      manualClassifyFile(
        dbHandle.db,
        adminCallerE,
        {
          fileId: f.fileId,
          classification: 'confidential',
        },
        {}
      )
    ).rejects.toMatchObject({ code: 'RETENTION_POLICY_ACTIVE', status: 423 });

    // 2. Codex 5051832291: restore-preview reflects dynamic retention policy when no snapshot exists
    const previewRes = await app.request(
      `/v1/oltp/files/${f.fileId}/versions/${f.versionId}/restore-preview`,
      {
        headers: { 'X-Oltp-Tenant-Id': tenantE, 'X-Oltp-User-Id': adminE },
      }
    );
    expect(previewRes.status).toBe(200);
    const previewJson = (await previewRes.json()) as {
      sourceRetentionStatus: string;
      sourceRetainUntil: string | null;
    };
    expect(previewJson.sourceRetentionStatus).toBe('protected');
    expect(previewJson.sourceRetainUntil).not.toBeNull();
    expect(new Date(previewJson.sourceRetainUntil!).getTime()).toBeGreaterThan(
      Date.now() + 20 * 86_400_000
    );

    // 3. Codex 5051876267: Commit-tx revalidation failure persists audit_logs + outbox_events with returned incidentId
    const tombFile = await uploadE(rootEId, 'legacy-tomb.txt', Buffer.from('legacy'));
    const tombObj = await withTenantTransaction(dbHandle.db, tenantE, async (tx) => {
      const row = await tx
        .selectFrom('file_objects')
        .select(['object_key'])
        .where('tenant_id', '=', tenantE)
        .where('file_id', '=', tombFile.fileId)
        .where('version_id', '=', tombFile.versionId)
        .executeTakeFirstOrThrow();
      await tx
        .updateTable('file_objects')
        .set({ blob_sha256: null })
        .where('tenant_id', '=', tenantE)
        .where('file_id', '=', tombFile.fileId)
        .where('version_id', '=', tombFile.versionId)
        .execute();
      await tx
        .insertInto('storage_blob_deletions')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantE,
          store_kind: 'sync',
          sha256: sha256Hex(Buffer.from('legacy')),
          object_key: row.object_key,
          size_bytes: '6',
          status: 'pending',
          attempts: 0,
        })
        .execute();
      return row;
    });
    expect(tombObj.object_key).toBeTruthy();

    const tombRes = await app.request(
      `/v1/oltp/files/${tombFile.fileId}/versions/${tombFile.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantE,
          'X-Oltp-User-Id': adminE,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 1 }),
      }
    );
    expect(tombRes.status).toBe(409);
    const tombBody = (await tombRes.json()) as { code: string; incidentId: string };
    expect(tombBody.code).toBe('VERSION_OBJECT_MISSING');
    expect(tombBody.incidentId).toMatch(/^inc-/);

    const [auditRow, outboxRow] = await withTenantTransaction(dbHandle.db, tenantE, (tx) =>
      Promise.all([
        tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'operation_id'])
          .where('tenant_id', '=', tenantE)
          .where('operation_id', '=', tombBody.incidentId)
          .executeTakeFirst(),
        tx
          .selectFrom('outbox_events')
          .select(['event_type', 'operation_id'])
          .where('tenant_id', '=', tenantE)
          .where('operation_id', '=', tombBody.incidentId)
          .executeTakeFirst(),
      ])
    );
    expect(auditRow).toMatchObject({
      action: 'file.version_restore_failed',
      status: 'failed',
      operation_id: tombBody.incidentId,
    });
    expect(outboxRow).toMatchObject({
      event_type: 'file.version_restore_failed',
      operation_id: tombBody.incidentId,
    });
  });

  it('PR #57 Codex round-5 regressions: malformed JSON 400 on destructive routes, legal holds in version status/preview, and group membership expansion warning', async () => {
    const tenantF = crypto.randomUUID();
    const adminF = crypto.randomUUID();
    const newMemberF = crypto.randomUUID();
    const groupF = crypto.randomUUID();

    const uploadF = async (
      folderId: string,
      name: string,
      content: Buffer,
      expected?: { fileId: string; version: string }
    ) => {
      const initRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantF,
          'X-Oltp-User-Id': adminF,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId,
          relativePath: name,
          expectedSha256: sha256Hex(content),
          ...(expected ? { expectedFileId: expected.fileId, expectedVersion: expected.version } : {}),
          totalSizeBytes: content.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(initRes.status).toBe(201);
      const { sessionId } = (await initRes.json()) as { sessionId: string };
      const chunkRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/chunks/0`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantF,
          'X-Oltp-User-Id': adminF,
          'content-type': 'application/octet-stream',
          'x-chunk-sha256': sha256Hex(content),
        },
        body: new Uint8Array(content),
      });
      expect(chunkRes.status).toBe(200);
      const commitRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/commit`, {
        method: 'POST',
        headers: { 'X-Oltp-Tenant-Id': tenantF, 'X-Oltp-User-Id': adminF },
      });
      expect(commitRes.status).toBe(200);
      const json = (await commitRes.json()) as { fileId: string; version: string };
      const obj = await withTenantTransaction(dbHandle.db, tenantF, (tx) =>
        tx
          .selectFrom('file_objects')
          .select(['version_id'])
          .where('tenant_id', '=', tenantF)
          .where('file_id', '=', json.fileId)
          .where('file_version', '=', json.version)
          .executeTakeFirstOrThrow()
      );
      return { fileId: json.fileId, version: json.version, versionId: obj.version_id };
    };

    await withTenantTransaction(dbHandle.db, tenantF, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantF, name: 'Tenant VR F', slug: `vr-f-${tenantF.slice(-6)}` })
        .execute();
      await tx.insertInto('tenant_policies').values({ tenant_id: tenantF, trash_retention_days: 30 }).execute();
      await tx
        .insertInto('users')
        .values([
          { id: adminF, tenant_id: tenantF, email: 'admin@vrf.test', display_name: 'Admin F', role: 'sys_admin' },
          { id: newMemberF, tenant_id: tenantF, email: 'new@vrf.test', display_name: 'New F', role: 'member' },
        ])
        .execute();
      await tx
        .insertInto('groups')
        .values({
          id: groupF,
          tenant_id: tenantF,
          name: 'EngF',
        })
        .execute();
    });

    const { rootFId, purgeFolderFId, groupFolderFId } = await withTenantTransaction(
      dbHandle.db,
      tenantF,
      async (tx) => {
        const mk = async (name: string, parentId: string | null) =>
          (
            await createFolder(tx, {
              tenantId: tenantF,
              actorId: adminF,
              actorEmail: 'admin@vrf.test',
              parentId,
              name,
              classification: 'unset',
            })
          ).folderId;
        const rId = await mk('RootF', null);
        const pfId = await mk('PurgeTargetF', rId);
        const gfId = await mk('GroupFolderF', rId);
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantF,
            target_type: 'folder',
            target_id: gfId,
            grantee_type: 'group',
            grantee_id: groupF,
            role: 'viewer',
            granted_by: adminF,
            created_at: new Date(Date.now() - 10 * 86_400_000),
          })
          .execute();
        return { rootFId: rId, purgeFolderFId: pfId, groupFolderFId: gfId };
      }
    );

    // 1. Codex 5051923203: Malformed JSON returns 400 and performs NO destructive prune/purge
    const p1 = await uploadF(rootFId, 'prune-safe.txt', Buffer.from('v1'));
    const p2 = await uploadF(rootFId, 'prune-safe.txt', Buffer.from('v2'), {
      fileId: p1.fileId,
      version: p1.version,
    });
    expect(Number(p2.version)).toBe(2);
    const badPruneRes = await app.request(`/v1/oltp/files/${p1.fileId}/versions/prune`, {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantF,
        'X-Oltp-User-Id': adminF,
        'content-type': 'application/json',
      },
      body: '{ "dryRun": true, }',
    });
    expect(badPruneRes.status).toBe(400);
    expect(((await badPruneRes.json()) as { code: string }).code).toBe('INVALID_REQUEST');
    const objCountAfterBadPrune = await withTenantTransaction(dbHandle.db, tenantF, (tx) =>
      tx
        .selectFrom('file_objects')
        .select('version_id')
        .where('tenant_id', '=', tenantF)
        .where('file_id', '=', p1.fileId)
        .execute()
    );
    expect(objCountAfterBadPrune).toHaveLength(2);

    await withTenantTransaction(dbHandle.db, tenantF, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: new Date(Date.now() - 40 * 86_400_000) })
        .where('tenant_id', '=', tenantF)
        .where('id', '=', purgeFolderFId)
        .execute()
    );
    const badPurgeRes = await app.request(`/v1/oltp/folders/${purgeFolderFId}/purge`, {
      method: 'DELETE',
      headers: {
        'X-Oltp-Tenant-Id': tenantF,
        'X-Oltp-User-Id': adminF,
        'content-type': 'application/json',
      },
      body: '{ "dryRun": true, }',
    });
    expect(badPurgeRes.status).toBe(400);
    expect(((await badPurgeRes.json()) as { code: string }).code).toBe('INVALID_REQUEST');
    const folderStillExists = await withTenantTransaction(dbHandle.db, tenantF, (tx) =>
      tx
        .selectFrom('folders')
        .select('id')
        .where('tenant_id', '=', tenantF)
        .where('id', '=', purgeFolderFId)
        .executeTakeFirst()
    );
    expect(folderStillExists).toBeDefined();

    // 2. Codex 5051923196: Legal hold marks version as 'protected' with retainUntil: null in GET /versions and restore-preview
    const heldFile = await uploadF(rootFId, 'held-no-policy.txt', Buffer.from('holdme'));
    await withTenantTransaction(dbHandle.db, tenantF, (tx) =>
      tx
        .insertInto('legal_holds')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantF,
          name: 'IndefiniteHoldF',
          target_type: 'file',
          target_id: heldFile.fileId,
          status: 'active',
          created_by: adminF,
        })
        .execute()
    );
    const verRes = await app.request(`/v1/oltp/files/${heldFile.fileId}/versions`, {
      headers: { 'X-Oltp-Tenant-Id': tenantF, 'X-Oltp-User-Id': adminF },
    });
    expect(verRes.status).toBe(200);
    const verJson = (await verRes.json()) as {
      versions: Array<{ versionId: string; retention: { status: string; retainUntil: string | null } }>;
    };
    const heldVer = verJson.versions.find((v) => v.versionId === heldFile.versionId);
    expect(heldVer?.retention.status).toBe('protected');
    expect(heldVer?.retention.retainUntil).toBeNull();

    const prevRes = await app.request(
      `/v1/oltp/files/${heldFile.fileId}/versions/${heldFile.versionId}/restore-preview`,
      { headers: { 'X-Oltp-Tenant-Id': tenantF, 'X-Oltp-User-Id': adminF } }
    );
    expect(prevRes.status).toBe(200);
    const prevJson = (await prevRes.json()) as {
      sourceRetentionStatus: string;
      sourceRetainUntil: string | null;
    };
    expect(prevJson.sourceRetentionStatus).toBe('protected');
    expect(prevJson.sourceRetainUntil).toBeNull();

    // 3. Codex 5051923206: Group membership addition after trash sets expandsSharingScope: true in preview & restore
    const groupFile = await uploadF(groupFolderFId, 'grp-scope.txt', Buffer.from('team'));
    const trashedAt = new Date(Date.now() - 2 * 86_400_000);
    await withTenantTransaction(dbHandle.db, tenantF, async (tx) => {
      await tx
        .updateTable('files')
        .set({ deleted_at: trashedAt })
        .where('tenant_id', '=', tenantF)
        .where('id', '=', groupFile.fileId)
        .execute();
      await tx
        .insertInto('group_members')
        .values({
          tenant_id: tenantF,
          group_id: groupF,
          user_id: newMemberF,
          created_at: new Date(),
        })
        .execute();
    });
    const trashPrevRes = await app.request('/v1/oltp/trash/restore-preview', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantF,
        'X-Oltp-User-Id': adminF,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: groupFile.fileId }),
    });
    expect(trashPrevRes.status).toBe(200);
    expect(((await trashPrevRes.json()) as { expandsSharingScope: boolean }).expandsSharingScope).toBe(true);

    const trashRestRes = await app.request('/v1/oltp/trash/restore', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantF,
        'X-Oltp-User-Id': adminF,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: groupFile.fileId }),
    });
    expect(trashRestRes.status).toBe(200);
    expect(((await trashRestRes.json()) as { expandsSharingScope: boolean }).expandsSharingScope).toBe(true);
  });

  it('PR #57 Codex round-6 regressions: locks live principal across SCIM suspension race and reports root-level trash parentDeleted=false', async () => {
    const tenantG = crypto.randomUUID();
    const adminG = crypto.randomUUID();
    const editorG = crypto.randomUUID();
    const editorCallerG = {
      id: editorG,
      tenantId: tenantG,
      email: 'editor@vrg.test',
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    const uploadG = async (
      folderId: string,
      name: string,
      content: Buffer,
      expected?: { fileId: string; version: string },
      userId: string = editorG
    ) => {
      const initRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantG,
          'X-Oltp-User-Id': userId,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId,
          relativePath: name,
          expectedSha256: sha256Hex(content),
          ...(expected ? { expectedFileId: expected.fileId, expectedVersion: expected.version } : {}),
          totalSizeBytes: content.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(initRes.status).toBe(201);
      const { sessionId } = (await initRes.json()) as { sessionId: string };
      const chunkRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/chunks/0`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantG,
          'X-Oltp-User-Id': userId,
          'content-type': 'application/octet-stream',
          'x-chunk-sha256': sha256Hex(content),
        },
        body: new Uint8Array(content),
      });
      expect(chunkRes.status).toBe(200);
      const commitRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/commit`, {
        method: 'POST',
        headers: { 'X-Oltp-Tenant-Id': tenantG, 'X-Oltp-User-Id': userId },
      });
      expect(commitRes.status).toBe(200);
      const json = (await commitRes.json()) as { fileId: string; version: string };
      return json;
    };

    await withTenantTransaction(dbHandle.db, tenantG, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantG, name: 'Tenant VR G', slug: `vr-g-${tenantG.slice(-6)}` })
        .execute();
      await tx.insertInto('tenant_policies').values({ tenant_id: tenantG, trash_retention_days: 30 }).execute();
      await tx
        .insertInto('users')
        .values([
          { id: adminG, tenant_id: tenantG, email: 'admin@vrg.test', display_name: 'Admin G', role: 'sys_admin' },
          { id: editorG, tenant_id: tenantG, email: 'editor@vrg.test', display_name: 'Editor G', role: 'member' },
        ])
        .execute();
    });

    const rootGId = await withTenantTransaction(dbHandle.db, tenantG, async (tx) => {
      const rId = (
        await createFolder(tx, {
          tenantId: tenantG,
          actorId: adminG,
          actorEmail: 'admin@vrg.test',
          parentId: null,
          name: 'RootG',
          classification: 'unset',
        })
      ).folderId;
      await tx
        .insertInto('permissions')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantG,
          target_type: 'folder',
          target_id: rId,
          grantee_type: 'user',
          grantee_id: editorG,
          role: 'owner',
          granted_by: adminG,
        })
        .execute();
      return rId;
    });

    // 1. Codex 5051987410: Concurrent SCIM suspension (FOR NO KEY UPDATE on users) serializes with pruneOldFileVersions (FOR SHARE)
    const v1 = await uploadG(rootGId, 'race-prune.txt', Buffer.from('one'));
    await uploadG(rootGId, 'race-prune.txt', Buffer.from('two'), { fileId: v1.fileId, version: v1.version });

    let releaseSuspension!: () => void;
    let suspensionLocked!: () => void;
    const lockedPromise = new Promise<void>((resolve) => {
      suspensionLocked = resolve;
    });
    const releasePromise = new Promise<void>((resolve) => {
      releaseSuspension = resolve;
    });

    const suspendTxPromise = withTenantTransaction(dbHandle.db, tenantG, async (tx) => {
      await tx
        .selectFrom('users')
        .select(['id', 'status'])
        .where('tenant_id', '=', tenantG)
        .where('id', '=', editorG)
        .forNoKeyUpdate()
        .executeTakeFirstOrThrow();
      suspensionLocked();
      await releasePromise;
      await tx
        .updateTable('users')
        .set({ status: 'suspended' })
        .where('tenant_id', '=', tenantG)
        .where('id', '=', editorG)
        .execute();
    });

    await lockedPromise;
    const prunePromise = pruneOldFileVersions(dbHandle.db, editorCallerG, {
      fileId: v1.fileId,
      keepLatest: 1,
      dryRun: false,
    });
    releaseSuspension();
    await suspendTxPromise;
    await expect(prunePromise).rejects.toMatchObject({ code: 'UNAUTHORIZED', status: 401 });

    const remainingObjs = await withTenantTransaction(dbHandle.db, tenantG, (tx) =>
      tx
        .selectFrom('file_objects')
        .select('version_id')
        .where('tenant_id', '=', tenantG)
        .where('file_id', '=', v1.fileId)
        .execute()
    );
    expect(remainingObjs).toHaveLength(2);

    // 2. Codex 5051987412: Root-level trashed file (folder_id = NULL) reports parentDeleted: false in restore-preview
    const rootFile = await uploadG(rootGId, 'root-level.txt', Buffer.from('root'), undefined, adminG);
    await withTenantTransaction(dbHandle.db, tenantG, (tx) =>
      tx
        .updateTable('files')
        .set({ folder_id: null, deleted_at: new Date() })
        .where('tenant_id', '=', tenantG)
        .where('id', '=', rootFile.fileId)
        .execute()
    );
    const rootPrevRes = await app.request('/v1/oltp/trash/restore-preview', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantG,
        'X-Oltp-User-Id': adminG,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: rootFile.fileId }),
    });
    expect(rootPrevRes.status).toBe(200);
    const rootPrevJson = (await rootPrevRes.json()) as { parentDeleted: boolean; destinationFolderId: string | null };
    expect(rootPrevJson.destinationFolderId).toBeNull();
    expect(rootPrevJson.parentDeleted).toBe(false);

    // 3. Codex 5052057086: Invalid or explicitly empty prune selectors never default to full prune
    const selFile1 = await uploadG(rootGId, 'sel-prune.txt', Buffer.from('s1'), undefined, adminG);
    await uploadG(
      rootGId,
      'sel-prune.txt',
      Buffer.from('s2'),
      { fileId: selFile1.fileId, version: selFile1.version },
      adminG
    );
    for (const badBody of [
      { versionIds: [null] },
      { versionIds: 'some-version-id' },
      { versionIds: ['   '] },
      { keepLatest: 0 },
      { dryRun: 'true' },
    ]) {
      const badSelRes = await app.request(`/v1/oltp/files/${selFile1.fileId}/versions/prune`, {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantG,
          'X-Oltp-User-Id': adminG,
          'content-type': 'application/json',
        },
        body: JSON.stringify(badBody),
      });
      expect(badSelRes.status).toBe(400);
      expect(((await badSelRes.json()) as { code: string }).code).toBe('INVALID_REQUEST');
    }
    const emptySelRes = await app.request(`/v1/oltp/files/${selFile1.fileId}/versions/prune`, {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantG,
        'X-Oltp-User-Id': adminG,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ versionIds: [] }),
    });
    expect(emptySelRes.status).toBe(200);
    expect(((await emptySelRes.json()) as { prunedCount: number }).prunedCount).toBe(0);
    const selObjs = await withTenantTransaction(dbHandle.db, tenantG, (tx) =>
      tx
        .selectFrom('file_objects')
        .select('version_id')
        .where('tenant_id', '=', tenantG)
        .where('file_id', '=', selFile1.fileId)
        .execute()
    );
    expect(selObjs).toHaveLength(2);

    // 4. Codex 5052107169 & 5052107177: Strict folder-purge dryRun validation and empty backfill selector
    const strictFolderId = await withTenantTransaction(dbHandle.db, tenantG, async (tx) => {
      const fId = (
        await createFolder(tx, {
          tenantId: tenantG,
          actorId: adminG,
          actorEmail: 'admin@vrg.test',
          parentId: rootGId,
          name: 'StrictPurgeG',
          classification: 'unset',
        })
      ).folderId;
      await tx
        .updateTable('folders')
        .set({ deleted_at: new Date(Date.now() - 40 * 86_400_000) })
        .where('tenant_id', '=', tenantG)
        .where('id', '=', fId)
        .execute();
      return fId;
    });
    for (const [qs, body] of [
      ['', { dryRun: 'true' }],
      ['?dryRun=yes', {}],
      ['?dryRun=false', { dryRun: true }],
      ['?maxItemsPerPass=0', {}],
    ] as const) {
      const badFolderPurge = await app.request(`/v1/oltp/folders/${strictFolderId}/purge${qs}`, {
        method: 'DELETE',
        headers: {
          'X-Oltp-Tenant-Id': tenantG,
          'X-Oltp-User-Id': adminG,
          'content-type': 'application/json',
        },
        body: JSON.stringify(body),
      });
      expect(badFolderPurge.status).toBe(400);
      expect(((await badFolderPurge.json()) as { code: string }).code).toBe('INVALID_REQUEST');
    }
    const strictFolderStillPresent = await withTenantTransaction(dbHandle.db, tenantG, (tx) =>
      tx
        .selectFrom('folders')
        .select('id')
        .where('tenant_id', '=', tenantG)
        .where('id', '=', strictFolderId)
        .executeTakeFirst()
    );
    expect(strictFolderStillPresent).toBeDefined();

    // Backfill rejects invalid fileIds and treats explicit [] as a 0-row no-op
    for (const badBf of [{ fileIds: [null] }, { fileIds: 'not-array' }, { folderId: '  ' }]) {
      const badBfRes = await app.request('/v1/oltp/governance/version-retentions/backfill', {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantG,
          'X-Oltp-User-Id': adminG,
          'content-type': 'application/json',
        },
        body: JSON.stringify(badBf),
      });
      expect(badBfRes.status).toBe(400);
      expect(((await badBfRes.json()) as { code: string }).code).toBe('INVALID_REQUEST');
    }
    const emptyBfRes = await app.request('/v1/oltp/governance/version-retentions/backfill', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantG,
        'X-Oltp-User-Id': adminG,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ fileIds: [] }),
    });
    expect(emptyBfRes.status).toBe(200);
    expect(((await emptyBfRes.json()) as { evaluatedVersions: number }).evaluatedVersions).toBe(0);

    const bfAudits = await withTenantTransaction(dbHandle.db, tenantG, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantG)
        .where('action', '=', 'version_retention.backfill')
        .execute()
    );
    expect(bfAudits.length).toBeGreaterThanOrEqual(1);
    expect(bfAudits[0]?.status).toBe('allowed');
  });

  it('PR #57 Codex round-9 regressions: replacement uploads carry forward unexpired retention snapshots and parent folder move warns expandsSharingScope', async () => {
    const tenantH = crypto.randomUUID();
    const adminH = crypto.randomUUID();
    const viewerH = crypto.randomUUID();
    const adminCallerH = {
      id: adminH,
      tenantId: tenantH,
      email: 'admin@vrh.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    const uploadH = async (
      folderId: string,
      name: string,
      content: Buffer,
      expected?: { fileId: string; version: string }
    ) => {
      const initRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantH,
          'X-Oltp-User-Id': adminH,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId,
          relativePath: name,
          expectedSha256: sha256Hex(content),
          ...(expected ? { expectedFileId: expected.fileId, expectedVersion: expected.version } : {}),
          totalSizeBytes: content.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(initRes.status).toBe(201);
      const { sessionId } = (await initRes.json()) as { sessionId: string };
      const chunkRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/chunks/0`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantH,
          'X-Oltp-User-Id': adminH,
          'content-type': 'application/octet-stream',
          'x-chunk-sha256': sha256Hex(content),
        },
        body: new Uint8Array(content),
      });
      expect(chunkRes.status).toBe(200);
      const commitRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/commit`, {
        method: 'POST',
        headers: { 'X-Oltp-Tenant-Id': tenantH, 'X-Oltp-User-Id': adminH },
      });
      expect(commitRes.status).toBe(200);
      const json = (await commitRes.json()) as { fileId: string; version: string };
      const obj = await withTenantTransaction(dbHandle.db, tenantH, (tx) =>
        tx
          .selectFrom('file_objects')
          .select(['version_id'])
          .where('tenant_id', '=', tenantH)
          .where('file_id', '=', json.fileId)
          .where('file_version', '=', json.version)
          .executeTakeFirstOrThrow()
      );
      return { fileId: json.fileId, version: json.version, versionId: obj.version_id };
    };

    await withTenantTransaction(dbHandle.db, tenantH, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantH, name: 'Tenant VR H', slug: `vr-h-${tenantH.slice(-6)}` })
        .execute();
      await tx.insertInto('tenant_policies').values({ tenant_id: tenantH, trash_retention_days: 30 }).execute();
      await tx
        .insertInto('users')
        .values([
          { id: adminH, tenant_id: tenantH, email: 'admin@vrh.test', display_name: 'Admin H', role: 'sys_admin' },
          { id: viewerH, tenant_id: tenantH, email: 'viewer@vrh.test', display_name: 'Viewer H', role: 'member' },
        ])
        .execute();
    });

    const { retainedHId, sharedParentHId, workFolderHId } = await withTenantTransaction(
      dbHandle.db,
      tenantH,
      async (tx) => {
        const mk = async (name: string, parentId: string | null) =>
          (
            await createFolder(tx, {
              tenantId: tenantH,
              actorId: adminH,
              actorEmail: 'admin@vrh.test',
              parentId,
              name,
              classification: 'unset',
            })
          ).folderId;
        const retId = await mk('RetainedH', null);
        const spId = await mk('SharedParentH', null);
        const wfId = await mk('WorkFolderH', null);
        // Pre-existing permission on sharedParentH created well before the file is trashed.
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantH,
            target_type: 'folder',
            target_id: spId,
            grantee_type: 'user',
            grantee_id: viewerH,
            role: 'viewer',
            granted_by: adminH,
            created_at: new Date(Date.now() - 10 * 86_400_000),
          })
          .execute();
        return { retainedHId: retId, sharedParentHId: spId, workFolderHId: wfId };
      }
    );

    // 1. Codex 5052165455: Replacement uploads carry forward unexpired retention snapshot after policy disabled
    const polRes = await app.request('/v1/oltp/governance/retention-policies', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantH,
        'X-Oltp-User-Id': adminH,
        'content-type': 'application/json',
        'Idempotency-Key': `rp-${crypto.randomUUID()}`,
      },
      body: JSON.stringify({
        name: 'CarryForward90d',
        targetType: 'folder',
        targetValue: retainedHId,
        retentionDays: 90,
        enabled: true,
      }),
    });
    expect(polRes.status).toBe(201);
    const { retentionPolicy } = (await polRes.json()) as { retentionPolicy: { id: string } };
    const v1 = await uploadH(retainedHId, 'cf.txt', Buffer.from('v1'));

    const disableRes = await app.request(`/v1/oltp/governance/retention-policies/${retentionPolicy.id}`, {
      method: 'PATCH',
      headers: {
        'X-Oltp-Tenant-Id': tenantH,
        'X-Oltp-User-Id': adminH,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 1, enabled: false }),
    });
    expect(disableRes.status).toBe(200);

    const v2 = await uploadH(retainedHId, 'cf.txt', Buffer.from('v2'), {
      fileId: v1.fileId,
      version: v1.version,
    });
    await uploadH(retainedHId, 'cf.txt', Buffer.from('v3'), {
      fileId: v2.fileId,
      version: v2.version,
    });

    const [snap1, snap2] = await withTenantTransaction(dbHandle.db, tenantH, (tx) =>
      Promise.all([
        tx
          .selectFrom('file_version_retentions')
          .select('retain_until')
          .where('tenant_id', '=', tenantH)
          .where('file_id', '=', v1.fileId)
          .where('version_id', '=', v1.versionId)
          .executeTakeFirstOrThrow(),
        tx
          .selectFrom('file_version_retentions')
          .select('retain_until')
          .where('tenant_id', '=', tenantH)
          .where('file_id', '=', v2.fileId)
          .where('version_id', '=', v2.versionId)
          .executeTakeFirst(),
      ])
    );
    expect(snap2).toBeDefined();
    expect(snap2!.retain_until.getTime()).toBe(snap1.retain_until.getTime());

    const pruneV2 = await pruneOldFileVersions(dbHandle.db, adminCallerH, {
      fileId: v1.fileId,
      versionIds: [v2.versionId],
    });
    expect(pruneV2.prunedCount).toBe(0);
    expect(pruneV2.skippedCount).toBe(1);

    // 2. Codex 5052165450: Moving active parent under pre-existing shared ancestor warns expandsSharingScope=true
    const movedFile = await uploadH(workFolderHId, 'moved-scope.txt', Buffer.from('secret'));
    const trashedAt = new Date(Date.now() - 2 * 86_400_000);
    await withTenantTransaction(dbHandle.db, tenantH, async (tx) => {
      await tx
        .updateTable('files')
        .set({ deleted_at: trashedAt })
        .where('tenant_id', '=', tenantH)
        .where('id', '=', movedFile.fileId)
        .execute();
    });
    await withTenantTransaction(dbHandle.db, tenantH, (tx) =>
      moveFolderSubtree(tx, {
        tenantId: tenantH,
        actorId: adminH,
        actorEmail: 'admin@vrh.test',
        folderId: workFolderHId,
        targetParentId: sharedParentHId,
      })
    );
    const prevMoveRes = await app.request('/v1/oltp/trash/restore-preview', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantH,
        'X-Oltp-User-Id': adminH,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: movedFile.fileId }),
    });
    expect(prevMoveRes.status).toBe(200);
    expect(((await prevMoveRes.json()) as { expandsSharingScope: boolean }).expandsSharingScope).toBe(true);

    const restMoveRes = await app.request('/v1/oltp/trash/restore', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantH,
        'X-Oltp-User-Id': adminH,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'file', targetId: movedFile.fileId }),
    });
    expect(restMoveRes.status).toBe(200);
    expect(((await restMoveRes.json()) as { expandsSharingScope: boolean }).expandsSharingScope).toBe(true);

    // 3. Codex 5052215137: Restoring an un-snapshotted v1 while current v2 has an unexpired snapshot
    //    carries v2's deadline onto v3 even after the policy is disabled.
    const noPolFolderId = await withTenantTransaction(dbHandle.db, tenantH, (tx) =>
      createFolder(tx, {
        tenantId: tenantH,
        actorId: adminH,
        actorEmail: 'admin@vrh.test',
        parentId: null,
        name: 'RestoreCarryH',
        classification: 'unset',
      }).then((r) => r.folderId)
    );
    const rc1 = await uploadH(noPolFolderId, 'rc.txt', Buffer.from('old-no-snap'));
    const rcPolRes = await app.request('/v1/oltp/governance/retention-policies', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantH,
        'X-Oltp-User-Id': adminH,
        'content-type': 'application/json',
        'Idempotency-Key': `rp-${crypto.randomUUID()}`,
      },
      body: JSON.stringify({
        name: 'RcPolicy90d',
        targetType: 'folder',
        targetValue: noPolFolderId,
        retentionDays: 90,
        enabled: true,
      }),
    });
    expect(rcPolRes.status).toBe(201);
    const rcPolId = ((await rcPolRes.json()) as { retentionPolicy: { id: string } }).retentionPolicy.id;
    const rc2 = await uploadH(noPolFolderId, 'rc.txt', Buffer.from('new-with-snap'), {
      fileId: rc1.fileId,
      version: rc1.version,
    });
    const disableRcPolRes = await app.request(`/v1/oltp/governance/retention-policies/${rcPolId}`, {
      method: 'PATCH',
      headers: {
        'X-Oltp-Tenant-Id': tenantH,
        'X-Oltp-User-Id': adminH,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 1, enabled: false }),
    });
    expect(disableRcPolRes.status).toBe(200);
    const rcRestoreRes = await app.request(
      `/v1/oltp/files/${rc1.fileId}/versions/${rc1.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantH,
          'X-Oltp-User-Id': adminH,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 2 }),
      }
    );
    expect(rcRestoreRes.status).toBe(200);
    const rcRestoreJson = (await rcRestoreRes.json()) as { restoredVersionId: string };
    const [rcSnap2, rcSnap3] = await withTenantTransaction(dbHandle.db, tenantH, (tx) =>
      Promise.all([
        tx
          .selectFrom('file_version_retentions')
          .select('retain_until')
          .where('tenant_id', '=', tenantH)
          .where('file_id', '=', rc1.fileId)
          .where('version_id', '=', rc2.versionId)
          .executeTakeFirstOrThrow(),
        tx
          .selectFrom('file_version_retentions')
          .select('retain_until')
          .where('tenant_id', '=', tenantH)
          .where('file_id', '=', rc1.fileId)
          .where('version_id', '=', rcRestoreJson.restoredVersionId)
          .executeTakeFirst(),
      ])
    );
    expect(rcSnap3).toBeDefined();
    expect(rcSnap3!.retain_until.getTime()).toBe(rcSnap2.retain_until.getTime());
  });

  it('PR #57 Codex round-11 regressions: strictly validates restore body fields and propagates unexpected errors from scheduled empty-folder purge', async () => {
    const tenantI = `tenant-vr-i-${crypto.randomUUID().slice(0, 8)}`;
    const adminI = `u-vr-admin-i-${crypto.randomUUID().slice(0, 8)}`;
    const adminCallerI = {
      id: adminI,
      tenantId: tenantI,
      email: 'admin@vri.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    const uploadI = async (
      folderId: string,
      name: string,
      content: Buffer,
      expected?: { fileId: string; version: string }
    ): Promise<{ fileId: string; version: string; versionId: string }> => {
      const initRes = await app.request('/v1/oltp/sync/uploads/init', {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantI,
          'X-Oltp-User-Id': adminI,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          folderId,
          relativePath: name,
          expectedSha256: sha256Hex(content),
          ...(expected ? { expectedFileId: expected.fileId, expectedVersion: expected.version } : {}),
          totalSizeBytes: content.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        }),
      });
      expect(initRes.status).toBe(201);
      const { sessionId } = (await initRes.json()) as { sessionId: string };
      const putRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/chunks/0`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantI,
          'X-Oltp-User-Id': adminI,
          'x-chunk-sha256': sha256Hex(content),
          'content-type': 'application/octet-stream',
        },
        body: new Uint8Array(content),
      });
      expect(putRes.status).toBe(200);
      const commitRes = await app.request(`/v1/oltp/sync/uploads/${sessionId}/commit`, {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantI,
          'X-Oltp-User-Id': adminI,
        },
      });
      expect(commitRes.status).toBe(200);
      const json = (await commitRes.json()) as { fileId: string; version: string };
      const obj = await withTenantTransaction(dbHandle.db, tenantI, (tx) =>
        tx
          .selectFrom('file_objects')
          .select(['version_id'])
          .where('tenant_id', '=', tenantI)
          .where('file_id', '=', json.fileId)
          .where('file_version', '=', json.version)
          .executeTakeFirstOrThrow()
      );
      return { fileId: json.fileId, version: json.version, versionId: obj.version_id };
    };

    const rawSessionToken = crypto.randomBytes(32).toString('base64url');
    const sessionTokenHash = sha256Hex(Buffer.from(rawSessionToken, 'utf8'));
    let folderIId = '';
    let emptyExpiredFolderId = '';

    await withTenantTransaction(dbHandle.db, tenantI, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantI, name: 'Tenant VR I', slug: `vr-i-${tenantI.slice(-6)}` })
        .execute();
      await tx
        .insertInto('tenant_policies')
        .values({ tenant_id: tenantI, trash_retention_days: 30 })
        .execute();
      await tx
        .insertInto('users')
        .values({
          id: adminI,
          tenant_id: tenantI,
          email: 'admin@vri.test',
          display_name: 'Admin I',
          role: 'sys_admin',
          user_type: 'member',
          status: 'active',
        })
        .execute();
      await tx
        .insertInto('sessions')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantI,
          user_id: adminI,
          token_hash: sessionTokenHash,
          expires_at: new Date(Date.now() + 3600_000),
          revoked_at: null,
        })
        .execute();
      folderIId = (
        await createFolder(tx, {
          tenantId: tenantI,
          actorId: adminI,
          actorEmail: 'admin@vri.test',
          parentId: null,
          name: 'StrictRestoreI',
          classification: 'unset',
        })
      ).folderId;
      emptyExpiredFolderId = (
        await createFolder(tx, {
          tenantId: tenantI,
          actorId: adminI,
          actorEmail: 'admin@vri.test',
          parentId: null,
          name: 'EmptyExpiredI',
          classification: 'unset',
        })
      ).folderId;
    });

    // 1. Strict restore precondition validation (Codex 5052254963)
    const v1 = await uploadI(folderIId, 'strict.txt', Buffer.from('version-1'));
    const v2 = await uploadI(folderIId, 'strict.txt', Buffer.from('version-2'), {
      fileId: v1.fileId,
      version: v1.version,
    });

    // Numeric string precondition must be enforced (not silently dropped)
    const conflictRes = await app.request(
      `/v1/oltp/files/${v1.fileId}/versions/${v1.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantI,
          'X-Oltp-User-Id': adminI,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: '1' }),
      }
    );
    expect(conflictRes.status).toBe(409);
    expect(((await conflictRes.json()) as { code: string }).code).toBe('VERSION_CONFLICT');

    // Stale expectedCurrentVersionId with matching expectedVersion must independently return 409
    const staleVersionIdRes = await app.request(
      `/v1/oltp/files/${v1.fileId}/versions/${v1.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantI,
          'X-Oltp-User-Id': adminI,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          expectedVersion: '2',
          expectedCurrentVersionId: v1.versionId,
        }),
      }
    );
    expect(staleVersionIdRes.status).toBe(409);
    expect(((await staleVersionIdRes.json()) as { code: string }).code).toBe('VERSION_CONFLICT');

    // Invalid types/values must return 400 INVALID_REQUEST
    const invalidPayloads: Array<Record<string, unknown>> = [
      { expectedVersion: 'abc' },
      { expectedVersion: 0 },
      { expectedVersion: -1 },
      { expectedVersion: null },
      { expectedVersion: '' },
      { expectedCurrentVersionId: 123 },
      { expectedCurrentVersionId: '   ' },
      { reason: 123 },
    ];
    for (const payload of invalidPayloads) {
      const badRes = await app.request(
        `/v1/oltp/files/${v1.fileId}/versions/${v1.versionId}/restore`,
        {
          method: 'POST',
          headers: {
            'X-Oltp-Tenant-Id': tenantI,
            'X-Oltp-User-Id': adminI,
            'content-type': 'application/json',
          },
          body: JSON.stringify(payload),
        }
      );
      expect(badRes.status, `payload ${JSON.stringify(payload)}`).toBe(400);
      expect(((await badRes.json()) as { code: string }).code).toBe('INVALID_REQUEST');
    }

    // Web BFF endpoint parity check with real session cookie + CSRF Origin
    const webAppOrigin = 'http://localhost';
    const webApp = createOltpApp({
      db: dbHandle.db,
      syncObjectStore,
      oidc: {
        appOrigin: webAppOrigin,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });
    const sessionCookie = `files_session_local=${encodeURIComponent(rawSessionToken)}`;

    const bffConflict = await webApp.request(
      `${webAppOrigin}/api/files/${v1.fileId}/versions/${v1.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          Origin: webAppOrigin,
          Cookie: sessionCookie,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: '1' }),
      }
    );
    expect(bffConflict.status).toBe(409);
    expect(((await bffConflict.json()) as { code: string }).code).toBe('VERSION_CONFLICT');

    const bffStaleVersionId = await webApp.request(
      `${webAppOrigin}/api/files/${v1.fileId}/versions/${v1.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          Origin: webAppOrigin,
          Cookie: sessionCookie,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          expectedVersion: '2',
          expectedCurrentVersionId: v1.versionId,
        }),
      }
    );
    expect(bffStaleVersionId.status).toBe(409);
    expect(((await bffStaleVersionId.json()) as { code: string }).code).toBe('VERSION_CONFLICT');

    for (const payload of invalidPayloads) {
      const bffInvalid = await webApp.request(
        `${webAppOrigin}/api/files/${v1.fileId}/versions/${v1.versionId}/restore`,
        {
          method: 'POST',
          headers: {
            Origin: webAppOrigin,
            Cookie: sessionCookie,
            'content-type': 'application/json',
          },
          body: JSON.stringify(payload),
        }
      );
      expect(bffInvalid.status, `BFF payload ${JSON.stringify(payload)}`).toBe(400);
      expect(((await bffInvalid.json()) as { code: string }).code).toBe('INVALID_REQUEST');
    }

    // Valid numeric string + versionId + reason succeeds
    const validRes = await app.request(
      `/v1/oltp/files/${v1.fileId}/versions/${v1.versionId}/restore`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantI,
          'X-Oltp-User-Id': adminI,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          expectedVersion: '2',
          expectedCurrentVersionId: v2.versionId,
          reason: 'valid numeric string precondition',
        }),
      }
    );
    expect(validRes.status).toBe(200);

    // 2. Scheduled trash purge empty-folder loop propagates AuditCapacityExceededError (Codex 5052254966)
    const sixtyDaysAgo = new Date(Date.now() - 60 * 86_400_000);
    await withTenantTransaction(dbHandle.db, tenantI, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: sixtyDaysAgo })
        .where('tenant_id', '=', tenantI)
        .where('id', '=', emptyExpiredFolderId)
        .execute()
    );

    await expect(
      runScheduledTrashPurgeCycle(dbHandle.db, adminCallerI, {
        syncObjectStore,
        auditCapacityPolicy: {
          maxPendingCount: 0,
          enforceWriteHalt: true,
        },
      })
    ).rejects.toMatchObject({ name: 'AuditCapacityExceededError' });

    const [scheduledJobRow, folderStillExists] = await withTenantTransaction(
      dbHandle.db,
      tenantI,
      (tx) =>
        Promise.all([
          tx
            .selectFrom('purge_jobs')
            .select(['job_kind', 'status'])
            .where('tenant_id', '=', tenantI)
            .where('job_kind', '=', 'scheduled_trash_purge')
            .orderBy('created_at', 'desc')
            .executeTakeFirst(),
          tx
            .selectFrom('folders')
            .select(['id', 'deleted_at'])
            .where('tenant_id', '=', tenantI)
            .where('id', '=', emptyExpiredFolderId)
            .executeTakeFirst(),
        ])
    );
    // Confirms fileJob completed and the error originated inside the empty-folder purge loop
    expect(scheduledJobRow).toEqual({ job_kind: 'scheduled_trash_purge', status: 'completed' });
    expect(folderStillExists?.id).toBe(emptyExpiredFolderId);

    // 3. P2 regression: scheduled purge rejects demoted/non-admin with FORBIDDEN (never masked as FOLDER_NOT_FOUND),
    //    while manual folder_purge preserves C-1 visibility masking (FOLDER_NOT_FOUND).
    const demotedUserI = `u-vr-demoted-i-${crypto.randomUUID().slice(0, 8)}`;
    await withTenantTransaction(dbHandle.db, tenantI, (tx) =>
      tx
        .insertInto('users')
        .values({
          id: demotedUserI,
          tenant_id: tenantI,
          email: 'demoted@vri.test',
          display_name: 'Demoted User I',
          role: 'member',
          user_type: 'member',
          status: 'active',
        })
        .execute()
    );
    const demotedCallerI = {
      id: demotedUserI,
      tenantId: tenantI,
      email: 'demoted@vri.test',
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    await expect(
      executeBulkOrFolderPurge(
        dbHandle.db,
        demotedCallerI,
        {
          operationId: `sched-fld-demoted-${crypto.randomUUID().slice(0, 8)}`,
          jobKind: 'folder_purge',
          targetFolderId: emptyExpiredFolderId,
          dryRun: false,
          enforceTrashExpiry: true,
          requireTenantAdmin: true,
        },
        { syncObjectStore }
      )
    ).rejects.toMatchObject({ code: 'FORBIDDEN', status: 403 });

    await expect(
      executeBulkOrFolderPurge(
        dbHandle.db,
        demotedCallerI,
        {
          operationId: `sched-file-demoted-${crypto.randomUUID().slice(0, 8)}`,
          jobKind: 'scheduled_trash_purge',
          fileIds: [],
          dryRun: false,
          enforceTrashExpiry: true,
        },
        { syncObjectStore }
      )
    ).rejects.toMatchObject({ code: 'FORBIDDEN', status: 403 });

    await expect(
      executeBulkOrFolderPurge(
        dbHandle.db,
        demotedCallerI,
        {
          operationId: `manual-fld-masked-${crypto.randomUUID().slice(0, 8)}`,
          jobKind: 'folder_purge',
          targetFolderId: emptyExpiredFolderId,
          dryRun: false,
        },
        { syncObjectStore }
      )
    ).rejects.toMatchObject({ code: 'FOLDER_NOT_FOUND', status: 404 });

    // 4. Codex 5052405910: folder-restore expandsSharingScope includes reachable descendant grants
    //    (group membership added while parent folder is trashed), while excluding individually trashed descendants.
    const newMemberI = `u-vr-newmem-i-${crypto.randomUUID().slice(0, 8)}`;
    const descGroupId = crypto.randomUUID();
    const trashedSubGroupId = crypto.randomUUID();
    let subtreeParentId = '';
    let subtreeChildId = '';
    let indivTrashedChildId = '';
    let negParentId = '';

    await withTenantTransaction(dbHandle.db, tenantI, async (tx) => {
      await tx
        .insertInto('users')
        .values({
          id: newMemberI,
          tenant_id: tenantI,
          email: 'newmem@vri.test',
          display_name: 'New Member I',
          role: 'member',
          user_type: 'member',
          status: 'active',
        })
        .execute();
      await tx
        .insertInto('groups')
        .values([
          { id: descGroupId, tenant_id: tenantI, name: 'SubtreeDescGroupI' },
          { id: trashedSubGroupId, tenant_id: tenantI, name: 'TrashedSubGroupI' },
        ])
        .execute();

      subtreeParentId = (
        await createFolder(tx, {
          tenantId: tenantI,
          actorId: adminI,
          actorEmail: 'admin@vri.test',
          parentId: null,
          name: 'SubtreeParentI',
          classification: 'unset',
        })
      ).folderId;
      subtreeChildId = (
        await createFolder(tx, {
          tenantId: tenantI,
          actorId: adminI,
          actorEmail: 'admin@vri.test',
          parentId: subtreeParentId,
          name: 'SubtreeChildI',
          classification: 'unset',
        })
      ).folderId;

      negParentId = (
        await createFolder(tx, {
          tenantId: tenantI,
          actorId: adminI,
          actorEmail: 'admin@vri.test',
          parentId: null,
          name: 'NegParentI',
          classification: 'unset',
        })
      ).folderId;
      indivTrashedChildId = (
        await createFolder(tx, {
          tenantId: tenantI,
          actorId: adminI,
          actorEmail: 'admin@vri.test',
          parentId: negParentId,
          name: 'IndivTrashedChildI',
          classification: 'unset',
        })
      ).folderId;
    });

    // Upload a file inside subtreeChildId and grant group access on that descendant file
    const descFile = await uploadI(subtreeChildId, 'desc.txt', Buffer.from('subtree-secret'));
    const parentTrashedAt = new Date(Date.now() - 2 * 86_400_000);
    const oldGrantTime = new Date(Date.now() - 5 * 86_400_000);
    const earlierChildTrashAt = new Date(Date.now() - 4 * 86_400_000);

    await withTenantTransaction(dbHandle.db, tenantI, async (tx) => {
      // Backdate auto-created folder permissions so only the group_members addition is newer than parentTrashedAt
      await tx
        .updateTable('permissions')
        .set({ created_at: oldGrantTime })
        .where('tenant_id', '=', tenantI)
        .where('target_type', '=', 'folder')
        .where('target_id', 'in', [subtreeParentId, subtreeChildId, negParentId, indivTrashedChildId])
        .execute();

      await tx
        .insertInto('permissions')
        .values([
          {
            id: crypto.randomUUID(),
            tenant_id: tenantI,
            target_type: 'file',
            target_id: descFile.fileId,
            grantee_type: 'group',
            grantee_id: descGroupId,
            role: 'viewer',
            granted_by: adminI,
            created_at: oldGrantTime,
          },
          {
            id: crypto.randomUUID(),
            tenant_id: tenantI,
            target_type: 'folder',
            target_id: indivTrashedChildId,
            grantee_type: 'group',
            grantee_id: trashedSubGroupId,
            role: 'viewer',
            granted_by: adminI,
            created_at: oldGrantTime,
          },
        ])
        .execute();

      await tx
        .updateTable('folders')
        .set({ deleted_at: parentTrashedAt })
        .where('tenant_id', '=', tenantI)
        .where('id', 'in', [subtreeParentId, negParentId])
        .execute();
      await tx
        .updateTable('folders')
        .set({ deleted_at: earlierChildTrashAt })
        .where('tenant_id', '=', tenantI)
        .where('id', '=', indivTrashedChildId)
        .execute();

      // Add new member to both groups AFTER parent folders were trashed
      await tx
        .insertInto('group_members')
        .values([
          {
            tenant_id: tenantI,
            group_id: descGroupId,
            user_id: newMemberI,
            created_at: new Date(),
          },
          {
            tenant_id: tenantI,
            group_id: trashedSubGroupId,
            user_id: newMemberI,
            created_at: new Date(),
          },
        ])
        .execute();
    });

    // Negative check: individually trashed child stays trashed when negParentId is restored
    const negPrevRes = await app.request('/v1/oltp/trash/restore-preview', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantI,
        'X-Oltp-User-Id': adminI,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'folder', targetId: negParentId }),
    });
    expect(negPrevRes.status).toBe(200);
    expect(((await negPrevRes.json()) as { expandsSharingScope: boolean }).expandsSharingScope).toBe(false);

    // Positive check: descendant file grant expanded via group membership warns in both preview & restore
    const subPrevRes = await app.request('/v1/oltp/trash/restore-preview', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantI,
        'X-Oltp-User-Id': adminI,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'folder', targetId: subtreeParentId }),
    });
    expect(subPrevRes.status).toBe(200);
    expect(((await subPrevRes.json()) as { expandsSharingScope: boolean }).expandsSharingScope).toBe(true);

    const subRestRes = await app.request('/v1/oltp/trash/restore', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantI,
        'X-Oltp-User-Id': adminI,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ targetType: 'folder', targetId: subtreeParentId }),
    });
    expect(subRestRes.status).toBe(200);
    expect(((await subRestRes.json()) as { expandsSharingScope: boolean }).expandsSharingScope).toBe(true);

    const folderRestoreAudits = await withTenantTransaction(dbHandle.db, tenantI, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_type', 'target_id', 'status'])
        .where('tenant_id', '=', tenantI)
        .where('action', '=', 'trash.restore')
        .where('target_type', '=', 'folder')
        .where('target_id', '=', subtreeParentId)
        .execute()
    );
    expect(folderRestoreAudits).toHaveLength(1);
    expect(folderRestoreAudits[0]?.status).toBe('allowed');
  });

  it('Batch B-3: authz negative tests for version-retention-repository', async () => {
    const suf = crypto.randomUUID().slice(0, 6);
    const ownerId = `u-vrb3-own-${suf}`;
    const editorId = `u-vrb3-ed-${suf}`;
    const viewerId = `u-vrb3-vw-${suf}`;
    const uploaderId = `u-vrb3-up-${suf}`;
    const outsiderId = `u-vrb3-out-${suf}`;
    const mkUser = (id: string, role: OltpAuthUser['role'] = 'member'): OltpAuthUser => ({
      id,
      tenantId: tenantA,
      email: `${id}@vrb3.test`,
      role,
      userType: 'member',
      status: 'active',
    });
    const adminUser = mkUser(adminA, 'sys_admin');
    const ownerU = mkUser(ownerId);
    const editorU = mkUser(editorId);
    const viewerU = mkUser(viewerId);
    const uploaderU = mkUser(uploaderId);
    const outsiderU = mkUser(outsiderId);

    const { fId, otherFId, trashedFId } = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('users')
        .values([
          { id: ownerId, tenant_id: tenantA, email: ownerU.email, display_name: 'VRB3 Owner', role: 'member', user_type: 'member', status: 'active' },
          { id: editorId, tenant_id: tenantA, email: editorU.email, display_name: 'VRB3 Editor', role: 'member', user_type: 'member', status: 'active' },
          { id: viewerId, tenant_id: tenantA, email: viewerU.email, display_name: 'VRB3 Viewer', role: 'member', user_type: 'member', status: 'active' },
          { id: uploaderId, tenant_id: tenantA, email: uploaderU.email, display_name: 'VRB3 Uploader', role: 'member', user_type: 'member', status: 'active' },
          { id: outsiderId, tenant_id: tenantA, email: outsiderU.email, display_name: 'VRB3 Outsider', role: 'member', user_type: 'member', status: 'active' },
        ])
        .execute();
      const f = await createFolder(tx, { tenantId: tenantA, actorId: adminA, actorEmail: 'admin@vr.test', parentId: null, name: `VRB3Main-${suf}` });
      const of = await createFolder(tx, { tenantId: tenantA, actorId: adminA, actorEmail: 'admin@vr.test', parentId: null, name: `VRB3Other-${suf}` });
      const tf = await createFolder(tx, { tenantId: tenantA, actorId: adminA, actorEmail: 'admin@vr.test', parentId: null, name: `VRB3Trashed-${suf}` });
      await tx
        .insertInto('permissions')
        .values([
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: f.folderId, grantee_type: 'user', grantee_id: ownerId, role: 'owner', granted_by: adminA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: f.folderId, grantee_type: 'user', grantee_id: editorId, role: 'editor', granted_by: adminA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: f.folderId, grantee_type: 'user', grantee_id: viewerId, role: 'viewer', granted_by: adminA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: f.folderId, grantee_type: 'user', grantee_id: uploaderId, role: 'uploader', granted_by: adminA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: tf.folderId, grantee_type: 'user', grantee_id: ownerId, role: 'owner', granted_by: adminA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: tf.folderId, grantee_type: 'user', grantee_id: editorId, role: 'editor', granted_by: adminA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: tf.folderId, grantee_type: 'user', grantee_id: viewerId, role: 'viewer', granted_by: adminA },
        ])
        .execute();
      return { fId: f.folderId, otherFId: of.folderId, trashedFId: tf.folderId };
    });

    // Seed active file with 2 versions, a pending file, and a trashed file
    const v1 = await uploadViaSync(adminA, fId, 'vrb3.txt', Buffer.from('vrb3-content-v1'));
    const v2 = await uploadViaSync(adminA, fId, 'vrb3.txt', Buffer.from('vrb3-content-v2'), { fileId: v1.fileId, version: v1.version });
    const pendingFileId = crypto.randomUUID();
    const pendingVerId = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('files')
        .values({
          id: pendingFileId,
          tenant_id: tenantA,
          folder_id: fId,
          name: 'pending.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '5',
          upload_state: 'pending',
          classification: 'unset',
          version: '1',
          current_version_id: pendingVerId,
          created_by: adminA,
          updated_by: adminA,
        })
        .execute();
      await tx
        .insertInto('file_objects')
        .values({
          tenant_id: tenantA,
          file_id: pendingFileId,
          file_version: '1',
          version_id: pendingVerId,
          object_key: `${tenantA}/${pendingFileId}/v1.bin`,
          content_sha256: sha256Hex(Buffer.from('hello')),
          size_bytes: '5',
          created_by: adminA,
        })
        .execute();
    });

    const trashedFile = await uploadViaSync(adminA, fId, 'trashed.txt', Buffer.from('trashed-content'));
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx.updateTable('files').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', trashedFile.fileId).execute();
      await tx.updateTable('folders').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', trashedFId).execute();
    });

    // Tokens for list/get metadata checks
    const verTok = await createApiToken(dbHandle.db, adminUser, {
      name: `vrb3-ver-${suf}`,
      scopes: ['files:versions:read'],
      folderIds: [fId],
      includeSubfolders: false,
      expiresInDays: 7,
    }, {});
    const verOtherTok = await createApiToken(dbHandle.db, adminUser, {
      name: `vrb3-ver-other-${suf}`,
      scopes: ['files:versions:read'],
      folderIds: [otherFId],
      includeSubfolders: false,
      expiresInDays: 7,
    }, {});
    const withTok = (u: OltpAuthUser, tok: Awaited<ReturnType<typeof createApiToken>>): OltpAuthUser => ({
      ...u,
      apiToken: {
        id: tok.apiToken.id,
        tokenPrefix: tok.token.slice(0, 12),
        scopes: tok.apiToken.scopes,
        folderIds: tok.apiToken.folderIds,
        includeSubfolders: tok.apiToken.includeSubfolders,
        expiresAt: tok.apiToken.expiresAt,
      },
    });

    // L160 — assertNoApiToken rejects API tokens on admin/write ops
    await expect(getPurgeJob(dbHandle.db, withTok(adminUser, verTok), crypto.randomUUID())).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // L791, L4028, L4662 — non-admin denied backfillVersionRetentions, getPurgeJob, runScheduledTrashPurgeCycle
    await expect(backfillVersionRetentions(dbHandle.db, ownerU, { folderId: fId })).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    await expect(getPurgeJob(dbHandle.db, ownerU, crypto.randomUUID())).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    let purgeTxCount = 0;
    const countingDb = new Proxy(dbHandle.db, {
      get(target, prop, receiver) {
        if (prop === 'transaction') {
          return () => {
            purgeTxCount += 1;
            return target.transaction();
          };
        }
        return Reflect.get(target, prop, receiver);
      },
    });
    await expect(runScheduledTrashPurgeCycle(countingDb, ownerU)).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    expect(purgeTxCount).toBe(1);

    // L322, L368, L393 — AccessKit version_retention_read & protectRead failures
    try {
      vrAuthorizeCallCount = 0;
      forceVrAuthorizeDenyAfterCount = 0;
      await expect(listFileVersionsWithRetention(dbHandle.db, ownerU, v1.fileId)).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
      expect(vrAuthorizeCallCount).toBe(1);

      vrAuthorizeCallCount = 0;
      forceVrAuthorizeDenyAfterCount = 1;
      await expect(listFileVersionsWithRetention(dbHandle.db, ownerU, v1.fileId)).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

      forceVrAuthorizeDenyAfterCount = null;
      forceVrProtectReadFail = true;
      await expect(listFileVersionsWithRetention(dbHandle.db, ownerU, v1.fileId)).rejects.toMatchObject({ status: 500, code: 'PROJECTION_FAILED' });
    } finally {
      forceVrAuthorizeDenyAfterCount = null;
      forceVrProtectReadFail = false;
      vrAuthorizeCallCount = 0;
    }

    // L1033 & L1299 — upload_state !== 'active' returns 404 FILE_NOT_FOUND
    await expect(listFileVersionsWithRetention(dbHandle.db, ownerU, pendingFileId)).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
    await expect(getFileVersionMetadata(dbHandle.db, ownerU, { fileId: pendingFileId, versionId: pendingVerId })).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });

    // L1047 — out-of-scope active token masked as 404 FILE_NOT_FOUND
    await expect(listFileVersionsWithRetention(dbHandle.db, withTok(adminUser, verOtherTok), v1.fileId)).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });

    // L1037, L1046, L1303, L1312 — revoked DB token with stale in-memory apiToken -> 401
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.updateTable('api_tokens').set({ revoked_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', verTok.apiToken.id).execute()
    );
    await expect(listFileVersionsWithRetention(dbHandle.db, withTok(adminUser, verTok), v1.fileId)).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED_OR_REVOKED' });
    await expect(getFileVersionMetadata(dbHandle.db, withTok(adminUser, verTok), { fileId: v1.fileId, versionId: v1.versionId })).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED_OR_REVOKED' });

    // L1055, L1058, L1321, L1324 — outsider (404) & uploader without item.preview (403)
    await expect(listFileVersionsWithRetention(dbHandle.db, outsiderU, v1.fileId)).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
    await expect(listFileVersionsWithRetention(dbHandle.db, uploaderU, v1.fileId)).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    await expect(getFileVersionMetadata(dbHandle.db, outsiderU, { fileId: v1.fileId, versionId: v1.versionId })).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
    await expect(getFileVersionMetadata(dbHandle.db, uploaderU, { fileId: v1.fileId, versionId: v1.versionId })).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // L2275, L2288 — previewFileVersionRestore outsider (404) & quarantined (403)
    await expect(previewFileVersionRestore(dbHandle.db, outsiderU, { fileId: v1.fileId, versionId: v1.versionId })).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.insertInto('file_tags').values({ tenant_id: tenantA, file_id: v1.fileId, tag: 'quarantined', applied_by: adminA, operation_id: null }).execute()
    );
    await expect(previewFileVersionRestore(dbHandle.db, editorU, { fileId: v1.fileId, versionId: v1.versionId })).rejects.toMatchObject({ status: 403, code: 'FILE_QUARANTINED' });

    // L2441, L2444, L2454 — restoreFileVersion pre-checks (must NOT call store.getObjectSlice)
    let getSliceCalls = 0;
    let onGetSlice: (() => Promise<void>) | null = null;
    const spyStore: typeof syncObjectStore = {
      ...syncObjectStore,
      async getObjectSlice(objectKey, offset, length, options) {
        getSliceCalls += 1;
        if (onGetSlice) await onGetSlice();
        return syncObjectStore.getObjectSlice(objectKey, offset, length, options);
      },
    };
    await expect(restoreFileVersion(dbHandle.db, outsiderU, { fileId: v1.fileId, versionId: v1.versionId }, { syncObjectStore: spyStore })).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
    expect(getSliceCalls).toBe(0);
    await expect(restoreFileVersion(dbHandle.db, viewerU, { fileId: v1.fileId, versionId: v1.versionId }, { syncObjectStore: spyStore })).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    expect(getSliceCalls).toBe(0);
    await expect(restoreFileVersion(dbHandle.db, editorU, { fileId: v1.fileId, versionId: v1.versionId }, { syncObjectStore: spyStore })).rejects.toMatchObject({ status: 403, code: 'FILE_QUARANTINED' });
    expect(getSliceCalls).toBe(0);

    // Clear quarantine for TOCTOU tests on L2713, L2716, L2726
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.deleteFrom('file_tags').where('tenant_id', '=', tenantA).where('file_id', '=', v1.fileId).where('tag', '=', 'quarantined').execute()
    );

    // L2726 — quarantined between tx1 and tx2
    getSliceCalls = 0;
    onGetSlice = async () => {
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx.insertInto('file_tags').values({ tenant_id: tenantA, file_id: v1.fileId, tag: 'quarantined', applied_by: adminA, operation_id: null }).execute()
      );
    };
    await expect(restoreFileVersion(dbHandle.db, editorU, { fileId: v1.fileId, versionId: v1.versionId }, { syncObjectStore: spyStore })).rejects.toMatchObject({ status: 403, code: 'FILE_QUARANTINED' });
    expect(getSliceCalls).toBe(1);
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.deleteFrom('file_tags').where('tenant_id', '=', tenantA).where('file_id', '=', v1.fileId).where('tag', '=', 'quarantined').execute()
    );

    // L2716 — downgraded to viewer between tx1 and tx2
    getSliceCalls = 0;
    onGetSlice = async () => {
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx.updateTable('permissions').set({ role: 'viewer' }).where('tenant_id', '=', tenantA).where('target_id', '=', fId).where('grantee_id', '=', editorId).execute()
      );
    };
    await expect(restoreFileVersion(dbHandle.db, editorU, { fileId: v1.fileId, versionId: v1.versionId }, { syncObjectStore: spyStore })).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    expect(getSliceCalls).toBe(1);

    // L2713 — ACL deleted between tx1 and tx2
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.updateTable('permissions').set({ role: 'editor' }).where('tenant_id', '=', tenantA).where('target_id', '=', fId).where('grantee_id', '=', editorId).execute()
    );
    getSliceCalls = 0;
    onGetSlice = async () => {
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx.deleteFrom('permissions').where('tenant_id', '=', tenantA).where('target_id', '=', fId).where('grantee_id', '=', editorId).execute()
      );
    };
    await expect(restoreFileVersion(dbHandle.db, editorU, { fileId: v1.fileId, versionId: v1.versionId }, { syncObjectStore: spyStore })).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
    expect(getSliceCalls).toBe(1);
    onGetSlice = null;

    // L3130, L3206, L3330, L3575 — trash restore preview & restore guards
    await expect(previewTrashRestore(dbHandle.db, outsiderU, { targetType: 'file', targetId: trashedFile.fileId })).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
    await expect(previewTrashRestore(dbHandle.db, outsiderU, { targetType: 'folder', targetId: trashedFId })).rejects.toMatchObject({ status: 404, code: 'FOLDER_NOT_FOUND' });
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.insertInto('file_tags').values({ tenant_id: tenantA, file_id: trashedFile.fileId, tag: 'quarantined', applied_by: adminA, operation_id: null }).execute()
    );
    await expect(restoreFromTrash(dbHandle.db, ownerU, { targetType: 'file', targetId: trashedFile.fileId })).rejects.toMatchObject({ status: 403, code: 'FILE_QUARANTINED' });
    await expect(restoreFromTrash(dbHandle.db, outsiderU, { targetType: 'folder', targetId: trashedFId })).rejects.toMatchObject({ status: 404, code: 'FOLDER_NOT_FOUND' });

    // L3815 & L3819 — pruneOldFileVersions viewer (403 FORBIDDEN) & owner on quarantined file (403 FILE_QUARANTINED)
    await expect(pruneOldFileVersions(dbHandle.db, viewerU, { fileId: v2.fileId, keepLatest: 1 })).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.insertInto('file_tags').values({ tenant_id: tenantA, file_id: v1.fileId, tag: 'quarantined', applied_by: adminA, operation_id: null }).execute()
    );
    await expect(pruneOldFileVersions(dbHandle.db, ownerU, { fileId: v1.fileId, keepLatest: 1 })).rejects.toMatchObject({ status: 403, code: 'FILE_QUARANTINED' });

    // L4176 — viewer (has visibility, lacks trash.purge) denied folder_purge
    await expect(
      executeBulkOrFolderPurge(dbHandle.db, viewerU, {
        operationId: `b3-vp-${suf}`,
        jobKind: 'folder_purge',
        targetFolderId: trashedFId,
      })
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // L4111 — non-admin replaying another principal's completed operationId -> 409 IDEMPOTENCY_CONFLICT
    const sharedOpId = `b3-shared-${suf}`;
    const completedJob = await executeBulkOrFolderPurge(dbHandle.db, adminUser, {
      operationId: sharedOpId,
      jobKind: 'folder_purge',
      targetFolderId: trashedFId,
    });
    expect(completedJob.status).toBe('completed');
    await expect(
      executeBulkOrFolderPurge(dbHandle.db, ownerU, {
        operationId: sharedOpId,
        jobKind: 'folder_purge',
        targetFolderId: trashedFId,
      })
    ).rejects.toMatchObject({ status: 409, code: 'IDEMPOTENCY_CONFLICT' });
  });
});
