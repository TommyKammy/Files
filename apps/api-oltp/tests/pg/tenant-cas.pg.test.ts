import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RULE_SCHEMA, SEMANTICS_STRICT_1 } from '@draflow/rules';
import { Pool } from 'pg';
import { PgBoss } from 'pg-boss';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { OLTP_CAS_GC_QUEUE } from '../../src/domain/cas.js';
import { CasGcWorker } from '../../src/outbox/cas-gc-worker.js';
import type { OltpAuthUser } from '../../src/repositories/authorization-repository.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import {
  drainStorageBlobDeletions,
  isCasBlobCommittedInDb,
  purgeTrashedFileInTx,
  reclaimEligibleCasBlobsInTx,
  registerOrReuseCasBlobInTx,
  runTenantCasGcCycle,
} from '../../src/repositories/cas-repository.js';
import {
  carryForwardFileObjectMappingInTx,
  publishGovernanceRule,
  publishGovernanceWorkflow,
  triggerGovernanceEvent,
} from '../../src/repositories/draflow-governance-repository.js';
import { createFolder, moveFolderSubtree } from '../../src/repositories/folder-repository.js';
import {
  createFsNoteAttachmentStore,
  createFsSyncObjectStore,
  type SyncObjectStore,
} from '../../src/repositories/sync-object-store.js';
import {
  commitSyncUpload,
  initSyncUpload,
  uploadSyncChunk,
} from '../../src/repositories/sync-repository.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_cas';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function sha256Hex(buf: Uint8Array): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function wrapCountingStore(inner: SyncObjectStore) {
  let putObjectCalls = 0;
  const deletedObjectKeys: string[] = [];
  const writtenObjectKeys: string[] = [];
  const wrapped: SyncObjectStore = {
    putChunk: (s, i, b) => inner.putChunk(s, i, b),
    getChunk: (k) => inner.getChunk(k),
    deleteSessionChunks: (s) => inner.deleteSessionChunks(s),
    async putObject(objectKey, bytes) {
      putObjectCalls += 1;
      writtenObjectKeys.push(objectKey);
      return inner.putObject(objectKey, bytes);
    },
    async deleteObject(objectKey) {
      deletedObjectKeys.push(objectKey);
      return inner.deleteObject(objectKey);
    },
    getObjectSlice: (k, o, l, opt) => inner.getObjectSlice(k, o, l, opt),
  };
  return {
    store: wrapped,
    get putObjectCalls() {
      return putObjectCalls;
    },
    writtenObjectKeys,
    deletedObjectKeys,
    resetCounters() {
      putObjectCalls = 0;
      deletedObjectKeys.length = 0;
      writtenObjectKeys.length = 0;
    },
  };
}

const describePg = ADMIN_URL ? describe : describe.skip;

describePg('Issue 2.5: Tenant-Scoped CAS (storage_blobs, Legal Hold/Retention, two-phase GC)', () => {
  let adminPool: Pool;
  let dbHandle: OltpDbHandle;
  let boss: PgBoss;
  let storeDir: string;
  let baseStore: SyncObjectStore;
  let countingStore: ReturnType<typeof wrapCountingStore>;
  let app: ReturnType<typeof createOltpApp>;

  let tenantA: string;
  let tenantB: string;
  let adminA: OltpAuthUser;
  let ownerA: OltpAuthUser;
  let editorA: OltpAuthUser;
  let viewerA: OltpAuthUser;
  let guestA: OltpAuthUser;
  let adminB: OltpAuthUser;
  let folderA1: string;
  let folderA2: string;
  let folderB1: string;

  function authHeaders(user: OltpAuthUser): Record<string, string> {
    return {
      'Content-Type': 'application/json',
      'X-Oltp-Tenant-Id': user.tenantId,
      'X-Oltp-User-Id': user.id,
    };
  }

  async function uploadFileViaSync(
    user: OltpAuthUser,
    rootFolderId: string,
    relativePath: string,
    bytes: Uint8Array,
    opts?: { store?: SyncObjectStore; mimeType?: string }
  ): Promise<{ fileId: string; version: string; sha256: string; deduplicated: boolean }> {
    const activeStore = opts?.store ?? countingStore.store;
    const sha = sha256Hex(bytes);
    const init = await withTenantTransaction(dbHandle.db, user.tenantId, (tx) =>
      initSyncUpload(
        tx,
        user,
        {
          folderId: rootFolderId,
          relativePath,
          expectedSha256: sha,
          totalSizeBytes: bytes.byteLength,
          chunkSizeBytes: 64 * 1024,
          chunkCount: 1,
          mimeType: opts?.mimeType ?? 'text/plain',
        },
        boss
      )
    );
    if (init.status !== 'open') {
      throw new Error(`Expected open upload session, got ${init.status}`);
    }
    await withTenantTransaction(dbHandle.db, user.tenantId, (tx) =>
      uploadSyncChunk(tx, user, activeStore, {
        sessionId: init.sessionId,
        chunkIndex: 0,
        bytes,
        chunkSha256: sha,
      })
    );
    const committed = await withTenantTransaction(dbHandle.db, user.tenantId, (tx) =>
      commitSyncUpload(tx, user, activeStore, boss, {
        sessionId: init.sessionId,
      })
    );
    if (committed.cleanupSessionKey) {
      await activeStore.deleteSessionChunks(committed.cleanupSessionKey).catch(() => undefined);
    }
    if (committed.orphanObjectKey) {
      await activeStore.deleteObject(committed.orphanObjectKey).catch(() => undefined);
    }
    if (committed.result.status !== 'committed') {
      throw new Error(`Expected committed upload, got ${committed.result.status}`);
    }
    return {
      fileId: committed.result.fileId,
      version: committed.result.version,
      sha256: committed.result.sha256,
      deduplicated: committed.result.deduplicated,
    };
  }

  beforeAll(async () => {
    adminPool = new Pool({ connectionString: ADMIN_URL! });
    await runOltpMigrations(adminPool, { installPgBoss: true });
    await provisionAppRuntimeRole(adminPool, {
      roleName: APP_ROLE,
      password: APP_PASSWORD,
    });
    const appUrl = buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD);
    dbHandle = createOltpDb(appUrl, { max: 12 });

    boss = new PgBoss({
      connectionString: appUrl,
      migrate: false,
      createSchema: false,
      supervise: false,
    });
    await boss.start();

    storeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-cas-store-'));
    baseStore = createFsSyncObjectStore(storeDir);
    countingStore = wrapCountingStore(baseStore);
    const noteAttachmentStore = createFsNoteAttachmentStore(path.join(storeDir, 'note-attachments'));

    app = createOltpApp({
      db: dbHandle.db,
      boss,
      syncObjectStore: countingStore.store,
      noteAttachmentStore,
      allowTestHeaderAuth: true,
    });

    tenantA = `t-cas-a-${crypto.randomUUID().slice(0, 8)}`;
    tenantB = `t-cas-b-${crypto.randomUUID().slice(0, 8)}`;
    adminA = {
      id: crypto.randomUUID(),
      tenantId: tenantA,
      email: 'admin-a@example.test',
      role: 'sys_admin',
      userType: 'member',
      status: 'active',
    };
    ownerA = {
      id: crypto.randomUUID(),
      tenantId: tenantA,
      email: 'owner-a@example.test',
      role: 'member',
      userType: 'member',
      status: 'active',
    };
    editorA = {
      id: crypto.randomUUID(),
      tenantId: tenantA,
      email: 'editor-a@example.test',
      role: 'member',
      userType: 'member',
      status: 'active',
    };
    viewerA = {
      id: crypto.randomUUID(),
      tenantId: tenantA,
      email: 'viewer-a@example.test',
      role: 'member',
      userType: 'member',
      status: 'active',
    };
    guestA = {
      id: crypto.randomUUID(),
      tenantId: tenantA,
      email: 'guest-a@example.test',
      role: 'sys_admin',
      userType: 'guest',
      status: 'active',
    };
    adminB = {
      id: crypto.randomUUID(),
      tenantId: tenantB,
      email: 'admin-b@example.test',
      role: 'sys_admin',
      userType: 'member',
      status: 'active',
    };

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantA, name: 'CAS Tenant A', slug: tenantA, storage_quota_bytes: '10485760' })
        .execute();
      await tx
        .insertInto('tenant_policies')
        .values({ tenant_id: tenantA, cas_gc_grace_seconds: 86400 })
        .execute();
      await tx
        .insertInto('users')
        .values([adminA, ownerA, editorA, viewerA, guestA].map((u) => ({
          id: u.id,
          tenant_id: tenantA,
          email: u.email,
          display_name: u.email,
          role: u.role,
          user_type: u.userType,
          status: u.status,
        })))
        .execute();

      const f1 = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA.id,
        actorEmail: ownerA.email,
        parentId: null,
        name: 'SharedCAS',
        classification: 'internal',
      });
      folderA1 = f1.folderId;

      const f2 = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA.id,
        actorEmail: ownerA.email,
        parentId: null,
        name: 'PrivateCAS',
        classification: 'internal',
      });
      folderA2 = f2.folderId;

      await tx
        .insertInto('permissions')
        .values([
          {
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: folderA1,
            grantee_type: 'user',
            grantee_id: editorA.id,
            role: 'editor',
            granted_by: ownerA.id,
          },
          {
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: folderA1,
            grantee_type: 'user',
            grantee_id: viewerA.id,
            role: 'viewer',
            granted_by: ownerA.id,
          },
          {
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: folderA1,
            grantee_type: 'user',
            grantee_id: adminA.id,
            role: 'co_owner',
            granted_by: ownerA.id,
          },
          {
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: folderA2,
            grantee_type: 'user',
            grantee_id: adminA.id,
            role: 'co_owner',
            granted_by: ownerA.id,
          },
        ])
        .execute();
    });

    await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantB, name: 'CAS Tenant B', slug: tenantB, storage_quota_bytes: '10485760' })
        .execute();
      await tx
        .insertInto('tenant_policies')
        .values({ tenant_id: tenantB, cas_gc_grace_seconds: 0 })
        .execute();
      await tx
        .insertInto('users')
        .values({
          id: adminB.id,
          tenant_id: tenantB,
          email: adminB.email,
          display_name: adminB.email,
          role: adminB.role,
          user_type: adminB.userType,
          status: adminB.status,
        })
        .execute();
      const fb = await createFolder(tx, {
        tenantId: tenantB,
        actorId: adminB.id,
        actorEmail: adminB.email,
        parentId: null,
        name: 'TenantBRoot',
        classification: 'internal',
      });
      folderB1 = fb.folderId;
    });
  });

  afterAll(async () => {
    await boss?.stop({ graceful: true, timeout: 5_000 }).catch(() => undefined);
    // Prevent leftover pg-boss jobs from this suite from interfering with subsequent
    // test files (e.g. `retraced-otel.pg.test.ts`) sharing the same ephemeral PG instance.
    if (adminPool && tenantA && tenantB) {
      await adminPool
        .query(`DELETE FROM pgboss.job WHERE data->>'tenantId' = ANY($1::text[])`, [
          [tenantA, tenantB],
        ])
        .catch(() => undefined);
    }
    await dbHandle?.close().catch(() => undefined);
    await adminPool?.end().catch(() => undefined);
    if (storeDir) {
      fs.rmSync(storeDir, { recursive: true, force: true });
    }
  });

  it('deduplicates within tenant, isolates across tenants, and blocks cross-tenant RLS reads', async () => {
    countingStore.resetCounters();
    const payload = Buffer.from('Issue-2.5-dedup-content-' + 'X'.repeat(512), 'utf8');
    const sha = sha256Hex(payload);

    const up1 = await uploadFileViaSync(ownerA, folderA1, 'copy-1.txt', payload);
    const up2 = await uploadFileViaSync(ownerA, folderA2, 'copy-2.txt', payload);
    const upB = await uploadFileViaSync(adminB, folderB1, 'tenant-b-copy.txt', payload);

    expect(up1.deduplicated).toBe(false);
    expect(up2.deduplicated).toBe(true);
    expect(upB.deduplicated).toBe(false);
    // Physical writes: 1 for tenantA + 1 for tenantB (NO cross-tenant sharing!)
    expect(countingStore.putObjectCalls).toBe(2);

    const blobA = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('storage_blobs').selectAll().where('tenant_id', '=', tenantA).where('sha256', '=', sha).executeTakeFirstOrThrow()
    );
    const blobB = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx.selectFrom('storage_blobs').selectAll().where('tenant_id', '=', tenantB).where('sha256', '=', sha).executeTakeFirstOrThrow()
    );
    expect(Number(blobA.ref_count)).toBe(2);
    expect(Number(blobB.ref_count)).toBe(1);
    expect(blobA.object_key).not.toBe(blobB.object_key);
    expect(blobA.object_key.startsWith(`tenants/${tenantA}/blobs/`)).toBe(true);
    expect(blobB.object_key.startsWith(`tenants/${tenantB}/blobs/`)).toBe(true);

    // Cross-tenant RLS isolation on all 4 new tables
    const crossRead = await withTenantTransaction(dbHandle.db, tenantB, async (tx) => ({
      blobs: await tx.selectFrom('storage_blobs').select('object_key').where('tenant_id', '=', tenantA).execute(),
      deletions: await tx.selectFrom('storage_blob_deletions').select('id').where('tenant_id', '=', tenantA).execute(),
      holds: await tx.selectFrom('legal_holds').select('id').where('tenant_id', '=', tenantA).execute(),
      policies: await tx.selectFrom('retention_policies').select('id').where('tenant_id', '=', tenantA).execute(),
    }));
    expect(crossRead.blobs).toHaveLength(0);
    expect(crossRead.deletions).toHaveLength(0);
    expect(crossRead.holds).toHaveLength(0);
    expect(crossRead.policies).toHaveLength(0);

    // FK 23503 prevents direct deletion of referenced storage_blobs row
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx.deleteFrom('storage_blobs').where('tenant_id', '=', tenantA).where('sha256', '=', sha).execute()
      )
    ).rejects.toThrow();

    // ACL-filtered duplicates: viewerA sees only folderA1 (1 copy) -> 0 groups!
    const viewerDupRes = await app.request('/v1/oltp/storage/duplicates', {
      headers: authHeaders(viewerA),
    });
    expect(viewerDupRes.status).toBe(200);
    const viewerDupBody = (await viewerDupRes.json()) as { groups: Array<{ sha256: string }> };
    expect(viewerDupBody.groups.some((g) => g.sha256 === sha)).toBe(false);

    // ownerA sees both folderA1 & folderA2 -> 1 group with exact reclaimableBytes!
    const ownerDupRes = await app.request('/v1/oltp/storage/duplicates', {
      headers: authHeaders(ownerA),
    });
    expect(ownerDupRes.status).toBe(200);
    const ownerDupBody = (await ownerDupRes.json()) as {
      groups: Array<{ sha256: string; count: number; reclaimableBytes: number }>;
    };
    const match = ownerDupBody.groups.find((g) => g.sha256 === sha);
    expect(match).toBeDefined();
    expect(match!.count).toBe(2);
    expect(match!.reclaimableBytes).toBe(payload.byteLength);

    // Storage stats: forbidden for member & guest, allowed for tenant admin
    expect(
      (await app.request('/v1/oltp/storage/stats', { headers: authHeaders(viewerA) })).status
    ).toBe(403);
    expect(
      (await app.request('/v1/oltp/storage/stats', { headers: authHeaders(guestA) })).status
    ).toBe(403);
    const statsRes = await app.request('/v1/oltp/storage/stats', { headers: authHeaders(adminA) });
    expect(statsRes.status).toBe(200);
    const stats = (await statsRes.json()) as {
      logicalBytes: number;
      physicalBlobBytes: number;
      savedBytes: number;
      dedupRatio: number;
      activeFileCount: number;
      activeBlobCount: number;
    };
    expect(stats.logicalBytes).toBe(payload.byteLength * 2);
    expect(stats.physicalBlobBytes).toBe(payload.byteLength);
    expect(stats.savedBytes).toBe(payload.byteLength);
    expect(stats.dedupRatio).toBe(0.5);
    expect(stats.activeFileCount).toBe(2);
    expect(stats.activeBlobCount).toBe(1);

    // Verify rollback safety after CAS hit does NOT delete shared blob
    const badTxStore = wrapCountingStore(baseStore);
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const res = await registerOrReuseCasBlobInTx(tx, badTxStore.store, {
          tenantId: tenantA,
          sha256: sha,
          bytes: payload,
        });
        expect(res.deduplicated).toBe(true);
        expect(res.newlyWrittenObjectKey).toBeUndefined();
        throw new Error('simulated post-CAS-hit failure');
      })
    ).rejects.toThrow('simulated post-CAS-hit failure');
    expect(badTxStore.deletedObjectKeys).toHaveLength(0);
    const slice = await baseStore.getObjectSlice(blobA.object_key, 0, payload.byteLength);
    expect(Buffer.from(slice!)).toEqual(payload);

    // Clean up test files via soft delete & purge so later tests start fresh
    void up1;
    void up2;
    void upB;
  });

  it('maintains ref_count across metadata-only carry-forward and classification escalation', async () => {
    const payload = Buffer.from('carry-forward-cas-' + crypto.randomUUID(), 'utf8');
    const sha = sha256Hex(payload);

    const subFolder = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA.id,
        actorEmail: ownerA.email,
        parentId: folderA1,
        name: `esc-src-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'internal',
      });
      return f.folderId;
    });
    const confParent = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA.id,
        actorEmail: ownerA.email,
        parentId: null,
        name: `esc-dst-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'confidential',
      });
      return f.folderId;
    });

    const uploaded = await uploadFileViaSync(ownerA, subFolder, 'spec.txt', payload);
    expect(uploaded.deduplicated).toBe(false);

    // 1. Metadata-only carry-forward (v1 -> v2)
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await carryForwardFileObjectMappingInTx(tx, tenantA, uploaded.fileId, '1', '2', ownerA.id);
      await tx
        .updateTable('files')
        .set({ version: '2' })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', uploaded.fileId)
        .execute();
    });

    // 2. Folder move with classification floor escalation (v2 -> v3)
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await moveFolderSubtree(tx, {
        tenantId: tenantA,
        actorId: ownerA.id,
        actorEmail: ownerA.email,
        folderId: subFolder,
        targetParentId: confParent,
      });
    });

    const blobAfter = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('storage_blobs').select(['ref_count', 'gc_eligible_at']).where('tenant_id', '=', tenantA).where('sha256', '=', sha).executeTakeFirstOrThrow()
    );
    expect(Number(blobAfter.ref_count)).toBe(3);

    // Soft-delete then purge removes all 3 versions -> ref_count drops to 0!
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.updateTable('files').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', uploaded.fileId).execute()
    );
    const purgeRes = await app.request(`/v1/oltp/files/${uploaded.fileId}/purge`, {
      method: 'DELETE',
      headers: authHeaders(ownerA),
    });
    expect(purgeRes.status).toBe(200);

    const blobZero = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('storage_blobs').select(['ref_count', 'gc_eligible_at']).where('tenant_id', '=', tenantA).where('sha256', '=', sha).executeTakeFirstOrThrow()
    );
    expect(Number(blobZero.ref_count)).toBe(0);
    expect(blobZero.gc_eligible_at).not.toBeNull();
  });

  it('enforces trash, RBAC, Legal Holds (file/folder/user), and Retention Policies on permanent purge', async () => {
    const payload = Buffer.from('legal-hold-cas-' + crypto.randomUUID(), 'utf8');
    const up = await uploadFileViaSync(ownerA, folderA1, 'held.txt', payload);

    // Active (non-trashed) file cannot be purged -> 409
    const activePurge = await app.request(`/v1/oltp/files/${up.fileId}/purge`, {
      method: 'DELETE',
      headers: authHeaders(ownerA),
    });
    expect(activePurge.status).toBe(409);

    // Soft delete keeps ref_count = 1
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.updateTable('files').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', up.fileId).execute()
    );
    const blobWhileTrashed = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('storage_blobs').select('ref_count').where('tenant_id', '=', tenantA).where('sha256', '=', up.sha256).executeTakeFirstOrThrow()
    );
    expect(Number(blobWhileTrashed.ref_count)).toBe(1);

    // viewer / editor denied -> 403; zero-permission guest -> 404 (H-1 no existence oracle)
    expect(
      (await app.request(`/v1/oltp/files/${up.fileId}/purge`, { method: 'DELETE', headers: authHeaders(viewerA) })).status
    ).toBe(403);
    expect(
      (await app.request(`/v1/oltp/files/${up.fileId}/purge`, { method: 'DELETE', headers: authHeaders(editorA) })).status
    ).toBe(403);
    expect(
      (await app.request(`/v1/oltp/files/${up.fileId}/purge`, { method: 'DELETE', headers: authHeaders(guestA) })).status
    ).toBe(404);

    // Non-admin cannot create legal holds or retention policies
    expect(
      (
        await app.request('/v1/oltp/governance/legal-holds', {
          method: 'POST',
          headers: authHeaders(ownerA),
          body: JSON.stringify({ name: 'nope', targetType: 'file', targetId: up.fileId }),
        })
      ).status
    ).toBe(403);

    // 1. Direct file legal hold -> 423 LEGAL_HOLD_ACTIVE + audit persisted
    const createFileHold = await app.request('/v1/oltp/governance/legal-holds', {
      method: 'POST',
      headers: { ...authHeaders(adminA), 'Idempotency-Key': `lh-${crypto.randomUUID()}` },
      body: JSON.stringify({ name: 'Matter #101', targetType: 'file', targetId: up.fileId }),
    });
    expect(createFileHold.status).toBe(201);
    const fileHoldId = ((await createFileHold.json()) as { legalHold: { id: string } }).legalHold.id;

    const blockedFile = await app.request(`/v1/oltp/files/${up.fileId}/purge`, {
      method: 'DELETE',
      headers: authHeaders(ownerA),
    });
    expect(blockedFile.status).toBe(423);
    expect(((await blockedFile.json()) as { code: string }).code).toBe('LEGAL_HOLD_ACTIVE');

    const blockedAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('target_id', '=', up.fileId)
        .where('action', '=', 'trash.purge_blocked')
        .execute()
    );
    expect(blockedAudit.length).toBeGreaterThanOrEqual(1);
    expect(blockedAudit[0]?.status).toBe('blocked');

    await app.request(`/v1/oltp/governance/legal-holds/${fileHoldId}/release`, {
      method: 'POST',
      headers: authHeaders(adminA),
    });

    // 2. Ancestor folder legal hold -> 423
    const createFolderHold = await app.request('/v1/oltp/governance/legal-holds', {
      method: 'POST',
      headers: { ...authHeaders(adminA), 'Idempotency-Key': `lh-${crypto.randomUUID()}` },
      body: JSON.stringify({ name: 'Folder Hold', targetType: 'folder', targetId: folderA1 }),
    });
    const folderHoldId = ((await createFolderHold.json()) as { legalHold: { id: string } }).legalHold.id;
    expect(
      (await app.request(`/v1/oltp/files/${up.fileId}/purge`, { method: 'DELETE', headers: authHeaders(adminA) })).status
    ).toBe(423);
    await app.request(`/v1/oltp/governance/legal-holds/${folderHoldId}/release`, {
      method: 'POST',
      headers: authHeaders(adminA),
    });

    // 3. Creator user legal hold -> 423
    const createUserHold = await app.request('/v1/oltp/governance/legal-holds', {
      method: 'POST',
      headers: { ...authHeaders(adminA), 'Idempotency-Key': `lh-${crypto.randomUUID()}` },
      body: JSON.stringify({ name: 'User Hold', targetType: 'user', targetId: ownerA.id }),
    });
    const userHoldId = ((await createUserHold.json()) as { legalHold: { id: string } }).legalHold.id;
    expect(
      (await app.request(`/v1/oltp/files/${up.fileId}/purge`, { method: 'DELETE', headers: authHeaders(adminA) })).status
    ).toBe(423);
    await app.request(`/v1/oltp/governance/legal-holds/${userHoldId}/release`, {
      method: 'POST',
      headers: authHeaders(adminA),
    });

    // 4. Retention policy (classification) -> 423 RETENTION_POLICY_ACTIVE
    const createRet = await app.request('/v1/oltp/governance/retention-policies', {
      method: 'POST',
      headers: { ...authHeaders(adminA), 'Idempotency-Key': `rp-${crypto.randomUUID()}` },
      body: JSON.stringify({
        name: 'Internal 30d',
        targetType: 'classification',
        targetValue: 'internal',
        retentionDays: 30,
      }),
    });
    expect(createRet.status).toBe(201);
    const retId = ((await createRet.json()) as { retentionPolicy: { id: string } }).retentionPolicy.id;

    const blockedRet = await app.request(`/v1/oltp/files/${up.fileId}/purge`, {
      method: 'DELETE',
      headers: authHeaders(ownerA),
    });
    expect(blockedRet.status).toBe(423);
    expect(((await blockedRet.json()) as { code: string }).code).toBe('RETENTION_POLICY_ACTIVE');

    // Disabling retention policy unblocks purge
    const patchRet = await app.request(`/v1/oltp/governance/retention-policies/${retId}`, {
      method: 'PATCH',
      headers: authHeaders(adminA),
      body: JSON.stringify({ expectedVersion: 1, enabled: false }),
    });
    expect(patchRet.status).toBe(200);

    const purgedOk = await app.request(`/v1/oltp/files/${up.fileId}/purge`, {
      method: 'DELETE',
      headers: authHeaders(ownerA),
    });
    expect(purgedOk.status).toBe(200);

    await app.request(`/v1/oltp/governance/retention-policies/${retId}?expectedVersion=2`, {
      method: 'DELETE',
      headers: authHeaders(adminA),
    });

    // Verify legal_hold / retention_policy / file.purged audit_logs rows persisted for exact IDs
    const govCasAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', 'in', [
          'legal_hold.create',
          'legal_hold.release',
          'retention_policy.create',
          'retention_policy.update',
          'retention_policy.delete',
          'file.purged',
        ])
        .execute()
    );
    for (const holdId of [fileHoldId, folderHoldId, userHoldId]) {
      const created = govCasAudits.filter(
        (r) => r.action === 'legal_hold.create' && r.target_id === holdId
      );
      expect(created, `legal_hold.create ${holdId}`).toHaveLength(1);
      expect(created[0]?.status).toBe('allowed');

      const released = govCasAudits.filter(
        (r) => r.action === 'legal_hold.release' && r.target_id === holdId
      );
      expect(released, `legal_hold.release ${holdId}`).toHaveLength(1);
      expect(released[0]?.status).toBe('allowed');
    }
    for (const action of [
      'retention_policy.create',
      'retention_policy.update',
      'retention_policy.delete',
    ]) {
      const matched = govCasAudits.filter((r) => r.action === action && r.target_id === retId);
      expect(matched, `${action} ${retId}`).toHaveLength(1);
      expect(matched[0]?.status).toBe('allowed');
    }
    const purgedAudit = govCasAudits.filter(
      (r) => r.action === 'file.purged' && r.target_id === up.fileId
    );
    expect(purgedAudit, `file.purged ${up.fileId}`).toHaveLength(1);
    expect(purgedAudit[0]?.status).toBe('allowed');
  });

  it('handles grace period, resurrection, two-phase race-free GC, concurrent CAS-miss, and pg-boss worker', async () => {
    // 1. Grace period respected & resurrection clears gc_eligible_at
    const payload = Buffer.from('resurrection-cas-' + crypto.randomUUID(), 'utf8');
    const up = await uploadFileViaSync(ownerA, folderA1, 'ephemeral.txt', payload);
    const blobKey1 = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const b = await tx
        .selectFrom('storage_blobs')
        .select('object_key')
        .where('tenant_id', '=', tenantA)
        .where('sha256', '=', up.sha256)
        .executeTakeFirstOrThrow();
      return b.object_key;
    });

    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.updateTable('files').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', up.fileId).execute()
    );
    expect(
      (await app.request(`/v1/oltp/files/${up.fileId}/purge`, { method: 'DELETE', headers: authHeaders(ownerA) })).status
    ).toBe(200);

    // Before grace period elapses -> GC skips!
    const earlyGc = await runTenantCasGcCycle(dbHandle.db, countingStore.store, tenantA, {
      ignoreGracePeriod: false,
    });
    expect(earlyGc.phase1.reclaimedCount).toBe(0);
    expect(await baseStore.getObjectSlice(blobKey1, 0, payload.byteLength)).not.toBeNull();

    // Resurrect by re-uploading same content before GC reclaims it
    const resUp = await uploadFileViaSync(ownerA, folderA1, 'resurrected.txt', payload);
    expect(resUp.deduplicated).toBe(true);
    const revived = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('storage_blobs').select(['ref_count', 'gc_eligible_at', 'object_key']).where('tenant_id', '=', tenantA).where('sha256', '=', up.sha256).executeTakeFirstOrThrow()
    );
    expect(Number(revived.ref_count)).toBe(1);
    expect(revived.gc_eligible_at).toBeNull();
    expect(revived.object_key).toBe(blobKey1);

    // 2. Post-reclaim re-upload race safety (Phase 1 -> re-upload U2 -> Phase 2 deletes ONLY U1!)
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.updateTable('files').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', resUp.fileId).execute()
    );
    expect(
      (await app.request(`/v1/oltp/files/${resUp.fileId}/purge`, { method: 'DELETE', headers: authHeaders(ownerA) })).status
    ).toBe(200);

    // Phase 1 only: deletes storage_blobs row & writes tombstone for U1
    const phase1 = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      reclaimEligibleCasBlobsInTx(tx, tenantA, { ignoreGracePeriod: true })
    );
    expect(phase1.reclaimedCount).toBeGreaterThanOrEqual(1);

    // Concurrent re-upload creates NEW physical object U2!
    const afterReclaimUp = await uploadFileViaSync(ownerA, folderA1, 'reborn.txt', payload);
    expect(afterReclaimUp.deduplicated).toBe(false);
    const blobKey2 = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const b = await tx
        .selectFrom('storage_blobs')
        .select('object_key')
        .where('tenant_id', '=', tenantA)
        .where('sha256', '=', up.sha256)
        .executeTakeFirstOrThrow();
      return b.object_key;
    });
    expect(blobKey2).not.toBe(blobKey1);

    // Phase 2 runs now: MUST delete U1 and leave U2 intact!
    const phase2 = await drainStorageBlobDeletions(dbHandle.db, countingStore.store, tenantA);
    expect(phase2.deletedCount).toBeGreaterThanOrEqual(1);
    expect(await baseStore.getObjectSlice(blobKey1, 0, payload.byteLength)).toBeNull();
    const aliveU2 = await baseStore.getObjectSlice(blobKey2, 0, payload.byteLength);
    expect(Buffer.from(aliveU2!)).toEqual(payload);

    // 3. Concurrent CAS-miss race: 2 parallel uploads of same brand-new SHA-256
    const racePayload = Buffer.from('race-cas-' + crypto.randomUUID(), 'utf8');
    const raceSha = sha256Hex(racePayload);
    const [r1, r2] = await Promise.all([
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        registerOrReuseCasBlobInTx(tx, countingStore.store, {
          tenantId: tenantA,
          sha256: raceSha,
          bytes: racePayload,
        })
      ),
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        registerOrReuseCasBlobInTx(tx, countingStore.store, {
          tenantId: tenantA,
          sha256: raceSha,
          bytes: racePayload,
        })
      ),
    ]);
    expect(r1.objectKey).toBe(r2.objectKey);
    const orphans = [r1.orphanObjectKey, r2.orphanObjectKey].filter((k): k is string => Boolean(k));
    const winners = [r1.newlyWrittenObjectKey, r2.newlyWrittenObjectKey].filter((k): k is string => Boolean(k));
    expect(winners).toHaveLength(1);
    expect(orphans.length).toBeLessThanOrEqual(1);
    for (const o of orphans) {
      await baseStore.deleteObject(o);
      expect(await baseStore.getObjectSlice(o, 0, 1)).toBeNull();
    }
    expect(Buffer.from((await baseStore.getObjectSlice(r1.objectKey, 0, racePayload.byteLength))!)).toEqual(racePayload);

    // 4. pg-boss CasGcWorker processes tenantB (grace_seconds = 0)
    const gcPayloadB = Buffer.from('worker-gc-b-' + crypto.randomUUID(), 'utf8');
    const upB = await uploadFileViaSync(adminB, folderB1, 'gc-me.txt', gcPayloadB);
    const blobBKey = await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
      const b = await tx
        .selectFrom('storage_blobs')
        .select('object_key')
        .where('tenant_id', '=', tenantB)
        .where('sha256', '=', upB.sha256)
        .executeTakeFirstOrThrow();
      return b.object_key;
    });
    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx.updateTable('files').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantB).where('id', '=', upB.fileId).execute()
    );
    expect(
      (await app.request(`/v1/oltp/files/${upB.fileId}/purge`, { method: 'DELETE', headers: authHeaders(adminB) })).status
    ).toBe(200);

    const queueCheck = await boss.getQueue(OLTP_CAS_GC_QUEUE);
    expect(queueCheck).not.toBeNull();

    const worker = new CasGcWorker({
      db: dbHandle.db,
      boss,
      store: countingStore.store,
      pollingIntervalSeconds: 0.5,
    });
    await worker.start();
    try {
      const deadline = Date.now() + 8_000;
      while (Date.now() < deadline) {
        const remaining = await baseStore.getObjectSlice(blobBKey, 0, 1);
        if (remaining === null) break;
        await new Promise((r) => setTimeout(r, 100));
      }
    } finally {
      await worker.stop();
    }
    expect(await baseStore.getObjectSlice(blobBKey, 0, 1)).toBeNull();

    // 5. Admin GC endpoint smoke check (403 for member, 200 for admin)
    expect(
      (await app.request('/v1/oltp/storage/gc/run', { method: 'POST', headers: authHeaders(ownerA) })).status
    ).toBe(403);
    const gcApiRes = await app.request('/v1/oltp/storage/gc/run', {
      method: 'POST',
      headers: authHeaders(adminA),
      body: JSON.stringify({ ignoreGracePeriod: true, limit: 100 }),
    });
    expect(gcApiRes.status).toBe(200);

    const gcAuditRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'storage.blob.gc_scheduled')
        .execute()
    );
    expect(gcAuditRows.length).toBeGreaterThanOrEqual(1);
    expect(gcAuditRows[0]?.status).toBe('allowed');
  });

  it('passes all independent review regressions (C-1..C-3, H-1..H-9, M-1..M-3)', async () => {
    // H-5: Queue policy must be 'stately' for singletonKey deduplication
    const qInfo = await boss.getQueue(OLTP_CAS_GC_QUEUE);
    expect(qInfo?.policy).toBe('stately');

    // C-1: All persisted Issue 2.5 Retraced outbox rows build valid payloads
    const outboxRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('outbox_events')
        .selectAll()
        .where('tenant_id', '=', tenantA)
        .where('sink', '=', 'retraced')
        .execute()
    );
    expect(outboxRows.length).toBeGreaterThan(0);
    for (const row of outboxRows) {
      expect(buildRetracedEventPayload(row).ok, `outbox event ${row.event_type}`).toBe(true);
    }

    // H-1: Zero-privilege member/guest probing active & trashed files in private folderA2 gets 404 (no oracle)
    const privPayload = Buffer.from('private-probe-' + crypto.randomUUID(), 'utf8');
    const privFile = await uploadFileViaSync(ownerA, folderA2, 'secret-probe.txt', privPayload);
    expect(
      (await app.request(`/v1/oltp/files/${privFile.fileId}/purge`, { method: 'DELETE', headers: authHeaders(viewerA) })).status
    ).toBe(404);
    expect(
      (await app.request(`/v1/oltp/files/${privFile.fileId}/purge`, { method: 'DELETE', headers: authHeaders(guestA) })).status
    ).toBe(404);
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.updateTable('files').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', privFile.fileId).execute()
    );
    expect(
      (await app.request(`/v1/oltp/files/${privFile.fileId}/purge`, { method: 'DELETE', headers: authHeaders(viewerA) })).status
    ).toBe(404);

    // C-3: isCasBlobCommittedInDb distinguishes committed CAS key vs unknown key
    const privBlob = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('storage_blobs').select('object_key').where('tenant_id', '=', tenantA).where('sha256', '=', privFile.sha256).executeTakeFirstOrThrow()
    );
    expect(await isCasBlobCommittedInDb(dbHandle.db, tenantA, privBlob.object_key)).toBe(true);
    expect(await isCasBlobCommittedInDb(dbHandle.db, tenantA, `tenants/${tenantA}/blobs/00/00/missing`)).toBe(false);

    // H-2 & H-9: Soft-deleted folder contents count as trashed in stats, and folder owner can purge them
    const trashedDirId = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA.id,
        actorEmail: ownerA.email,
        parentId: folderA1,
        name: `trash-dir-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'internal',
      });
      return f.folderId;
    });
    const inTrashDir = await uploadFileViaSync(ownerA, trashedDirId, 'nested.txt', Buffer.from('nested-trash-' + crypto.randomUUID()));
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.updateTable('folders').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', trashedDirId).execute()
    );
    const statsWithTrashDir = (await (
      await app.request('/v1/oltp/storage/stats', { headers: authHeaders(adminA) })
    ).json()) as { trashedFileCount: number; casLogicalBytes: number };
    expect(statsWithTrashDir.trashedFileCount).toBeGreaterThanOrEqual(2);
    expect(statsWithTrashDir.casLogicalBytes).toBeGreaterThan(0);

    const purgeNestedRes = await app.request(`/v1/oltp/files/${inTrashDir.fileId}/purge`, {
      method: 'DELETE',
      headers: authHeaders(ownerA),
    });
    expect(purgeNestedRes.status).toBe(200);
    const purgeNestedBody = (await purgeNestedRes.json()) as Record<string, unknown>;
    expect(purgeNestedBody.purged).toBe(true);
    expect(purgeNestedBody).not.toHaveProperty('legacyObjectKeysToDelete');
    expect(purgeNestedBody).not.toHaveProperty('noteAttachmentKeysToDelete');

    // H-3: Quarantined file hidden from non-admin duplicates & non-admin purge denied
    const qPayload = Buffer.from('quarantine-dup-' + crypto.randomUUID(), 'utf8');
    const q1 = await uploadFileViaSync(ownerA, folderA1, 'q-1.txt', qPayload);
    const q2 = await uploadFileViaSync(ownerA, folderA1, 'q-2.txt', qPayload);
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.insertInto('file_tags').values({
        tenant_id: tenantA,
        file_id: q1.fileId,
        tag: 'quarantined',
        applied_by: adminA.id,
      }).execute()
    );
    const viewerDups = (await (
      await app.request('/v1/oltp/storage/duplicates', { headers: authHeaders(viewerA) })
    ).json()) as { groups: Array<{ sha256: string }> };
    expect(viewerDups.groups.some((g) => g.sha256 === q1.sha256)).toBe(false);

    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.updateTable('files').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', q1.fileId).execute()
    );
    expect(
      (await app.request(`/v1/oltp/files/${q1.fileId}/purge`, { method: 'DELETE', headers: authHeaders(ownerA) })).status
    ).toBe(403);
    expect(
      (await app.request(`/v1/oltp/files/${q1.fileId}/purge`, { method: 'DELETE', headers: authHeaders(adminA) })).status
    ).toBe(200);
    void q2;

    // H-4: Moving subfolder out of held/retained ancestor folder fails with 423
    const heldParentId = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA.id,
        actorEmail: ownerA.email,
        parentId: null,
        name: `held-parent-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'internal',
      });
      return f.folderId;
    });
    const heldChildId = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA.id,
        actorEmail: ownerA.email,
        parentId: heldParentId,
        name: 'child',
        classification: 'internal',
      });
      return f.folderId;
    });
    const holdRes = await app.request('/v1/oltp/governance/legal-holds', {
      method: 'POST',
      headers: { ...authHeaders(adminA), 'Idempotency-Key': `lh-${crypto.randomUUID()}` },
      body: JSON.stringify({ name: 'Parent Hold', targetType: 'folder', targetId: heldParentId }),
    });
    const holdId = ((await holdRes.json()) as { legalHold: { id: string } }).legalHold.id;
    const moveBlocked = await app.request(`/v1/oltp/folders/${heldChildId}/move`, {
      method: 'POST',
      headers: authHeaders(ownerA),
      body: JSON.stringify({ targetParentId: folderA1, expectedVersion: 1 }),
    });
    expect(moveBlocked.status).toBe(423);
    await app.request(`/v1/oltp/governance/legal-holds/${holdId}/release`, {
      method: 'POST',
      headers: authHeaders(adminA),
    });

    // H-8 & M-1: Nobita note purge deletes physical attachment + direct permissions; legacy key creates tombstone
    const noteId = crypto.randomUUID();
    const attKey = `tenants/${tenantA}/note-attachments/${noteId}/att-1.png`;
    const noteAttStore = createFsNoteAttachmentStore(path.join(storeDir, 'note-attachments'));
    await noteAttStore.putObject(attKey, Buffer.from('fake-png'), 'image/png');
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx.insertInto('files').values({
        id: noteId,
        tenant_id: tenantA,
        folder_id: folderA1,
        name: 'TestNote.nobita.json',
        extension: 'json',
        mime_type: 'application/vnd.files.nobita+json',
        size_bytes: '64',
        upload_state: 'active',
        classification: 'internal',
        version: '1',
        created_by: ownerA.id,
        updated_by: ownerA.id,
        deleted_at: new Date(),
      }).execute();
      await tx.insertInto('note_attachments').values({
        id: crypto.randomUUID(),
        tenant_id: tenantA,
        file_id: noteId,
        file_name: 'att-1.png',
        mime_type: 'image/png',
        size_bytes: '8',
        content_sha256: sha256Hex(Buffer.from('fake-png')),
        object_key: attKey,
        uploaded_by: ownerA.id,
      }).execute();
      await tx.insertInto('permissions').values({
        id: crypto.randomUUID(),
        tenant_id: tenantA,
        target_type: 'file',
        target_id: noteId,
        grantee_type: 'user',
        grantee_id: viewerA.id,
        role: 'viewer',
        granted_by: ownerA.id,
      }).execute();
    });
    const epochBeforeNotePurge = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('tenants')
        .select('authz_epoch')
        .where('id', '=', tenantA)
        .executeTakeFirstOrThrow()
    );
    expect(
      (await app.request(`/v1/oltp/files/${noteId}/purge`, { method: 'DELETE', headers: authHeaders(ownerA) })).status
    ).toBe(200);
    expect(await noteAttStore.getObject(attKey)).toBeNull();
    const leftoverPerms = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('permissions').select('id').where('tenant_id', '=', tenantA).where('target_type', '=', 'file').where('target_id', '=', noteId).execute()
    );
    expect(leftoverPerms).toHaveLength(0);
    const epochAfterNotePurge = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('tenants')
        .select('authz_epoch')
        .where('id', '=', tenantA)
        .executeTakeFirstOrThrow()
    );
    expect(BigInt(epochAfterNotePurge.authz_epoch)).toBeGreaterThan(
      BigInt(epochBeforeNotePurge.authz_epoch)
    );

    // M-1: Legacy non-CAS file purge writes durable tombstone
    const legacyFileId = crypto.randomUUID();
    const legacyKey = `${tenantA}/${legacyFileId}/v1.bin`;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx.insertInto('files').values({
        id: legacyFileId,
        tenant_id: tenantA,
        folder_id: folderA1,
        name: 'legacy.bin',
        extension: 'bin',
        mime_type: 'application/octet-stream',
        size_bytes: '12',
        upload_state: 'active',
        classification: 'internal',
        version: '1',
        created_by: ownerA.id,
        updated_by: ownerA.id,
        deleted_at: new Date(),
      }).execute();
      await tx.insertInto('file_objects').values({
        tenant_id: tenantA,
        file_id: legacyFileId,
        file_version: '1',
        object_key: legacyKey,
        content_sha256: 'a'.repeat(64),
        size_bytes: '12',
        created_by: ownerA.id,
      }).execute();
    });
    expect(
      (await app.request(`/v1/oltp/files/${legacyFileId}/purge`, { method: 'DELETE', headers: authHeaders(ownerA) })).status
    ).toBe(200);
    const legacyTombstone = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('storage_blob_deletions').select('status').where('tenant_id', '=', tenantA).where('object_key', '=', legacyKey).executeTakeFirst()
    );
    expect(legacyTombstone).toBeDefined();

    // C-2: Fenced tombstone claiming prevents deleted->failed regression & transitions attempts>=10 to dead_letter
    const raceTombstoneKey = `tenants/${tenantA}/blobs/11/22/${'1'.repeat(64)}/race-tombstone`;
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.insertInto('storage_blob_deletions').values({
        id: crypto.randomUUID(),
        tenant_id: tenantA,
        sha256: '1'.repeat(64),
        object_key: raceTombstoneKey,
        size_bytes: '10',
        status: 'pending',
        attempts: 0,
      }).execute()
    );
    const failingStore: SyncObjectStore = {
      ...baseStore,
      async deleteObject() {
        throw new Error('simulated S3 503');
      },
    };
    const [dOk, dFail] = await Promise.all([
      drainStorageBlobDeletions(dbHandle.db, baseStore, tenantA),
      drainStorageBlobDeletions(dbHandle.db, failingStore, tenantA),
    ]);
    // Because of FOR UPDATE SKIP LOCKED lease claiming, each tombstone is claimed by exactly ONE runner
    const raceRow = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('storage_blob_deletions')
        .select(['status', 'attempts'])
        .where('tenant_id', '=', tenantA)
        .where('object_key', '=', raceTombstoneKey)
        .executeTakeFirstOrThrow()
    );
    expect(['deleted', 'failed']).toContain(raceRow.status);
    expect(raceRow.attempts).toBe(1);
    void dOk;
    void dFail;

    const deadKey = `tenants/${tenantA}/blobs/22/33/${'2'.repeat(64)}/dead-tombstone`;
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.insertInto('storage_blob_deletions').values({
        id: crypto.randomUUID(),
        tenant_id: tenantA,
        sha256: '2'.repeat(64),
        object_key: deadKey,
        size_bytes: '10',
        status: 'failed',
        attempts: 9,
      }).execute()
    );
    const deadRes = await drainStorageBlobDeletions(dbHandle.db, failingStore, tenantA);
    expect(deadRes.deadLetteredCount).toBe(1);
    const deadRow = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('storage_blob_deletions').select(['status', 'attempts']).where('tenant_id', '=', tenantA).where('object_key', '=', deadKey).executeTakeFirstOrThrow()
    );
    expect(deadRow.status).toBe('dead_letter');
    expect(deadRow.attempts).toBe(10);

    // H-7: FsSyncObjectStore.deleteObject propagates non-ENOENT errors (e.g. unlinking a directory)
    const dirKey = `tenants/${tenantA}/dir-not-file`;
    fs.mkdirSync(path.join(storeDir, dirKey), { recursive: true });
    await expect(baseStore.deleteObject(dirKey)).rejects.toThrow();

    // H-5: CasGcWorker.computeNextScheduleSeconds detects future ref_count=0 blobs
    const workerProbe = new CasGcWorker({ db: dbHandle.db, boss, store: baseStore });
    expect(await workerProbe.computeNextScheduleSeconds(tenantA)).not.toBeNull();

    // M-2: Strict input validation
    expect(
      (
        await app.request('/v1/oltp/governance/retention-policies', {
          method: 'POST',
          headers: { ...authHeaders(adminA), 'Idempotency-Key': `rp-${crypto.randomUUID()}` },
          body: JSON.stringify({
            name: 'Bad Bool',
            targetType: 'classification',
            targetValue: 'public',
            retentionDays: 10,
            enabled: 'false',
          }),
        })
      ).status
    ).toBe(400);
    expect(
      (
        await app.request('/v1/oltp/governance/legal-holds', {
          method: 'POST',
          headers: { ...authHeaders(adminA), 'Idempotency-Key': `lh-${crypto.randomUUID()}` },
          body: JSON.stringify({
            name: 'Bad Reason',
            reason: 12345,
            targetType: 'folder',
            targetId: folderA1,
          }),
        })
      ).status
    ).toBe(400);
    expect(
      (await app.request('/v1/oltp/storage/duplicates?limit=10abc', { headers: authHeaders(ownerA) })).status
    ).toBe(400);
    expect(
      (
        await app.request('/v1/oltp/storage/gc/run', {
          method: 'POST',
          headers: authHeaders(adminA),
          body: '{malformed',
        })
      ).status
    ).toBe(400);
    expect(
      (
        await app.request('/v1/oltp/storage/gc/run', {
          method: 'POST',
          headers: authHeaders(adminA),
          body: JSON.stringify({ ignoreGracePeriod: 'true' }),
        })
      ).status
    ).toBe(400);
    expect(
      (
        await app.request('/v1/oltp/storage/gc/run', {
          method: 'POST',
          headers: authHeaders(adminA),
          body: JSON.stringify({ limit: 9999 }),
        })
      ).status
    ).toBe(400);
  });

  it('Codex PR #39 regressions: NULL schedule returns null, durable note_attachment tombstone retry, Draflow move/quarantine Hold guard, and AI ledger preservation on purge', async () => {
    // 1. P2 5011282889: Clean tenant with zero blobs/tombstones returns null (NOT 1)
    const emptyTenantId = `t-cas-empty-${crypto.randomUUID().slice(0, 8)}`;
    await withTenantTransaction(dbHandle.db, emptyTenantId, (tx) =>
      tx.insertInto('tenants').values({ id: emptyTenantId, name: 'Empty', slug: emptyTenantId }).execute()
    );
    const workerEmpty = new CasGcWorker({ db: dbHandle.db, boss, store: baseStore });
    expect(await workerEmpty.computeNextScheduleSeconds(emptyTenantId)).toBeNull();

    // 1b. P2 5011355186: Outstanding processing lease schedules wakeup at lease expiry (and 10s if expired)
    const leaseTombstoneId = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, emptyTenantId, (tx) =>
      tx.insertInto('storage_blob_deletions').values({
        id: leaseTombstoneId,
        tenant_id: emptyTenantId,
        store_kind: 'sync',
        sha256: '3'.repeat(64),
        object_key: `tenants/${emptyTenantId}/blobs/33/33/${'3'.repeat(64)}/lease-check`,
        size_bytes: '10',
        status: 'processing',
        attempts: 0,
        lease_token: crypto.randomUUID(),
        lease_expires_at: new Date(Date.now() + 45_000),
      }).execute()
    );
    const activeLeaseDelay = await workerEmpty.computeNextScheduleSeconds(emptyTenantId);
    expect(activeLeaseDelay).not.toBeNull();
    expect(activeLeaseDelay!).toBeGreaterThanOrEqual(1);
    expect(activeLeaseDelay!).toBeLessThanOrEqual(60);

    await withTenantTransaction(dbHandle.db, emptyTenantId, (tx) =>
      tx
        .updateTable('storage_blob_deletions')
        .set({ lease_expires_at: new Date(Date.now() - 5_000) })
        .where('tenant_id', '=', emptyTenantId)
        .where('id', '=', leaseTombstoneId)
        .execute()
    );
    expect(await workerEmpty.computeNextScheduleSeconds(emptyTenantId)).toBe(10);

    // Clean up synthetic lease row so emptyTenantId remains clean
    await withTenantTransaction(dbHandle.db, emptyTenantId, (tx) =>
      tx.deleteFrom('storage_blob_deletions').where('tenant_id', '=', emptyTenantId).where('id', '=', leaseTombstoneId).execute()
    );
    expect(await workerEmpty.computeNextScheduleSeconds(emptyTenantId)).toBeNull();

    // 2. P2 5011282904: Durable note_attachment tombstone survives unconfigured/failing store & drains later
    const noteId2 = crypto.randomUUID();
    const attKey2 = `tenants/${tenantA}/note-attachments/${noteId2}/att-2.png`;
    const realNoteAttStore = createFsNoteAttachmentStore(path.join(storeDir, 'note-attachments'));
    await realNoteAttStore.putObject(attKey2, Buffer.from('retry-png'), 'image/png');
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx.insertInto('files').values({
        id: noteId2,
        tenant_id: tenantA,
        folder_id: folderA1,
        name: 'DurableAtt.nobita.json',
        extension: 'json',
        mime_type: 'application/vnd.files.nobita+json',
        size_bytes: '64',
        upload_state: 'active',
        classification: 'internal',
        version: '1',
        created_by: ownerA.id,
        updated_by: ownerA.id,
        deleted_at: new Date(),
      }).execute();
      await tx.insertInto('note_attachments').values({
        id: crypto.randomUUID(),
        tenant_id: tenantA,
        file_id: noteId2,
        file_name: 'att-2.png',
        mime_type: 'image/png',
        size_bytes: '9',
        content_sha256: sha256Hex(Buffer.from('retry-png')),
        object_key: attKey2,
        uploaded_by: ownerA.id,
      }).execute();
    });
    const appNoAttStore = createOltpApp({
      db: dbHandle.db,
      boss,
      syncObjectStore: countingStore.store,
      allowTestHeaderAuth: true,
    });
    expect(
      (await appNoAttStore.request(`/v1/oltp/files/${noteId2}/purge`, { method: 'DELETE', headers: authHeaders(ownerA) })).status
    ).toBe(200);
    // Physical bytes & pending durable tombstone still exist because noteAttachmentStore was unconfigured
    expect(await realNoteAttStore.getObject(attKey2)).not.toBeNull();
    const pendingAttTombstone = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('storage_blob_deletions')
        .select(['store_kind', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('object_key', '=', attKey2)
        .executeTakeFirstOrThrow()
    );
    expect(pendingAttTombstone.store_kind).toBe('note_attachment');
    expect(pendingAttTombstone.status).toBe('pending');
    // Now drain with realNoteAttStore -> physical object deleted and tombstone marked 'deleted'
    await drainStorageBlobDeletions(dbHandle.db, baseStore, tenantA, {
      noteAttachmentStore: realNoteAttStore,
    });
    expect(await realNoteAttStore.getObject(attKey2)).toBeNull();
    const doneAttTombstone = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('storage_blob_deletions')
        .select('status')
        .where('tenant_id', '=', tenantA)
        .where('object_key', '=', attKey2)
        .executeTakeFirstOrThrow()
    );
    expect(doneAttTombstone.status).toBe('deleted');

    // 3. P2 5011282917: Purging a file preserves ai_usage_ledger row with file_id = NULL (no budget refund)
    const aiFile = await uploadFileViaSync(ownerA, folderA1, 'ai-budget.txt', Buffer.from('ai-ledger-' + crypto.randomUUID()));
    const ledgerId = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx.insertInto('ai_usage_ledger').values({
        id: ledgerId,
        tenant_id: tenantA,
        operation_id: crypto.randomUUID(),
        actor_id: ownerA.id,
        file_id: aiFile.fileId,
        data_scope: 'internal_cloud_allowed',
        destination_zone: 'local_closed',
        route_id: 'local-default',
        outcome: 'allowed',
      }).execute();
      await tx.updateTable('files').set({ deleted_at: new Date() }).where('tenant_id', '=', tenantA).where('id', '=', aiFile.fileId).execute();
    });
    expect(
      (await app.request(`/v1/oltp/files/${aiFile.fileId}/purge`, { method: 'DELETE', headers: authHeaders(ownerA) })).status
    ).toBe(200);
    const preservedLedger = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_usage_ledger')
        .select(['id', 'file_id', 'outcome'])
        .where('tenant_id', '=', tenantA)
        .where('id', '=', ledgerId)
        .executeTakeFirstOrThrow()
    );
    expect(preservedLedger.file_id).toBeNull();
    expect(preservedLedger.outcome).toBe('allowed');

    // 4. P1 5011282911: Draflow move & quarantine cannot move a file out of a held folder
    const protectedDir = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA.id,
        actorEmail: adminA.email,
        parentId: null,
        name: `df-held-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'internal',
      });
      return f.folderId;
    });
    const destDir = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA.id,
        actorEmail: adminA.email,
        parentId: null,
        name: `df-dest-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'internal',
      });
      return f.folderId;
    });
    const dfFile = await uploadFileViaSync(adminA, protectedDir, 'df-protected.txt', Buffer.from('df-held-' + crypto.randomUUID()));
    const dfHoldRes = await app.request('/v1/oltp/governance/legal-holds', {
      method: 'POST',
      headers: { ...authHeaders(adminA), 'Idempotency-Key': `lh-${crypto.randomUUID()}` },
      body: JSON.stringify({ name: 'Draflow Hold', targetType: 'folder', targetId: protectedDir }),
    });
    const dfHoldId = ((await dfHoldRes.json()) as { legalHold: { id: string } }).legalHold.id;

    const ruleId = `r-cas-${crypto.randomUUID().slice(0, 6)}`;
    const wfMoveId = `wf-cas-move-${crypto.randomUUID().slice(0, 6)}`;
    const wfQuarId = `wf-cas-quar-${crypto.randomUUID().slice(0, 6)}`;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await publishGovernanceRule(tx, adminA, {
        rule: {
          schema: RULE_SCHEMA,
          schemaVersion: 1,
          id: ruleId,
          revision: 1,
          semanticsVersion: SEMANTICS_STRICT_1,
          title: 'Always require review on confidential',
          inputSchema: {
            id: 'gov-input',
            revision: 1,
            fields: {
              classification: { type: 'string', required: true, nullable: false },
            },
          },
          when: {
            all: [{ field: 'classification', op: 'eq', value: 'confidential' }],
          },
        },
      });
      await publishGovernanceWorkflow(tx, adminA, {
        definitionId: wfMoveId,
        revision: 1,
        name: 'Move workflow',
        triggerEvent: 'file.uploaded',
        pinnedRuleId: ruleId,
        pinnedRuleRevision: 1,
        approvalPolicyId: 'pol-1',
        approvalPolicyRevision: 1,
        autoCommitWhenUnmatched: true,
      });
      await publishGovernanceWorkflow(tx, adminA, {
        definitionId: wfQuarId,
        revision: 1,
        name: 'Quarantine workflow',
        triggerEvent: 'dlp.scan_completed',
        pinnedRuleId: ruleId,
        pinnedRuleRevision: 1,
        approvalPolicyId: 'pol-1',
        approvalPolicyRevision: 1,
        autoCommitWhenUnmatched: true,
      });
    });

    // Run unmatched auto-commit move out of held folder -> refused!
    const moveOp = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      triggerGovernanceEvent(tx, adminA, {
        idempotencyKey: `idem-move-${crypto.randomUUID()}`,
        triggerEvent: 'file.uploaded',
        definitionId: wfMoveId,
        definitionRevision: 1,
        targetFileId: dfFile.fileId,
        purpose: 'move',
        actionPayload: { targetFolderId: destDir },
        eventFacts: { classification: 'public' },
      })
    );
    expect('denied' in moveOp).toBe(false);
    if ('operation' in moveOp) {
      expect(moveOp.operation.status).toBe('refused');
      expect(moveOp.operation.failureReason).toContain('LEGAL_HOLD_ACTIVE');
    }

    // Run unmatched auto-commit quarantine moving out of held folder -> refused!
    const quarOp = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      triggerGovernanceEvent(tx, adminA, {
        idempotencyKey: `idem-quar-${crypto.randomUUID()}`,
        triggerEvent: 'dlp.scan_completed',
        definitionId: wfQuarId,
        definitionRevision: 1,
        targetFileId: dfFile.fileId,
        purpose: 'quarantine',
        actionPayload: { targetFolderId: destDir, reasonCode: 'dlp_test' },
        eventFacts: { classification: 'public' },
      })
    );
    expect('denied' in quarOp).toBe(false);
    if ('operation' in quarOp) {
      expect(quarOp.operation.status).toBe('refused');
      expect(quarOp.operation.failureReason).toContain('LEGAL_HOLD_ACTIVE');
    }

    const dfFileNow = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('files').select('folder_id').where('tenant_id', '=', tenantA).where('id', '=', dfFile.fileId).executeTakeFirstOrThrow()
    );
    expect(dfFileNow.folder_id).toBe(protectedDir);

    await app.request(`/v1/oltp/governance/legal-holds/${dfHoldId}/release`, {
      method: 'POST',
      headers: authHeaders(adminA),
    });
  });

  it('blocks reclassification and escalation that detach active classification retention policies (Codex P1)', async () => {
    const internalDir = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA.id,
        actorEmail: adminA.email,
        parentId: null,
        name: `class-ret-int-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'public',
      });
      return f.folderId;
    });
    const confidentialDir = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA.id,
        actorEmail: adminA.email,
        parentId: null,
        name: `class-ret-conf-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'confidential',
      });
      return f.folderId;
    });
    const testFile = await uploadFileViaSync(
      adminA,
      internalDir,
      'retained-internal.txt',
      Buffer.from('class-ret-' + crypto.randomUUID(), 'utf8')
    );
    // Elevate file to `internal` inside a `public` folder so downgrading to `public`
    // is not masked by the ancestor classification floor check (409).
    const elevateRes = await app.request(`/v1/oltp/files/${testFile.fileId}/classification`, {
      method: 'PATCH',
      headers: authHeaders(adminA),
      body: JSON.stringify({ classification: 'internal', expectedVersion: testFile.version }),
    });
    expect(elevateRes.status).toBe(200);
    testFile.version = ((await elevateRes.json()) as { version: string }).version;

    const intPolicyRes = await app.request('/v1/oltp/governance/retention-policies', {
      method: 'POST',
      headers: { ...authHeaders(adminA), 'Idempotency-Key': `rp-${crypto.randomUUID()}` },
      body: JSON.stringify({
        name: 'Internal 365d',
        targetType: 'classification',
        targetValue: 'internal',
        retentionDays: 365,
      }),
    });
    expect(intPolicyRes.status).toBe(201);
    const intPolicyId = ((await intPolicyRes.json()) as { retentionPolicy: { id: string } })
      .retentionPolicy.id;

    try {
      // 1. Manual reclassification down to public -> 423
      const downRes = await app.request(`/v1/oltp/files/${testFile.fileId}/classification`, {
        method: 'PATCH',
        headers: authHeaders(adminA),
        body: JSON.stringify({ classification: 'public', expectedVersion: testFile.version }),
      });
      expect(downRes.status).toBe(423);
      expect(((await downRes.json()) as { code: string }).code).toBe('RETENTION_POLICY_ACTIVE');

      // 2. Manual reclassification up to confidential without matching >=365d policy -> 423
      const upBlockedRes = await app.request(`/v1/oltp/files/${testFile.fileId}/classification`, {
        method: 'PATCH',
        headers: authHeaders(adminA),
        body: JSON.stringify({ classification: 'confidential', expectedVersion: testFile.version }),
      });
      expect(upBlockedRes.status).toBe(423);
      expect(((await upBlockedRes.json()) as { code: string }).code).toBe(
        'RETENTION_POLICY_ACTIVE'
      );

      // 3. Accepting an AI suggestion that detaches retention -> 423
      const suggestionId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .insertInto('ai_classification_suggestions')
          .values({
            id: suggestionId,
            tenant_id: tenantA,
            operation_id: `op-ai-ret-${crypto.randomUUID()}`,
            file_id: testFile.fileId,
            file_version: testFile.version,
            suggested_label: 'public',
            confidence: 0.99,
            reason: 'test',
            data_scope: 'internal_cloud_allowed',
            destination_zone: 'local_closed',
            route_id: 'route-local',
            model_name: 'mock',
            status: 'pending_review',
            requested_by: adminA.id,
          })
          .execute()
      );
      const acceptRes = await app.request(`/v1/oltp/ai/suggestions/${suggestionId}/decide`, {
        method: 'POST',
        headers: authHeaders(adminA),
        body: JSON.stringify({ decision: 'accept', expectedVersion: testFile.version }),
      });
      expect(acceptRes.status).toBe(423);
      expect(((await acceptRes.json()) as { code: string }).code).toBe('RETENTION_POLICY_ACTIVE');

      // 4. Moving the containing folder under a confidential folder (escalates internal -> confidential) -> 423
      const folderEscalateRes = await app.request(`/v1/oltp/folders/${internalDir}/move`, {
        method: 'POST',
        headers: authHeaders(adminA),
        body: JSON.stringify({ targetParentId: confidentialDir, expectedVersion: 1 }),
      });
      expect(folderEscalateRes.status).toBe(423);
      expect(((await folderEscalateRes.json()) as { code: string }).code).toBe(
        'RETENTION_POLICY_ACTIVE'
      );

      // 5. Draflow file move escalation & in-place quarantine escalation -> refused
      const ruleId = `rule-cls-ret-${crypto.randomUUID().slice(0, 6)}`;
      const wfMoveId = `wf-cls-move-${crypto.randomUUID().slice(0, 6)}`;
      const wfQuarId = `wf-cls-quar-${crypto.randomUUID().slice(0, 6)}`;
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await publishGovernanceRule(tx, adminA, {
          rule: {
            schema: RULE_SCHEMA,
            schemaVersion: 1,
            id: ruleId,
            revision: 1,
            semanticsVersion: SEMANTICS_STRICT_1,
            title: 'Unmatched cls rule',
            inputSchema: {
              id: 'gov-input',
              revision: 1,
              fields: {
                classification: { type: 'string', required: true, nullable: false },
              },
            },
            when: {
              all: [{ field: 'classification', op: 'eq', value: 'confidential' }],
            },
          },
        });
        await publishGovernanceWorkflow(tx, adminA, {
          definitionId: wfMoveId,
          revision: 1,
          name: 'Cls move wf',
          triggerEvent: 'file.uploaded',
          pinnedRuleId: ruleId,
          pinnedRuleRevision: 1,
          approvalPolicyId: 'pol-1',
          approvalPolicyRevision: 1,
          autoCommitWhenUnmatched: true,
        });
        await publishGovernanceWorkflow(tx, adminA, {
          definitionId: wfQuarId,
          revision: 1,
          name: 'Cls quar wf',
          triggerEvent: 'dlp.scan_completed',
          pinnedRuleId: ruleId,
          pinnedRuleRevision: 1,
          approvalPolicyId: 'pol-1',
          approvalPolicyRevision: 1,
          autoCommitWhenUnmatched: true,
        });
      });

      const dfMoveOp = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        triggerGovernanceEvent(tx, adminA, {
          idempotencyKey: `idem-cls-move-${crypto.randomUUID()}`,
          triggerEvent: 'file.uploaded',
          definitionId: wfMoveId,
          definitionRevision: 1,
          targetFileId: testFile.fileId,
          purpose: 'move',
          actionPayload: { targetFolderId: confidentialDir },
          eventFacts: { classification: 'public' },
        })
      );
      expect('denied' in dfMoveOp).toBe(false);
      if ('operation' in dfMoveOp) {
        expect(dfMoveOp.operation.status).toBe('refused');
        expect(dfMoveOp.operation.failureReason).toContain('RETENTION_POLICY_ACTIVE');
      }

      const dfQuarOp = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        triggerGovernanceEvent(tx, adminA, {
          idempotencyKey: `idem-cls-quar-${crypto.randomUUID()}`,
          triggerEvent: 'dlp.scan_completed',
          definitionId: wfQuarId,
          definitionRevision: 1,
          targetFileId: testFile.fileId,
          purpose: 'quarantine',
          actionPayload: { reasonCode: 'dlp_test' },
          eventFacts: { classification: 'public' },
        })
      );
      expect('denied' in dfQuarOp).toBe(false);
      if ('operation' in dfQuarOp) {
        expect(dfQuarOp.operation.status).toBe('refused');
        expect(dfQuarOp.operation.failureReason).toContain('RETENTION_POLICY_ACTIVE');
      }

      // 6. Once confidential has an equal-or-longer enabled policy (365d), upgrading succeeds
      const confPolicyRes = await app.request('/v1/oltp/governance/retention-policies', {
        method: 'POST',
        headers: { ...authHeaders(adminA), 'Idempotency-Key': `rp-${crypto.randomUUID()}` },
        body: JSON.stringify({
          name: 'Confidential 365d',
          targetType: 'classification',
          targetValue: 'confidential',
          retentionDays: 365,
        }),
      });
      expect(confPolicyRes.status).toBe(201);
      const confPolicyId = ((await confPolicyRes.json()) as { retentionPolicy: { id: string } })
        .retentionPolicy.id;
      try {
        const upAllowedRes = await app.request(`/v1/oltp/files/${testFile.fileId}/classification`, {
          method: 'PATCH',
          headers: authHeaders(adminA),
          body: JSON.stringify({
            classification: 'confidential',
            expectedVersion: testFile.version,
          }),
        });
        expect(upAllowedRes.status).toBe(200);
      } finally {
        await app.request(`/v1/oltp/governance/retention-policies/${confPolicyId}`, {
          method: 'PATCH',
          headers: authHeaders(adminA),
          body: JSON.stringify({ expectedVersion: 1, enabled: false }),
        });
      }
    } finally {
      await app.request(`/v1/oltp/governance/retention-policies/${intPolicyId}`, {
        method: 'PATCH',
        headers: authHeaders(adminA),
        body: JSON.stringify({ expectedVersion: 1, enabled: false }),
      });
    }
  });

  it('durably enqueues a continuation job (and surfaces send failure) when shutdown aborts CasGcWorker (Codex P2)', async () => {
    const abortTombstoneKey = `tenants/${tenantB}/blobs/ab/cd/${'a'.repeat(64)}/abort-continue`;
    const abortTombstoneId = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx
        .insertInto('storage_blob_deletions')
        .values({
          id: abortTombstoneId,
          tenant_id: tenantB,
          sha256: 'a'.repeat(64),
          object_key: abortTombstoneKey,
          size_bytes: '42',
          status: 'pending',
          attempts: 0,
        })
        .execute()
    );

    try {
      // Clear any pre-existing GC job for tenantB
      const adminPool = new Pool({ connectionString: ADMIN_URL! });
      try {
        await adminPool.query(
          `DELETE FROM pgboss.job WHERE name = $1 AND data->>'tenantId' = $2`,
          [OLTP_CAS_GC_QUEUE, tenantB]
        );

        const worker = new CasGcWorker({
          db: dbHandle.db,
          boss,
          store: baseStore,
          pollingIntervalSeconds: 60,
        });
        // Simulate shutdown abort before processing tenantB's cycle
        await worker.stop();
        await worker.processTenant(tenantB);

        // Tombstone remains pending (not deleted) AND a durable continuation job was enqueued
        const stillPending = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
          tx
            .selectFrom('storage_blob_deletions')
            .select('status')
            .where('tenant_id', '=', tenantB)
            .where('id', '=', abortTombstoneId)
            .executeTakeFirstOrThrow()
        );
        expect(stillPending.status).toBe('pending');

        const queued = await adminPool.query(
          `SELECT id, state FROM pgboss.job WHERE name = $1 AND data->>'tenantId' = $2 AND state IN ('created', 'retry')`,
          [OLTP_CAS_GC_QUEUE, tenantB]
        );
        expect(queued.rows.length).toBeGreaterThanOrEqual(1);

        // If enqueue fails during shutdown abort, processTenant surfaces the error so pg-boss retries
        const failingBoss = {
          send: async () => {
            throw new Error('simulated enqueue failure');
          },
        } as unknown as PgBoss;
        const failWorker = new CasGcWorker({
          db: dbHandle.db,
          boss: failingBoss,
          store: baseStore,
          pollingIntervalSeconds: 60,
        });
        await failWorker.stop();
        await expect(failWorker.processTenant(tenantB)).rejects.toThrow(
          'simulated enqueue failure'
        );

        // Normal (non-shutdown) cycle also propagates schedule lookup & enqueue failures
        const normalFailBossWorker = new CasGcWorker({
          db: dbHandle.db,
          boss: failingBoss,
          store: {
            ...baseStore,
            async deleteObject() {
              throw new Error('transient store error');
            },
          },
          pollingIntervalSeconds: 60,
        });
        await expect(normalFailBossWorker.processTenant(tenantB)).rejects.toThrow(
          'simulated enqueue failure'
        );

        const normalScheduleErrWorker = new CasGcWorker({
          db: dbHandle.db,
          boss,
          store: baseStore,
          pollingIntervalSeconds: 60,
        });
        const origCompute = normalScheduleErrWorker.computeNextScheduleSeconds.bind(
          normalScheduleErrWorker
        );
        normalScheduleErrWorker.computeNextScheduleSeconds = async () => {
          throw new Error('simulated schedule query failure');
        };
        await expect(normalScheduleErrWorker.processTenant(tenantB)).rejects.toThrow(
          'simulated schedule query failure'
        );
        normalScheduleErrWorker.computeNextScheduleSeconds = origCompute;
      } finally {
        await adminPool.end();
      }
    } finally {
      await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
        tx
          .deleteFrom('storage_blob_deletions')
          .where('tenant_id', '=', tenantB)
          .where('id', '=', abortTombstoneId)
          .execute()
      );
    }
  });

  it('allows moving expired content out of folder-scoped retention policies while blocking unexpired content (Codex P2)', async () => {
    const retainedRoot = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA.id,
        actorEmail: adminA.email,
        parentId: null,
        name: `ret-exp-root-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'internal',
      });
      return f.folderId;
    });
    const destRoot = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA.id,
        actorEmail: adminA.email,
        parentId: null,
        name: `ret-exp-dest-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'internal',
      });
      return f.folderId;
    });
    const expiredSubdir = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA.id,
        actorEmail: adminA.email,
        parentId: retainedRoot,
        name: 'expired-sub',
        classification: 'internal',
      });
      return f.folderId;
    });
    const freshSubdir = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA.id,
        actorEmail: adminA.email,
        parentId: retainedRoot,
        name: 'fresh-sub',
        classification: 'internal',
      });
      return f.folderId;
    });

    const expiredFile = await uploadFileViaSync(
      adminA,
      retainedRoot,
      'expired-60d.txt',
      Buffer.from('exp-' + crypto.randomUUID(), 'utf8')
    );
    const freshFile = await uploadFileViaSync(
      adminA,
      retainedRoot,
      'fresh-1d.txt',
      Buffer.from('fresh-' + crypto.randomUUID(), 'utf8')
    );

    const sixtyDaysAgo = new Date(Date.now() - 60 * 86_400_000);
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .updateTable('folders')
        .set({ created_at: sixtyDaysAgo })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', expiredSubdir)
        .execute();
      await tx
        .updateTable('files')
        .set({ created_at: sixtyDaysAgo })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', expiredFile.fileId)
        .execute();
      await tx
        .updateTable('file_objects')
        .set({ created_at: sixtyDaysAgo })
        .where('tenant_id', '=', tenantA)
        .where('file_id', '=', expiredFile.fileId)
        .execute();
    });

    const policyRes = await app.request('/v1/oltp/governance/retention-policies', {
      method: 'POST',
      headers: { ...authHeaders(adminA), 'Idempotency-Key': `rp-${crypto.randomUUID()}` },
      body: JSON.stringify({
        name: 'Folder 30d',
        targetType: 'folder',
        targetValue: retainedRoot,
        retentionDays: 30,
      }),
    });
    expect(policyRes.status).toBe(201);
    const policyId = ((await policyRes.json()) as { retentionPolicy: { id: string } })
      .retentionPolicy.id;

    try {
      // Unexpired subfolder is still blocked (423)
      const freshSubMove = await app.request(`/v1/oltp/folders/${freshSubdir}/move`, {
        method: 'POST',
        headers: authHeaders(adminA),
        body: JSON.stringify({ targetParentId: destRoot, expectedVersion: 1 }),
      });
      expect(freshSubMove.status).toBe(423);

      // Expired empty subfolder CAN be moved out (200)
      const expiredSubMove = await app.request(`/v1/oltp/folders/${expiredSubdir}/move`, {
        method: 'POST',
        headers: authHeaders(adminA),
        body: JSON.stringify({ targetParentId: destRoot, expectedVersion: 1 }),
      });
      expect(expiredSubMove.status).toBe(200);

      // Draflow file moves: expired allowed, unexpired refused
      const ruleId = `r-exp-${crypto.randomUUID().slice(0, 6)}`;
      const wfId = `wf-exp-move-${crypto.randomUUID().slice(0, 6)}`;
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await publishGovernanceRule(tx, adminA, {
          rule: {
            schema: RULE_SCHEMA,
            schemaVersion: 1,
            id: ruleId,
            revision: 1,
            semanticsVersion: SEMANTICS_STRICT_1,
            title: 'Unmatched exp rule',
            inputSchema: {
              id: 'gov-input',
              revision: 1,
              fields: {
                classification: { type: 'string', required: true, nullable: false },
              },
            },
            when: {
              all: [{ field: 'classification', op: 'eq', value: 'confidential' }],
            },
          },
        });
        await publishGovernanceWorkflow(tx, adminA, {
          definitionId: wfId,
          revision: 1,
          name: 'Expired move wf',
          triggerEvent: 'file.uploaded',
          pinnedRuleId: ruleId,
          pinnedRuleRevision: 1,
          approvalPolicyId: 'pol-1',
          approvalPolicyRevision: 1,
          autoCommitWhenUnmatched: true,
        });
      });

      const freshOp = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        triggerGovernanceEvent(tx, adminA, {
          idempotencyKey: `idem-fresh-${crypto.randomUUID()}`,
          triggerEvent: 'file.uploaded',
          definitionId: wfId,
          definitionRevision: 1,
          targetFileId: freshFile.fileId,
          purpose: 'move',
          actionPayload: { targetFolderId: destRoot },
          eventFacts: { classification: 'public' },
        })
      );
      expect('denied' in freshOp).toBe(false);
      if ('operation' in freshOp) {
        expect(freshOp.operation.status).toBe('refused');
        expect(freshOp.operation.failureReason).toContain('RETENTION_POLICY_ACTIVE');
      }

      const expiredOp = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        triggerGovernanceEvent(tx, adminA, {
          idempotencyKey: `idem-exp-${crypto.randomUUID()}`,
          triggerEvent: 'file.uploaded',
          definitionId: wfId,
          definitionRevision: 1,
          targetFileId: expiredFile.fileId,
          purpose: 'move',
          actionPayload: { targetFolderId: destRoot },
          eventFacts: { classification: 'public' },
        })
      );
      expect('denied' in expiredOp).toBe(false);
      if ('operation' in expiredOp) {
        expect(expiredOp.operation.status).toBe('committed');
      }
    } finally {
      await app.request(`/v1/oltp/governance/retention-policies/${policyId}`, {
        method: 'PATCH',
        headers: authHeaders(adminA),
        body: JSON.stringify({ expectedVersion: 1, enabled: false }),
      });
    }
  });

  it('Issue #51 Batch A: rejects purgeTrashedFileInTx for inactive user and missing file', async () => {
    const inactiveUser: OltpAuthUser = {
      id: `inactive-${crypto.randomUUID().slice(0, 8)}`,
      tenantId: tenantA,
      email: 'inactive@cas.test',
      role: 'member',
      userType: 'member',
      status: 'active',
    };
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .insertInto('users')
        .values({
          id: inactiveUser.id,
          tenant_id: tenantA,
          email: inactiveUser.email,
          display_name: 'Inactive User',
          role: 'member',
          user_type: 'member',
          status: 'suspended',
        })
        .execute()
    );
    // cas-repository.ts:274 — suspended user rejected with USER_INACTIVE
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        purgeTrashedFileInTx(tx, inactiveUser, { fileId: crypto.randomUUID() })
      )
    ).rejects.toMatchObject({ status: 403, code: 'USER_INACTIVE' });

    // cas-repository.ts:296 — nonexistent file rejected with FILE_NOT_FOUND
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        purgeTrashedFileInTx(tx, adminA, { fileId: crypto.randomUUID() })
      )
    ).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
  });
});
