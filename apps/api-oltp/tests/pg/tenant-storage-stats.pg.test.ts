import crypto from 'node:crypto';
import { Kysely, PostgresDialect, sql } from 'kysely';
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
import * as migration0015 from '../../src/db/migrations/0015_tenant_storage_stats.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import type { OltpAuthUser } from '../../src/repositories/authorization-repository.js';
import {
  listTenantClassificationStorageStatsInTx,
  reconcileTenantStorageStatsInTx,
  type ClassificationStorageBucketDto,
} from '../../src/repositories/cas-repository.js';
import { createFolder, moveFolderSubtree } from '../../src/repositories/folder-repository.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_stats';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function bucketOf(
  buckets: ClassificationStorageBucketDto[],
  classification: ClassificationStorageBucketDto['classification']
): ClassificationStorageBucketDto {
  const found = buckets.find((b) => b.classification === classification);
  if (!found) {
    throw new Error(`Missing bucket for classification=${classification}`);
  }
  return found;
}

describe.skipIf(!ADMIN_URL)('Migration 0015: O(1) tenant_storage_stats counters & reconcile', () => {
  let adminPool: Pool;
  let dbHandle: OltpDbHandle;
  let boss: PgBoss;
  let app: ReturnType<typeof createOltpApp>;

  const tenantA = `tenant-stats-a-${crypto.randomUUID().slice(0, 8)}`;
  const tenantB = `tenant-stats-b-${crypto.randomUUID().slice(0, 8)}`;
  const tenantBackfill = `tenant-stats-bf-${crypto.randomUUID().slice(0, 8)}`;
  const tenantCascade = `tenant-stats-cas-${crypto.randomUUID().slice(0, 8)}`;
  const allTenants = [tenantA, tenantB, tenantBackfill, tenantCascade];

  const adminA: OltpAuthUser = {
    id: `admin-a-${crypto.randomUUID().slice(0, 6)}`,
    tenantId: tenantA,
    email: 'admin-a@example.com',
    role: 'sys_admin',
    userType: 'member',
    status: 'active',
  };
  const memberA: OltpAuthUser = {
    id: `member-a-${crypto.randomUUID().slice(0, 6)}`,
    tenantId: tenantA,
    email: 'member-a@example.com',
    role: 'member',
    userType: 'member',
    status: 'active',
  };
  const adminB: OltpAuthUser = {
    id: `admin-b-${crypto.randomUUID().slice(0, 6)}`,
    tenantId: tenantB,
    email: 'admin-b@example.com',
    role: 'sys_admin',
    userType: 'member',
    status: 'active',
  };

  function authHeaders(user: OltpAuthUser): Record<string, string> {
    return {
      'Content-Type': 'application/json',
      'X-Oltp-Tenant-Id': user.tenantId,
      'X-Oltp-User-Id': user.id,
    };
  }

  async function seedTenantUser(
    tenantId: string,
    user: { id: string; email: string; role: OltpAuthUser['role'] }
  ): Promise<void> {
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantId, name: tenantId, slug: tenantId })
        .onConflict((oc) => oc.column('id').doNothing())
        .execute();
      await tx
        .insertInto('users')
        .values({
          id: user.id,
          tenant_id: tenantId,
          email: user.email,
          display_name: user.email,
          role: user.role,
          user_type: 'member',
          status: 'active',
        })
        .execute();
    });
  }

  async function computeLiveBuckets(tenantId: string): Promise<ClassificationStorageBucketDto[]> {
    return withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      const res = await sql<{
        classification: ClassificationStorageBucketDto['classification'];
        active_file_count: string;
        active_bytes: string;
        trashed_file_count: string;
        trashed_bytes: string;
      }>`
        SELECT
          fl.classification,
          COUNT(*) FILTER (
            WHERE fl.deleted_at IS NULL
              AND (
                fl.folder_id IS NULL
                OR NOT EXISTS (
                  SELECT 1
                    FROM folder_closures fc
                    JOIN folders anc
                      ON anc.tenant_id = fc.tenant_id
                     AND anc.id = fc.ancestor_id
                   WHERE fc.tenant_id = fl.tenant_id
                     AND fc.descendant_id = fl.folder_id
                     AND anc.deleted_at IS NOT NULL
                )
              )
          )::text AS active_file_count,
          COALESCE(SUM(fl.size_bytes) FILTER (
            WHERE fl.deleted_at IS NULL
              AND (
                fl.folder_id IS NULL
                OR NOT EXISTS (
                  SELECT 1
                    FROM folder_closures fc
                    JOIN folders anc
                      ON anc.tenant_id = fc.tenant_id
                     AND anc.id = fc.ancestor_id
                   WHERE fc.tenant_id = fl.tenant_id
                     AND fc.descendant_id = fl.folder_id
                     AND anc.deleted_at IS NOT NULL
                )
              )
          ), 0)::text AS active_bytes,
          COUNT(*) FILTER (
            WHERE fl.deleted_at IS NOT NULL
              OR (
                fl.folder_id IS NOT NULL
                AND EXISTS (
                  SELECT 1
                    FROM folder_closures fc
                    JOIN folders anc
                      ON anc.tenant_id = fc.tenant_id
                     AND anc.id = fc.ancestor_id
                   WHERE fc.tenant_id = fl.tenant_id
                     AND fc.descendant_id = fl.folder_id
                     AND anc.deleted_at IS NOT NULL
                )
              )
          )::text AS trashed_file_count,
          COALESCE(SUM(fl.size_bytes) FILTER (
            WHERE fl.deleted_at IS NOT NULL
              OR (
                fl.folder_id IS NOT NULL
                AND EXISTS (
                  SELECT 1
                    FROM folder_closures fc
                    JOIN folders anc
                      ON anc.tenant_id = fc.tenant_id
                     AND anc.id = fc.ancestor_id
                   WHERE fc.tenant_id = fl.tenant_id
                     AND fc.descendant_id = fl.folder_id
                     AND anc.deleted_at IS NOT NULL
                )
              )
          ), 0)::text AS trashed_bytes
        FROM files fl
        WHERE fl.tenant_id = ${tenantId}
          AND fl.upload_state = 'active'
        GROUP BY fl.classification
      `.execute(tx);
      const map = new Map<string, ClassificationStorageBucketDto>();
      for (const r of res.rows) {
        map.set(r.classification, {
          classification: r.classification,
          activeFileCount: Number(r.active_file_count),
          activeBytes: Number(r.active_bytes),
          trashedFileCount: Number(r.trashed_file_count),
          trashedBytes: Number(r.trashed_bytes),
        });
      }
      return (['unset', 'public', 'internal', 'confidential'] as const).map(
        (classification) =>
          map.get(classification) ?? {
            classification,
            activeFileCount: 0,
            activeBytes: 0,
            trashedFileCount: 0,
            trashedBytes: 0,
          }
      );
    });
  }

  async function expectCounterMatchesLive(tenantId: string): Promise<void> {
    const [counter, live] = await Promise.all([
      withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        listTenantClassificationStorageStatsInTx(tx, tenantId)
      ),
      computeLiveBuckets(tenantId),
    ]);
    expect(counter).toEqual(live);
  }

  beforeAll(async () => {
    adminPool = new Pool({ connectionString: ADMIN_URL! });
    await runOltpMigrations(adminPool, { installPgBoss: true });
    await provisionAppRuntimeRole(adminPool, { roleName: APP_ROLE, password: APP_PASSWORD });

    const appUrl = buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD);
    dbHandle = createOltpDb(appUrl, { max: 8 });
    boss = new PgBoss({
      connectionString: appUrl,
      migrate: false,
      createSchema: false,
      supervise: false,
    });
    await boss.start();

    app = createOltpApp({
      db: dbHandle.db,
      boss,
      allowTestHeaderAuth: true,
    });

    await seedTenantUser(tenantA, adminA);
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .insertInto('users')
        .values({
          id: memberA.id,
          tenant_id: tenantA,
          email: memberA.email,
          display_name: memberA.email,
          role: 'member',
          user_type: 'member',
          status: 'active',
        })
        .execute()
    );
    await seedTenantUser(tenantB, adminB);
  });

  afterAll(async () => {
    if (adminPool) {
      await adminPool.query(
        `DELETE FROM pgboss.job WHERE data->>'tenantId' = ANY($1::text[])`,
        [allTenants]
      ).catch(() => undefined);
      for (const tid of allTenants) {
        await adminPool.query(`DELETE FROM tenants WHERE id = $1`, [tid]).catch(() => undefined);
      }
    }
    await boss?.stop({ graceful: false }).catch(() => undefined);
    await dbHandle?.close().catch(() => undefined);
    await adminPool?.end().catch(() => undefined);
  });

  it('tracks single/bulk INSERT, UPDATE, rename no-op, upload_state, soft-delete/restore, and folder escalation', async () => {
    const publicDir = await withTenantTransaction(dbHandle.db, tenantA, async (tx) =>
      (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA.id,
          actorEmail: adminA.email,
          parentId: null,
          name: 'stats-pub',
          classification: 'public',
        })
      ).folderId
    );
    const confDir = await withTenantTransaction(dbHandle.db, tenantA, async (tx) =>
      (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA.id,
          actorEmail: adminA.email,
          parentId: null,
          name: 'stats-conf',
          classification: 'confidential',
        })
      ).folderId
    );

    const f1 = crypto.randomUUID();
    const f2 = crypto.randomUUID();
    const fPending = crypto.randomUUID();
    const fFailed = crypto.randomUUID();
    const fBulk1 = crypto.randomUUID();
    const fBulk2 = crypto.randomUUID();

    // Single & bulk inserts (pending/failed must not be counted)
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('files')
        .values([
          {
            id: f1,
            tenant_id: tenantA,
            folder_id: publicDir,
            name: 'a.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '100',
            upload_state: 'active',
            classification: 'public',
            created_by: adminA.id,
            updated_by: adminA.id,
          },
          {
            id: f2,
            tenant_id: tenantA,
            folder_id: publicDir,
            name: 'b.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '250',
            upload_state: 'active',
            classification: 'internal',
            created_by: adminA.id,
            updated_by: adminA.id,
          },
          {
            id: fPending,
            tenant_id: tenantA,
            folder_id: publicDir,
            name: 'p.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '999',
            upload_state: 'pending',
            classification: 'confidential',
            created_by: adminA.id,
            updated_by: adminA.id,
          },
          {
            id: fFailed,
            tenant_id: tenantA,
            folder_id: publicDir,
            name: 'fail.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '777',
            upload_state: 'failed',
            classification: 'unset',
            created_by: adminA.id,
            updated_by: adminA.id,
          },
          {
            id: fBulk1,
            tenant_id: tenantA,
            folder_id: publicDir,
            name: 'bulk1.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '50',
            upload_state: 'active',
            classification: 'public',
            created_by: adminA.id,
            updated_by: adminA.id,
          },
          {
            id: fBulk2,
            tenant_id: tenantA,
            folder_id: publicDir,
            name: 'bulk2.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '75',
            upload_state: 'active',
            classification: 'public',
            created_by: adminA.id,
            updated_by: adminA.id,
          },
        ])
        .execute();
    });
    await expectCounterMatchesLive(tenantA);

    // Rename & version bump only (no-op on stats)
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ name: 'a-renamed.txt', version: '2' })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', f1)
        .execute()
    );
    await expectCounterMatchesLive(tenantA);

    // upload_state: pending -> active -> failed
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ upload_state: 'active' })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', fPending)
        .execute()
    );
    await expectCounterMatchesLive(tenantA);

    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ upload_state: 'failed' })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', fPending)
        .execute()
    );
    await expectCounterMatchesLive(tenantA);

    // Size + classification update
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ size_bytes: '400', classification: 'internal' })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', f1)
        .execute()
    );
    await expectCounterMatchesLive(tenantA);

    // Soft-delete & restore file
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', f1)
        .execute()
    );
    await expectCounterMatchesLive(tenantA);

    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ deleted_at: null })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', f1)
        .execute()
    );
    await expectCounterMatchesLive(tenantA);

    // Move folder subtree into confidential folder (escalates descendant files)
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      moveFolderSubtree(tx, {
        tenantId: tenantA,
        folderId: publicDir,
        targetParentId: confDir,
        actorId: adminA.id,
        actorEmail: adminA.email,
      })
    );
    await expectCounterMatchesLive(tenantA);

    // GET /v1/oltp/storage/stats exposes matching byClassification and totals
    const statsRes = await app.request('/v1/oltp/storage/stats', {
      headers: authHeaders(adminA),
    });
    expect(statsRes.status).toBe(200);
    const statsJson = (await statsRes.json()) as {
      activeFileCount: number;
      logicalBytes: number;
      trashedFileCount: number;
      trashedLogicalBytes: number;
      byClassification: ClassificationStorageBucketDto[];
    };
    const confBucket = bucketOf(statsJson.byClassification, 'confidential');
    expect(confBucket.activeFileCount).toBe(4);
    expect(confBucket.activeBytes).toBe(400 + 250 + 50 + 75);
    expect(statsJson.activeFileCount).toBe(4);
    expect(statsJson.logicalBytes).toBe(775);
    expect(statsJson.trashedFileCount).toBe(0);
    expect(statsJson.trashedLogicalBytes).toBe(0);
  });

  it('handles nested folder soft-delete/restore, multi-row folder flip, hard-delete cascade, and tenant cascade delete', async () => {
    const parentId = await withTenantTransaction(dbHandle.db, tenantB, async (tx) =>
      (
        await createFolder(tx, {
          tenantId: tenantB,
          actorId: adminB.id,
          actorEmail: adminB.email,
          parentId: null,
          name: 'root-b',
          classification: 'internal',
        })
      ).folderId
    );
    const childId = await withTenantTransaction(dbHandle.db, tenantB, async (tx) =>
      (
        await createFolder(tx, {
          tenantId: tenantB,
          actorId: adminB.id,
          actorEmail: adminB.email,
          parentId,
          name: 'child-b',
          classification: 'internal',
        })
      ).folderId
    );
    const grandChildId = await withTenantTransaction(dbHandle.db, tenantB, async (tx) =>
      (
        await createFolder(tx, {
          tenantId: tenantB,
          actorId: adminB.id,
          actorEmail: adminB.email,
          parentId: childId,
          name: 'grandchild-b',
          classification: 'confidential',
        })
      ).folderId
    );

    const fileInParent = crypto.randomUUID();
    const fileInChild = crypto.randomUUID();
    const fileInGrandChild = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
      await tx
        .insertInto('files')
        .values([
          {
            id: fileInParent,
            tenant_id: tenantB,
            folder_id: parentId,
            name: 'parent.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '111',
            upload_state: 'active',
            classification: 'internal',
            created_by: adminB.id,
            updated_by: adminB.id,
          },
          {
            id: fileInChild,
            tenant_id: tenantB,
            folder_id: childId,
            name: 'child.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '222',
            upload_state: 'active',
            classification: 'internal',
            created_by: adminB.id,
            updated_by: adminB.id,
          },
          {
            id: fileInGrandChild,
            tenant_id: tenantB,
            folder_id: grandChildId,
            name: 'grand.pdf',
            extension: 'pdf',
            mime_type: 'application/pdf',
            size_bytes: '333',
            upload_state: 'active',
            classification: 'confidential',
            created_by: adminB.id,
            updated_by: adminB.id,
          },
        ])
        .execute();
    });
    await expectCounterMatchesLive(tenantB);

    // 1. Delete child first, then delete parent (double-trashed descendant must not double-subtract)
    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantB)
        .where('id', '=', childId)
        .execute()
    );
    await expectCounterMatchesLive(tenantB);

    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantB)
        .where('id', '=', parentId)
        .execute()
    );
    await expectCounterMatchesLive(tenantB);

    // Restore parent only -> child & grandchild stay trashed!
    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: null })
        .where('tenant_id', '=', tenantB)
        .where('id', '=', parentId)
        .execute()
    );
    await expectCounterMatchesLive(tenantB);

    // Restore child -> grandchild becomes active too
    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: null })
        .where('tenant_id', '=', tenantB)
        .where('id', '=', childId)
        .execute()
    );
    await expectCounterMatchesLive(tenantB);

    // 2. Multi-row parent + child soft-delete and restore in a single SQL statement
    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantB)
        .where('id', 'in', [parentId, childId])
        .execute()
    );
    await expectCounterMatchesLive(tenantB);

    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: null })
        .where('tenant_id', '=', tenantB)
        .where('id', 'in', [parentId, childId])
        .execute()
    );
    await expectCounterMatchesLive(tenantB);

    // 3. Hard-delete a soft-deleted folder (ON DELETE CASCADE must subtract from trashed_*, not active_*)
    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantB)
        .where('id', '=', childId)
        .execute()
    );
    await expectCounterMatchesLive(tenantB);

    await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx
        .deleteFrom('folders')
        .where('tenant_id', '=', tenantB)
        .where('id', '=', childId)
        .execute()
    );
    await expectCounterMatchesLive(tenantB);

    const remainingB = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      listTenantClassificationStorageStatsInTx(tx, tenantB)
    );
    expect(bucketOf(remainingB, 'internal').activeFileCount).toBe(1);
    expect(bucketOf(remainingB, 'internal').activeBytes).toBe(111);
    expect(bucketOf(remainingB, 'internal').trashedFileCount).toBe(0);
    expect(bucketOf(remainingB, 'confidential').activeFileCount).toBe(0);
    expect(bucketOf(remainingB, 'confidential').trashedFileCount).toBe(0);

    // 4. Cascading tenant deletion must succeed cleanly
    const cascadeUserId = `cas-u-${crypto.randomUUID().slice(0, 6)}`;
    await seedTenantUser(tenantCascade, {
      id: cascadeUserId,
      email: 'cas@example.com',
      role: 'sys_admin',
    });
    await withTenantTransaction(dbHandle.db, tenantCascade, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantCascade,
        actorId: cascadeUserId,
        actorEmail: 'cas@example.com',
        parentId: null,
        name: 'cas-dir',
        classification: 'internal',
      });
      await tx
        .insertInto('files')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantCascade,
          folder_id: f.folderId,
          name: 'cas.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '512',
          upload_state: 'active',
          classification: 'internal',
          created_by: cascadeUserId,
          updated_by: cascadeUserId,
        })
        .execute();
    });
    await expectCounterMatchesLive(tenantCascade);
    await adminPool.query(`DELETE FROM tenants WHERE id = $1`, [tenantCascade]);
    const leftoverStats = await adminPool.query(
      `SELECT COUNT(*)::int AS cnt FROM tenant_storage_stats WHERE tenant_id = $1`,
      [tenantCascade]
    );
    expect(leftoverStats.rows[0]?.cnt).toBe(0);
  });

  it('survives concurrent bidirectional reclassification without deadlocking', async () => {
    const fPub = crypto.randomUUID();
    const fConf = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('files')
        .values([
          {
            id: fPub,
            tenant_id: tenantA,
            folder_id: null,
            name: 'swap-pub.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '128',
            upload_state: 'active',
            classification: 'public',
            created_by: adminA.id,
            updated_by: adminA.id,
          },
          {
            id: fConf,
            tenant_id: tenantA,
            folder_id: null,
            name: 'swap-conf.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '256',
            upload_state: 'active',
            classification: 'confidential',
            created_by: adminA.id,
            updated_by: adminA.id,
          },
        ])
        .execute();
    });

    await Promise.all([
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .updateTable('files')
          .set({ classification: 'confidential' })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', fPub)
          .execute()
      ),
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .updateTable('files')
          .set({ classification: 'public' })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', fConf)
          .execute()
      ),
    ]);

    await expectCounterMatchesLive(tenantA);
  });

  it('enforces FORCE RLS isolation, admin-only reconcile, drift repair, and valid Retraced outbox event', async () => {
    // Unset app.tenant_id returns 0 rows under FORCE RLS
    const unsetRes = await dbHandle.pool.query(
      'SELECT COUNT(*)::int AS cnt FROM tenant_storage_stats'
    );
    expect(unsetRes.rows[0]?.cnt).toBe(0);

    // Cross-tenant query returns empty for foreign tenantId
    const crossRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('tenant_storage_stats')
        .selectAll()
        .where('tenant_id', '=', tenantB)
        .execute()
    );
    expect(crossRows).toHaveLength(0);

    // Inject artificial drift in tenantA
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('tenant_storage_stats')
        .set({ active_file_count: '99999', active_bytes: '123456789' })
        .where('tenant_id', '=', tenantA)
        .where('classification', '=', 'confidential')
        .execute()
    );

    // Member denied (403)
    const denied = await app.request('/v1/oltp/storage/stats/reconcile', {
      method: 'POST',
      headers: authHeaders(memberA),
    });
    expect(denied.status).toBe(403);

    // Admin repairs drift (200)
    const okRes = await app.request('/v1/oltp/storage/stats/reconcile', {
      method: 'POST',
      headers: authHeaders(adminA),
    });
    expect(okRes.status).toBe(200);
    const body = (await okRes.json()) as {
      reconciled: boolean;
      driftedClassifications: string[];
    };
    expect(body.reconciled).toBe(true);
    expect(body.driftedClassifications).toContain('confidential');

    await expectCounterMatchesLive(tenantA);

    // Second reconcile is a clean no-op
    const noopRes = await app.request('/v1/oltp/storage/stats/reconcile', {
      method: 'POST',
      headers: authHeaders(adminA),
    });
    expect(noopRes.status).toBe(200);
    expect(((await noopRes.json()) as { reconciled: boolean }).reconciled).toBe(false);

    // Retraced outbox event validates cleanly
    const outboxRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('outbox_events')
        .selectAll()
        .where('tenant_id', '=', tenantA)
        .where('event_type', '=', 'storage.stats_reconciled')
        .execute()
    );
    expect(outboxRows.length).toBeGreaterThanOrEqual(1);
    for (const row of outboxRows) {
      expect(buildRetracedEventPayload(row).ok, `event ${row.id}`).toBe(true);
    }

    const reconcileAuditRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'actor_id', 'target_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'storage.stats_reconciled')
        .execute()
    );
    expect(reconcileAuditRows.length).toBeGreaterThanOrEqual(1);
    expect(reconcileAuditRows[0]).toMatchObject({
      action: 'storage.stats_reconciled',
      actor_id: adminA.id,
      target_id: tenantA,
      status: 'allowed',
    });
  });

  it('backfills active, trashed, and ancestor-trashed files accurately when migrating 0015 up', async () => {
    const adminDb = new Kysely<unknown>({
      dialect: new PostgresDialect({ pool: adminPool }),
    });
    try {
      // Tear down 0015 cleanly, seed pre-existing rows, then re-apply 0015
      await migration0015.down(adminDb);

      const bfUser = `bf-u-${crypto.randomUUID().slice(0, 6)}`;
      const bfActiveFolder = `bf-fa-${crypto.randomUUID().slice(0, 6)}`;
      const bfDeletedFolder = `bf-fd-${crypto.randomUUID().slice(0, 6)}`;
      await adminPool.query(
        `INSERT INTO tenants (id, name, slug) VALUES ($1, $1, $1)`,
        [tenantBackfill]
      );
      await adminPool.query(
        `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
         VALUES ($1, $2, 'bf@example.com', 'Backfill', 'sys_admin', 'member', 'active')`,
        [bfUser, tenantBackfill]
      );
      await adminPool.query(
        `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by, deleted_at)
         VALUES ($1, $2, NULL, 'active', 0, 1, 'internal', $3, NULL),
                ($4, $2, NULL, 'deleted', 0, 1, 'internal', $3, now())`,
        [bfActiveFolder, tenantBackfill, bfUser, bfDeletedFolder]
      );
      await adminPool.query(
        `INSERT INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
         VALUES ($1, $2, $2, 0), ($1, $3, $3, 0)`,
        [tenantBackfill, bfActiveFolder, bfDeletedFolder]
      );
      await adminPool.query(
        `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, created_by, updated_by, deleted_at)
         VALUES
           ($1, $2, $3, 'act.txt', 'txt', 'text/plain', 300, 'active', 'internal', $5, $5, NULL),
           ($6, $2, $3, 'tr-direct.txt', 'txt', 'text/plain', 400, 'active', 'internal', $5, $5, now()),
           ($7, $2, $4, 'tr-anc.txt', 'txt', 'text/plain', 500, 'active', 'confidential', $5, $5, NULL),
           ($8, $2, $3, 'pend.txt', 'txt', 'text/plain', 900, 'pending', 'public', $5, $5, NULL)`,
        [
          crypto.randomUUID(),
          tenantBackfill,
          bfActiveFolder,
          bfDeletedFolder,
          bfUser,
          crypto.randomUUID(),
          crypto.randomUUID(),
          crypto.randomUUID(),
        ]
      );

      await migration0015.up(adminDb);
      await provisionAppRuntimeRole(adminPool, { roleName: APP_ROLE, password: APP_PASSWORD });

      const bfStats = await withTenantTransaction(dbHandle.db, tenantBackfill, (tx) =>
        listTenantClassificationStorageStatsInTx(tx, tenantBackfill)
      );
      expect(bucketOf(bfStats, 'internal')).toEqual({
        classification: 'internal',
        activeFileCount: 1,
        activeBytes: 300,
        trashedFileCount: 1,
        trashedBytes: 400,
      });
      expect(bucketOf(bfStats, 'confidential')).toEqual({
        classification: 'confidential',
        activeFileCount: 0,
        activeBytes: 0,
        trashedFileCount: 1,
        trashedBytes: 500,
      });
      expect(bucketOf(bfStats, 'public')).toEqual({
        classification: 'public',
        activeFileCount: 0,
        activeBytes: 0,
        trashedFileCount: 0,
        trashedBytes: 0,
      });
      await expectCounterMatchesLive(tenantA);
      await expectCounterMatchesLive(tenantB);
    } finally {
      const regCheck = await adminPool
        .query<{ reg: string | null }>(
          `SELECT to_regclass('public.tenant_storage_stats')::text AS reg`
        )
        .catch(() => ({ rows: [{ reg: null }] }));
      if (!regCheck.rows[0]?.reg) {
        await migration0015.up(adminDb);
        await provisionAppRuntimeRole(adminPool, { roleName: APP_ROLE, password: APP_PASSWORD });
      }
      await adminDb.destroy();
    }
  });

  it('H-1: hard-deleting a non-directly-deleted child under a trashed ancestor subtracts from trashed_*', async () => {
    const tH1 = `tenant-stats-h1-${crypto.randomUUID().slice(0, 8)}`;
    allTenants.push(tH1);
    const uH1 = `u-h1-${crypto.randomUUID().slice(0, 6)}`;
    await seedTenantUser(tH1, { id: uH1, email: 'h1@example.com', role: 'sys_admin' });

    const { parentId, childId, activeOtherId } = await withTenantTransaction(
      dbHandle.db,
      tH1,
      async (tx) => {
        const p = await createFolder(tx, {
          tenantId: tH1,
          actorId: uH1,
          actorEmail: 'h1@example.com',
          parentId: null,
          name: 'p-trashed',
          classification: 'internal',
        });
        const c = await createFolder(tx, {
          tenantId: tH1,
          actorId: uH1,
          actorEmail: 'h1@example.com',
          parentId: p.folderId,
          name: 'c-not-direct-deleted',
          classification: 'internal',
        });
        const other = await createFolder(tx, {
          tenantId: tH1,
          actorId: uH1,
          actorEmail: 'h1@example.com',
          parentId: null,
          name: 'active-other',
          classification: 'internal',
        });
        await tx
          .insertInto('files')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tH1,
              folder_id: c.folderId,
              name: 'in-child.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '500',
              upload_state: 'active',
              classification: 'internal',
              created_by: uH1,
              updated_by: uH1,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tH1,
              folder_id: other.folderId,
              name: 'still-active.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '1000',
              upload_state: 'active',
              classification: 'internal',
              created_by: uH1,
              updated_by: uH1,
            },
          ])
          .execute();
        return { parentId: p.folderId, childId: c.folderId, activeOtherId: other.folderId };
      }
    );

    // Soft-delete parent P only (child C and its file stay deleted_at IS NULL)
    await withTenantTransaction(dbHandle.db, tH1, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tH1)
        .where('id', '=', parentId)
        .execute()
    );
    await expectCounterMatchesLive(tH1);

    // L-3: direct moveFolderSubtree rejects source or target with a deleted ancestor (404)
    await expect(
      withTenantTransaction(dbHandle.db, tH1, (tx) =>
        moveFolderSubtree(tx, {
          tenantId: tH1,
          folderId: childId,
          targetParentId: activeOtherId,
          actorId: uH1,
          actorEmail: 'h1@example.com',
        })
      )
    ).rejects.toMatchObject({ status: 404, code: 'FOLDER_NOT_FOUND' });

    await expect(
      withTenantTransaction(dbHandle.db, tH1, (tx) =>
        moveFolderSubtree(tx, {
          tenantId: tH1,
          folderId: activeOtherId,
          targetParentId: childId,
          actorId: uH1,
          actorEmail: 'h1@example.com',
        })
      )
    ).rejects.toMatchObject({ status: 404, code: 'TARGET_NOT_FOUND' });

    // Hard-delete child C: must subtract 500B from trashed_*, NOT active_*!
    await withTenantTransaction(dbHandle.db, tH1, (tx) =>
      tx
        .deleteFrom('folders')
        .where('tenant_id', '=', tH1)
        .where('id', '=', childId)
        .execute()
    );
    await expectCounterMatchesLive(tH1);
    const stats = await withTenantTransaction(dbHandle.db, tH1, (tx) =>
      listTenantClassificationStorageStatsInTx(tx, tH1)
    );
    expect(bucketOf(stats, 'internal')).toEqual({
      classification: 'internal',
      activeFileCount: 1,
      activeBytes: 1000,
      trashedFileCount: 0,
      trashedBytes: 0,
    });
  });

  it('C-1 & C-2: serializes concurrent file mutations against reconcile and folder soft-deletes with zero drift', async () => {
    const tRace = `tenant-stats-race-${crypto.randomUUID().slice(0, 8)}`;
    allTenants.push(tRace);
    const uRace = `u-race-${crypto.randomUUID().slice(0, 6)}`;
    await seedTenantUser(tRace, { id: uRace, email: 'race@example.com', role: 'sys_admin' });

    const folders: string[] = [];
    const fileIds: string[] = [];
    await withTenantTransaction(dbHandle.db, tRace, async (tx) => {
      for (let i = 0; i < 6; i += 1) {
        const f = await createFolder(tx, {
          tenantId: tRace,
          actorId: uRace,
          actorEmail: 'race@example.com',
          parentId: null,
          name: `race-dir-${i}`,
          classification: 'internal',
        });
        folders.push(f.folderId);
        const fid = crypto.randomUUID();
        fileIds.push(fid);
        await tx
          .insertInto('files')
          .values({
            id: fid,
            tenant_id: tRace,
            folder_id: f.folderId,
            name: `f-${i}.txt`,
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '100',
            upload_state: 'active',
            classification: 'internal',
            created_by: uRace,
            updated_by: uRace,
          })
          .execute();
      }
    });

    // Race concurrent reclassifications, size updates, new inserts, folder soft-deletes, and reconciles
    await Promise.all([
      ...fileIds.map((fid, i) =>
        withTenantTransaction(dbHandle.db, tRace, (tx) =>
          tx
            .updateTable('files')
            .set({
              classification: i % 2 === 0 ? 'confidential' : 'public',
              size_bytes: String(200 + i * 50),
            })
            .where('tenant_id', '=', tRace)
            .where('id', '=', fid)
            .execute()
        )
      ),
      ...folders.slice(0, 4).map((folderId) =>
        withTenantTransaction(dbHandle.db, tRace, (tx) =>
          tx
            .updateTable('folders')
            .set({ deleted_at: new Date() })
            .where('tenant_id', '=', tRace)
            .where('id', '=', folderId)
            .execute()
        )
      ),
      ...folders.slice(0, 4).map((folderId, i) =>
        withTenantTransaction(dbHandle.db, tRace, (tx) =>
          tx
            .insertInto('files')
            .values({
              id: crypto.randomUUID(),
              tenant_id: tRace,
              folder_id: folderId,
              name: `extra-${i}.txt`,
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '333',
              upload_state: 'active',
              classification: 'internal',
              created_by: uRace,
              updated_by: uRace,
            })
            .execute()
        )
      ),
      withTenantTransaction(dbHandle.db, tRace, (tx) => reconcileTenantStorageStatsInTx(tx, tRace)),
      withTenantTransaction(dbHandle.db, tRace, (tx) => reconcileTenantStorageStatsInTx(tx, tRace)),
      withTenantTransaction(dbHandle.db, tRace, (tx) => reconcileTenantStorageStatsInTx(tx, tRace)),
    ]);

    await expectCounterMatchesLive(tRace);

    // Subsequent reconcile must find zero drift
    const check = await withTenantTransaction(dbHandle.db, tRace, (tx) =>
      reconcileTenantStorageStatsInTx(tx, tRace)
    );
    expect(check.reconciled).toBe(false);
    expect(check.driftedClassifications).toEqual([]);
  });
});
