import crypto from 'node:crypto';
import { sql } from 'kysely';
import {
  createCancellableOltpTestDb,
  createCancellablePgBossDb,
  registerBossCleanup,
  sleep,
} from '../helpers/outbox-test-cleanup.js';
import { Pool } from 'pg';
import { PgBoss } from 'pg-boss';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  MissingTenantContextError,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { can, type ClassificationLabel, type ResourceRole } from '../../src/domain/capabilities.js';
import {
  claimOutboxEvent,
  completeOutboxEvent,
  enqueueOutboxEvent,
  failOutboxEvent,
  OLTP_OUTBOX_QUEUE,
  redriveDeadLetterEvent,
} from '../../src/outbox/outbox-service.js';
import { OutboxWorker } from '../../src/outbox/outbox-worker.js';
import {
  decodeKeysetCursor,
  listAndSearchAuthorizedFiles,
  listAuthorizedFolders,
  resolveTargetAccess,
  StaleCursorError,
  type OltpAuthUser,
} from '../../src/repositories/authorization-repository.js';
import {
  createFolder,
  moveFolderSubtree,
  OltpDomainError,
} from '../../src/repositories/folder-repository.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function getPgErrorCode(err: unknown): string | undefined {
  return typeof err === 'object' && err !== null && 'code' in err
    ? String((err as { code?: unknown }).code)
    : undefined;
}


describe.skipIf(!ADMIN_URL)(
  'Phase 2 Issue 2.1: Enterprise OLTP PostgreSQL + Kysely + RLS + Outbox + Closure Authz',
  () => {
    let adminPool: Pool;
    let appUrl: string;
    let appDbHandle: OltpDbHandle;
    let singleConnHandle: OltpDbHandle;

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_URL! });

      const firstMig = await runOltpMigrations(adminPool, { installPgBoss: true });
      if (firstMig.appliedMigrations.length > 0) {
        expect(firstMig.appliedMigrations).toEqual([
          '0001_oltp_core_and_rls',
          '0002_timeline_projections',
          '0003_governance_and_accesskit',
          '0004_audit_observability',
          '0005_files_notes',
          '0006_draflow_governance_workflows',
          '0007_data_plane_delivery',
          '0008_sync_engine',
          '0009_ai_governance',
          '0010_oidc_scim_sessions',
          '0011_scale_indexes',
          '0012_trgm_search_definer',
          '0013_scim_user_name_fields',
          '0014_tenant_scoped_cas',
          '0015_tenant_storage_stats',
          '0016_api_tokens',
          '0017_upload_operations',
          '0018_folder_ai_policies',
          '0019_version_retention_restore',
          '0020_concurrency_versions',
          '0021_external_share_expiry',
        ]);
      }

      // Re-run migration to confirm idempotency under advisory lock (also provisions OLTP_OUTBOX_QUEUE).
      const secondMig = await runOltpMigrations(adminPool, { installPgBoss: true });
      expect(secondMig.appliedMigrations).toEqual([]);

      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });

      appUrl = buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD);
      appDbHandle = createOltpDb(appUrl, { max: 10 });
      singleConnHandle = createOltpDb(appUrl, { max: 1 });
    });

    afterAll(async () => {
      await singleConnHandle?.close();
      await appDbHandle?.close();
      await adminPool?.end();
    });

    it('AC-20 / AC-21: enforces non-superuser NOBYPASSRLS role separation, FORCE RLS, pool reuse isolation, and CHECK constraints', async () => {
      const roleCheck = await appDbHandle.pool.query<{
        current_user: string;
        rolsuper: boolean;
        rolbypassrls: boolean;
      }>(`
        SELECT current_user::text AS current_user, r.rolsuper, r.rolbypassrls
          FROM pg_roles r
         WHERE r.rolname = current_user
      `);
      expect(roleCheck.rows[0]).toEqual({
        current_user: APP_ROLE,
        rolsuper: false,
        rolbypassrls: false,
      });

      const ownerCheck = await adminPool.query<{ cnt: string }>(
        `SELECT COUNT(*)::text AS cnt
           FROM pg_tables
          WHERE schemaname = 'public' AND tableowner = $1`,
        [APP_ROLE]
      );
      expect(ownerCheck.rows[0]?.cnt).toBe('0');

      const rlsFlags = await adminPool.query<{
        relname: string;
        relrowsecurity: boolean;
        relforcerowsecurity: boolean;
      }>(`
        SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public'
           AND c.relkind = 'r'
           AND c.relname NOT LIKE 'kysely_migration%'
      `);
      // 12 core tables (0001) + 5 timeline projection tables (0002) + 1 governance table (0003) + 3 Files Notes tables (0005) + 7 Draflow governance workflow tables (0006) + 1 data plane delivery table (0007) + 3 sync engine tables (0008) + 2 AI governance tables (0009) + 2 auth/SCIM tables (0010) + 4 CAS/legal-hold/retention tables (0014) + 1 tenant_storage_stats table (0015) + 1 api_tokens table (0016) + 1 upload_operations table (0017) + 2 folder AI policy tables (0018) + 2 version retention/purge tables (0019) + 1 tenant_policy_change_history table (0021), all FORCE RLS.
      expect(rlsFlags.rows.length).toBe(48);
      for (const row of rlsFlags.rows) {
        expect(row.relrowsecurity, `${row.relname} must enable RLS`).toBe(true);
        expect(row.relforcerowsecurity, `${row.relname} must FORCE RLS`).toBe(true);
      }

      // Fail-closed: missing app.tenant_id returns 0 rows on SELECT and fails INSERT (42501).
      const noCtxSelect = await singleConnHandle.db.selectFrom('tenants').selectAll().execute();
      expect(noCtxSelect).toHaveLength(0);

      await expect(
        singleConnHandle.db
          .insertInto('tenants')
          .values({ id: 't-no-ctx', name: 'NoCtx', slug: 'no-ctx' })
          .execute()
      ).rejects.toSatisfy((err) => getPgErrorCode(err) === '42501');

      await expect(
        withTenantTransaction(singleConnHandle.db, '   ', async () => 'nope')
      ).rejects.toBeInstanceOf(MissingTenantContextError);

      const tenantA = `tenant-rls-a-${crypto.randomUUID().slice(0, 8)}`;
      const tenantB = `tenant-rls-b-${crypto.randomUUID().slice(0, 8)}`;

      await withTenantTransaction(singleConnHandle.db, tenantA, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantA, name: 'Tenant A', slug: tenantA }).execute();
        await tx
          .insertInto('users')
          .values({
            id: 'u-a',
            tenant_id: tenantA,
            email: 'a@example.com',
            display_name: 'User A',
          })
          .execute();
      });

      // Exact same single-connection pool slot reused without tenant context -> MUST see 0 rows.
      const leakedCheck = await singleConnHandle.db.selectFrom('users').selectAll().execute();
      expect(leakedCheck).toHaveLength(0);

      await withTenantTransaction(singleConnHandle.db, tenantB, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantB, name: 'Tenant B', slug: tenantB }).execute();
        const visibleTenants = await tx.selectFrom('tenants').select('id').execute();
        expect(visibleTenants.map((r) => r.id)).toEqual([tenantB]);
      });

      // Each rejected statement runs in its own transaction because PostgreSQL aborts the active tx on constraint/RLS error.
      // Cross-tenant INSERT fails WITH CHECK (42501).
      await expect(
        withTenantTransaction(singleConnHandle.db, tenantB, (tx) =>
          tx
            .insertInto('users')
            .values({
              id: 'u-forged',
              tenant_id: tenantA,
              email: 'forged@example.com',
              display_name: 'Forged',
            })
            .execute()
        )
      ).rejects.toSatisfy((err) => getPgErrorCode(err) === '42501');

      // CHECK constraint: file target cannot receive folder-only advanced roles (`23514`).
      await expect(
        withTenantTransaction(singleConnHandle.db, tenantB, (tx) =>
          tx
            .insertInto('permissions')
            .values({
              id: 'perm-bad-file-role',
              tenant_id: tenantB,
              target_type: 'file',
              target_id: 'f-any',
              grantee_type: 'user',
              grantee_id: 'u-any',
              role: 'uploader',
              granted_by: 'u-any',
            })
            .execute()
        )
      ).rejects.toSatisfy((err) => getPgErrorCode(err) === '23514');

      // CHECK constraint: depth > 20 rejected (`23514`).
      await expect(
        withTenantTransaction(singleConnHandle.db, tenantB, (tx) =>
          tx
            .insertInto('folders')
            .values({
              id: 'folder-too-deep',
              tenant_id: tenantB,
              parent_id: null,
              name: 'TooDeep',
              depth: 21,
              created_by: 'system',
            })
            .execute()
        )
      ).rejects.toSatisfy((err) => getPgErrorCode(err) === '23514');
    });

    it('AC-09: guarantees 100% set & count equivalence between single-item Closure ACL and paginated list/search/COUNT queries', async () => {
      const tenantId = `tenant-eq-${crypto.randomUUID().slice(0, 8)}`;
      const otherTenant = `tenant-eq-other-${crypto.randomUUID().slice(0, 8)}`;

      const users: Record<string, OltpAuthUser> = {
        owner: {
          id: 'u-owner',
          tenantId,
          email: 'owner@eq.example.com',
          role: 'sys_admin',
          userType: 'member',
          status: 'active',
        },
        uploader: {
          id: 'u-uploader',
          tenantId,
          email: 'uploader@eq.example.com',
          role: 'member',
          userType: 'member',
          status: 'active',
        },
        viewerPlusUploader: {
          id: 'u-viewer-uploader',
          tenantId,
          email: 'vu@eq.example.com',
          role: 'member',
          userType: 'member',
          status: 'active',
        },
        pathFileOnly: {
          id: 'u-path-file',
          tenantId,
          email: 'pathfile@eq.example.com',
          role: 'member',
          userType: 'member',
          status: 'active',
        },
        suspendedOwner: {
          id: 'u-suspended',
          tenantId,
          email: 'suspended@eq.example.com',
          role: 'member',
          userType: 'member',
          status: 'suspended',
        },
        outsider: {
          id: 'u-outsider',
          tenantId,
          email: 'outsider@eq.example.com',
          role: 'member',
          userType: 'member',
          status: 'active',
        },
      };

      const folderSpecs = [
        { id: 'fld-root-alpha', parentId: null, name: 'AlphaRoot', cls: 'internal' as ClassificationLabel },
        { id: 'fld-root-beta', parentId: null, name: 'BetaRoot', cls: 'public' as ClassificationLabel },
        { id: 'fld-secret', parentId: 'fld-root-alpha', name: 'SecretChild', cls: 'confidential' as ClassificationLabel },
        { id: 'fld-grand', parentId: 'fld-secret', name: 'GrandShared', cls: 'confidential' as ClassificationLabel },
        { id: 'fld-upload', parentId: 'fld-root-alpha', name: 'UploadDrop', cls: 'internal' as ClassificationLabel },
        { id: 'fld-multi', parentId: 'fld-root-alpha', name: 'MultiRole', cls: 'internal' as ClassificationLabel },
        { id: 'fld-deleted', parentId: 'fld-root-alpha', name: 'DeletedDir', cls: 'internal' as ClassificationLabel, deletedAt: new Date() },
      ];

      const fileSpecs = [
        { id: 'file-alpha-1', folderId: 'fld-root-alpha', name: 'Alpha_Report.docx', cls: 'internal' as ClassificationLabel, state: 'active' as const },
        { id: 'file-secret-1', folderId: 'fld-secret', name: '機密仕様_100%_Draft.pdf', cls: 'confidential' as ClassificationLabel, state: 'active' as const },
        { id: 'file-grand-shared', folderId: 'fld-grand', name: 'BoardDeck_100%.pptx', cls: 'confidential' as ClassificationLabel, state: 'active' as const },
        { id: 'file-upload-1', folderId: 'fld-upload', name: 'drop-payload.txt', cls: 'internal' as ClassificationLabel, state: 'active' as const },
        { id: 'file-multi-1', folderId: 'fld-multi', name: 'multi-collab.txt', cls: 'internal' as ClassificationLabel, state: 'active' as const },
        { id: 'file-beta-1', folderId: 'fld-root-beta', name: 'public-note.txt', cls: 'public' as ClassificationLabel, state: 'active' as const },
        { id: 'file-orphan-1', folderId: null, name: 'OrphanDirect.txt', cls: 'confidential' as ClassificationLabel, state: 'active' as const },
        { id: 'file-pending-1', folderId: 'fld-root-alpha', name: 'PendingUpload.txt', cls: 'internal' as ClassificationLabel, state: 'pending' as const },
        { id: 'file-deleted-1', folderId: 'fld-root-alpha', name: 'SoftDeleted.txt', cls: 'internal' as ClassificationLabel, state: 'active' as const, deletedAt: new Date() },
      ];

      // Seed decoy tenant B to verify cross-tenant isolation during search/listing.
      await withTenantTransaction(appDbHandle.db, otherTenant, async (tx) => {
        await tx.insertInto('tenants').values({ id: otherTenant, name: 'Other', slug: otherTenant }).execute();
        await tx
          .insertInto('files')
          .values({
            id: 'decoy-file',
            tenant_id: otherTenant,
            folder_id: null,
            name: 'Alpha_Report_Decoy.docx',
            mime_type: 'text/plain',
            created_by: 'other',
            updated_by: 'other',
          })
          .execute();
      });

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'Eq Tenant', slug: tenantId }).execute();
        for (const u of Object.values(users)) {
          await tx
            .insertInto('users')
            .values({
              id: u.id,
              tenant_id: tenantId,
              email: u.email,
              display_name: u.id,
              role: u.role,
              user_type: u.userType,
              status: u.status,
            })
            .execute();
        }
        await tx.insertInto('groups').values({ id: 'grp-viewers', tenant_id: tenantId, name: 'Viewers' }).execute();
        await tx
          .insertInto('group_members')
          .values({ tenant_id: tenantId, group_id: 'grp-viewers', user_id: users.viewerPlusUploader.id })
          .execute();

        const createdIdsBySpec: Record<string, string> = {};
        for (const f of folderSpecs) {
          const depth =
            f.parentId === null
              ? 0
              : f.parentId === 'fld-root-alpha'
                ? 1
                : f.parentId === 'fld-secret'
                  ? 2
                  : 0;
          await tx
            .insertInto('folders')
            .values({
              id: f.id,
              tenant_id: tenantId,
              parent_id: f.parentId,
              name: f.name,
              depth,
              classification: f.cls,
              created_by: users.owner.id,
              deleted_at: f.deletedAt ?? null,
            })
            .execute();
          createdIdsBySpec[f.id] = f.id;
          await tx
            .insertInto('folder_closures')
            .values({ tenant_id: tenantId, ancestor_id: f.id, descendant_id: f.id, depth: 0 })
            .execute();
          if (f.parentId) {
            await tx
              .insertInto('folder_closures')
              .columns(['tenant_id', 'ancestor_id', 'descendant_id', 'depth'])
              .expression((eb) =>
                eb
                  .selectFrom('folder_closures as fc')
                  .select([
                    eb.val(tenantId).as('tenant_id'),
                    'fc.ancestor_id',
                    eb.val(f.id).as('descendant_id'),
                    sql<number>`fc.depth + 1`.as('depth'),
                  ])
                  .where('fc.tenant_id', '=', tenantId)
                  .where('fc.descendant_id', '=', f.parentId!)
              )
              .execute();
          }
        }

        for (const fl of fileSpecs) {
          await tx
            .insertInto('files')
            .values({
              id: fl.id,
              tenant_id: tenantId,
              folder_id: fl.folderId,
              name: fl.name,
              mime_type: 'text/plain',
              size_bytes: '128',
              upload_state: fl.state,
              classification: fl.cls,
              created_by: users.owner.id,
              updated_by: users.owner.id,
              deleted_at: fl.deletedAt ?? null,
            })
            .execute();
        }

        const grants: Array<{
          id: string;
          targetType: 'folder' | 'file';
          targetId: string;
          granteeType: 'user' | 'group';
          granteeId: string;
          role: ResourceRole;
        }> = [
          { id: 'p-1', targetType: 'folder', targetId: 'fld-root-alpha', granteeType: 'user', granteeId: users.owner.id, role: 'owner' },
          { id: 'p-2', targetType: 'folder', targetId: 'fld-root-alpha', granteeType: 'user', granteeId: users.suspendedOwner.id, role: 'owner' },
          { id: 'p-3', targetType: 'folder', targetId: 'fld-upload', granteeType: 'user', granteeId: users.uploader.id, role: 'uploader' },
          { id: 'p-4', targetType: 'folder', targetId: 'fld-multi', granteeType: 'group', granteeId: 'grp-viewers', role: 'viewer' },
          { id: 'p-5', targetType: 'folder', targetId: 'fld-multi', granteeType: 'user', granteeId: users.viewerPlusUploader.id, role: 'uploader' },
          { id: 'p-6', targetType: 'file', targetId: 'file-grand-shared', granteeType: 'user', granteeId: users.pathFileOnly.id, role: 'previewer' },
          { id: 'p-7', targetType: 'file', targetId: 'file-orphan-1', granteeType: 'user', granteeId: users.pathFileOnly.id, role: 'viewer' },
        ];
        for (const g of grants) {
          await tx
            .insertInto('permissions')
            .values({
              id: g.id,
              tenant_id: tenantId,
              target_type: g.targetType,
              target_id: g.targetId,
              grantee_type: g.granteeType,
              grantee_id: g.granteeId,
              role: g.role,
              granted_by: users.owner.id,
            })
            .execute();
        }
      });

      // Verify exhaustive single-item vs list/search/COUNT/LIMIT equivalence for EVERY user.
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        for (const user of Object.values(users)) {
          // 1. Files equivalence across paginated Keyset reads (limit = 2).
          const expectedFileIds = new Set<string>();
          for (const fl of fileSpecs) {
            const access = await resolveTargetAccess(tx, user, 'file', fl.id);
            if (
              access &&
              access.deletedAt === null &&
              access.uploadState === 'active' &&
              can(access.capabilities, 'item.preview')
            ) {
              expectedFileIds.add(fl.id);
            }
          }

          const listedFileIds: string[] = [];
          let fileCursor: string | null = null;
          let expectedTotalFiles = -1;
          do {
            const page: {
              items: Array<{ id: string }>;
              totalCount: number;
              nextCursor: string | null;
            } = await listAndSearchAuthorizedFiles(tx, user, {
              limit: 2,
              cursor: decodeKeysetCursor(fileCursor),
            });
            if (expectedTotalFiles === -1) expectedTotalFiles = page.totalCount;
            expect(page.totalCount).toBe(expectedTotalFiles);
            for (const item of page.items) listedFileIds.push(item.id);
            fileCursor = page.nextCursor;
          } while (fileCursor !== null);

          expect(new Set(listedFileIds), `File set mismatch for ${user.id}`).toEqual(expectedFileIds);
          expect(listedFileIds.length).toBe(expectedTotalFiles);

          // Also check classification + LIKE-escaped query filter equivalence (`100%`).
          const expectedPercentFiles = new Set<string>();
          for (const fl of fileSpecs) {
            if (!fl.name.includes('100%') || fl.cls !== 'confidential') continue;
            const access = await resolveTargetAccess(tx, user, 'file', fl.id);
            if (
              access &&
              access.deletedAt === null &&
              access.uploadState === 'active' &&
              can(access.capabilities, 'item.preview')
            ) {
              expectedPercentFiles.add(fl.id);
            }
          }
          const filteredSearch = await listAndSearchAuthorizedFiles(tx, user, {
            classification: 'confidential',
            query: '100%',
            limit: 50,
          });
          expect(new Set(filteredSearch.items.map((i) => i.id))).toEqual(expectedPercentFiles);
          expect(filteredSearch.totalCount).toBe(expectedPercentFiles.size);

          // 2. Folders equivalence (including `full` vs `path` traversal mode & capabilities).
          const expectedFolders = new Map<string, { mode: 'full' | 'path'; role: ResourceRole | null }>();
          for (const f of folderSpecs) {
            const access = await resolveTargetAccess(tx, user, 'folder', f.id);
            if (access && access.deletedAt === null && access.accessMode !== null) {
              expectedFolders.set(f.id, { mode: access.accessMode, role: access.effectiveRole });
            }
          }

          const listedFolders = new Map<string, { mode: 'full' | 'path'; role: ResourceRole | null }>();
          let folderCursor: string | null = null;
          let expectedTotalFolders = -1;
          do {
            const page: {
              items: Array<{
                id: string;
                accessMode: 'full' | 'path';
                effectiveRole: ResourceRole | null;
              }>;
              totalCount: number;
              nextCursor: string | null;
            } = await listAuthorizedFolders(tx, user, {
              limit: 2,
              cursor: decodeKeysetCursor(folderCursor),
            });
            if (expectedTotalFolders === -1) expectedTotalFolders = page.totalCount;
            expect(page.totalCount).toBe(expectedTotalFolders);
            for (const item of page.items) {
              listedFolders.set(item.id, { mode: item.accessMode, role: item.effectiveRole });
            }
            folderCursor = page.nextCursor;
          } while (folderCursor !== null);

          expect(listedFolders, `Folder set mismatch for ${user.id}`).toEqual(expectedFolders);
          expect(listedFolders.size).toBe(expectedTotalFolders);
        }

        // Spot-check specific orthogonal invariants:
        const uploaderAccess = await resolveTargetAccess(tx, users.uploader, 'file', 'file-upload-1');
        expect(can(uploaderAccess?.capabilities, 'item.preview')).toBe(false);
        expect(can(uploaderAccess?.capabilities, 'item.upload_new')).toBe(true);

        const vuAccess = await resolveTargetAccess(tx, users.viewerPlusUploader, 'file', 'file-multi-1');
        expect(vuAccess?.effectiveRole).toBe('viewer_uploader');
        expect(can(vuAccess?.capabilities, 'item.preview')).toBe(true);
        expect(can(vuAccess?.capabilities, 'item.upload_new')).toBe(true);

        const pathAccess = await resolveTargetAccess(tx, users.pathFileOnly, 'folder', 'fld-root-alpha');
        expect(pathAccess?.accessMode).toBe('path');
        expect(pathAccess?.capabilities).toEqual(['folder.traverse']);
      });
    });

    it('AC-22 / AC-20: commits folder + closure + audit + outbox + pg-boss atomically, rolls back on fault, handles idempotency, and races cleanly', async () => {
      const tenantId = `tenant-atom-${crypto.randomUUID().slice(0, 8)}`;
      const adminUserId = 'u-atom-admin';
      const memberUserId = 'u-atom-member';

      const boss = new PgBoss({
        connectionString: appUrl,
        migrate: false,
        createSchema: false,
        supervise: false,
      });
      await boss.start();

      try {
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          await tx.insertInto('tenants').values({ id: tenantId, name: 'Atom Tenant', slug: tenantId }).execute();
          await tx
            .insertInto('users')
            .values([
              { id: adminUserId, tenant_id: tenantId, email: 'admin@atom.test', display_name: 'Admin', role: 'sys_admin' },
              { id: memberUserId, tenant_id: tenantId, email: 'member@atom.test', display_name: 'Member', role: 'member' },
            ])
            .execute();
        });

        // 1. Fault injection before commit rolls back EVERYTHING (including pgboss.job).
        await expect(
          withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
            createFolder(
              tx,
              {
                tenantId,
                actorId: adminUserId,
                parentId: null,
                name: 'ShouldRollback',
                beforeCommitHook: async () => {
                  throw new Error('simulated crash before commit');
                },
              },
              boss
            )
          )
        ).rejects.toThrow('simulated crash before commit');

        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          const folders = await tx.selectFrom('folders').select('id').execute();
          const audits = await tx.selectFrom('audit_logs').select('id').execute();
          const outbox = await tx.selectFrom('outbox_events').select('id').execute();
          expect(folders).toHaveLength(0);
          expect(audits).toHaveLength(0);
          expect(outbox).toHaveLength(0);
        });
        const jobsAfterRollback = await adminPool.query<{ cnt: string }>(
          `SELECT COUNT(*)::text AS cnt FROM pgboss.job WHERE name = $1 AND data->>'tenantId' = $2`,
          [OLTP_OUTBOX_QUEUE, tenantId]
        );
        expect(jobsAfterRollback.rows[0]?.cnt).toBe('0');

        // 2. Successful atomic create + idempotent replay + conflict detection.
        const rootCreated = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          createFolder(
            tx,
            {
              tenantId,
              actorId: adminUserId,
              parentId: null,
              name: 'SourceRoot',
              classification: 'internal',
              idempotencyKey: 'idem-create-src',
            },
            boss
          )
        );
        expect(rootCreated.replayed).toBeUndefined();

        const replayed = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          createFolder(
            tx,
            {
              tenantId,
              actorId: adminUserId,
              parentId: null,
              name: 'SourceRoot',
              classification: 'internal',
              idempotencyKey: 'idem-create-src',
            },
            boss
          )
        );
        expect(replayed.replayed).toBe(true);
        expect(replayed.folderId).toBe(rootCreated.folderId);

        await expect(
          withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
            createFolder(tx, {
              tenantId,
              actorId: adminUserId,
              parentId: null,
              name: 'DifferentName',
              idempotencyKey: 'idem-create-src',
            })
          )
        ).rejects.toSatisfy(
          (err) => err instanceof OltpDomainError && err.code === 'IDEMPOTENCY_CONFLICT'
        );

        // 3. Create ConfidentialRoot, TargetB, and child under SourceRoot, then race 2 concurrent moves.
        const confRoot = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          createFolder(tx, {
            tenantId,
            actorId: adminUserId,
            parentId: null,
            name: 'ConfidentialDest',
            classification: 'confidential',
          })
        );
        const targetB = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          createFolder(tx, {
            tenantId,
            actorId: adminUserId,
            parentId: null,
            name: 'InternalDest',
            classification: 'internal',
          })
        );
        const child = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          createFolder(tx, {
            tenantId,
            actorId: adminUserId,
            parentId: rootCreated.folderId,
            name: 'MovingChild',
          })
        );

        const raceResults = await Promise.allSettled([
          withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
            moveFolderSubtree(tx, {
              tenantId,
              actorId: adminUserId,
              folderId: child.folderId,
              targetParentId: confRoot.folderId,
              expectedVersion: 1,
            })
          ),
          withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
            moveFolderSubtree(tx, {
              tenantId,
              actorId: adminUserId,
              folderId: child.folderId,
              targetParentId: targetB.folderId,
              expectedVersion: 1,
            })
          ),
        ]);

        const fulfilled = raceResults.filter((r) => r.status === 'fulfilled');
        const rejected = raceResults.filter((r) => r.status === 'rejected');
        expect(fulfilled).toHaveLength(1);
        expect(rejected).toHaveLength(1);
        expect(rejected[0].reason).toSatisfy(
          (err) => err instanceof OltpDomainError && err.code === 'VERSION_CONFLICT'
        );

        // 4. HTTP boundary refusal records an independent audit_logs (`status='blocked'`) row (`AC-22`).
        const app = createOltpApp({ db: appDbHandle.db, boss, allowTestHeaderAuth: true });
        const unauthRes = await app.fetch(new Request('http://127.0.0.1/v1/oltp/folders'));
        expect(unauthRes.status).toBe(401);

        const deniedRes = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/folders', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-Oltp-Tenant-Id': tenantId,
              'X-Oltp-User-Id': memberUserId,
            },
            body: JSON.stringify({ parentId: confRoot.folderId, name: 'DeniedChild' }),
          })
        );
        expect(deniedRes.status).toBe(403);

        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          const blocked = await tx
            .selectFrom('audit_logs')
            .selectAll()
            .where('tenant_id', '=', tenantId)
            .where('status', '=', 'blocked')
            .execute();
          expect(blocked).toHaveLength(1);
          expect(blocked[0]?.action).toBe('folder.create.denied');
        });
      } finally {
        await boss.stop({ graceful: true, timeout: 5_000 });
      }
    });

    it('AC-24: verifies pg-boss stop/restart durability, lease expiry recovery, stale worker fencing, DLQ redrive, and sink independence', async (ctx) => {
      const tenantId = `tenant-worker-${crypto.randomUUID().slice(0, 8)}`;

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'Worker Tenant', slug: tenantId }).execute();
      });

      // 1. Worker stop -> transactional enqueue -> restart -> delivery via real pg-boss.
      const bossProducerDb = createCancellablePgBossDb(appUrl);
      const appProducerDb = createCancellableOltpTestDb(appUrl);
      const bossProducer = new PgBoss({
        db: bossProducerDb,
        migrate: false,
        createSchema: false,
        supervise: false,
      });
      const cleanupProducer = registerBossCleanup(ctx, bossProducer, {
        bossDb: bossProducerDb,
        appDb: appProducerDb,
      });
      const firstOpId = crypto.randomUUID();
      let firstEventId = '';
      try {
        await bossProducer.start();
        ctx.signal.throwIfAborted();
        await withTenantTransaction(appProducerDb.db, tenantId, async (tx) => {
          const res = await enqueueOutboxEvent(
            tx,
            {
              tenantId,
              operationId: firstOpId,
              eventType: 'folder.created',
              sink: 'retraced',
              payload: { test: 'restart-durability' },
            },
            bossProducer
          );
          firstEventId = res.outboxEventId;
        });
      } finally {
        await cleanupProducer();
      }

      const deliveredIds: string[] = [];
      const bossConsumerDb = createCancellablePgBossDb(appUrl);
      const appConsumerDb = createCancellableOltpTestDb(appUrl);
      const bossConsumer = new PgBoss({
        db: bossConsumerDb,
        migrate: false,
        createSchema: false,
        supervise: false,
      });
      const worker = new OutboxWorker({
        db: appConsumerDb.db,
        boss: bossConsumer,
        pollingIntervalSeconds: 0.5,
        sinks: {
          retraced: async (ev) => {
            deliveredIds.push(ev.id);
          },
        },
      });
      const cleanupConsumer = registerBossCleanup(ctx, bossConsumer, {
        worker,
        bossDb: bossConsumerDb,
        appDb: appConsumerDb,
      });
      try {
        await bossConsumer.start();
        ctx.signal.throwIfAborted();
        await worker.start();

        // Wait up to 8s for both sink invocation and DB commit (`status = 'delivered'`).
        let finalStatus: string | undefined;
        for (let i = 0; i <= 40; i += 1) {
          if (ctx.signal.aborted) {
            break;
          }
          if (i > 0) {
            await sleep(200, ctx.signal);
            if (ctx.signal.aborted) {
              break;
            }
          }
          if (!deliveredIds.includes(firstEventId)) {
            continue;
          }
          const row = await withTenantTransaction(appConsumerDb.db, tenantId, async (tx) => {
            await sql`SET LOCAL statement_timeout = '3000'`.execute(tx);
            return tx
              .selectFrom('outbox_events')
              .select('status')
              .where('id', '=', firstEventId)
              .executeTakeFirst();
          });
          finalStatus = row?.status;
          if (finalStatus === 'delivered') {
            break;
          }
        }
        expect(deliveredIds).toContain(firstEventId);
        expect(finalStatus).toBe('delivered');
      } finally {
        await cleanupConsumer();
      }

      // 2. Lease expiry + stale worker fencing (`lease_token`).
      const leaseOpId = crypto.randomUUID();
      let leaseEventId = '';
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const res = await enqueueOutboxEvent(tx, {
          tenantId,
          operationId: leaseOpId,
          eventType: 'perm.changed',
          sink: 'retraced',
          payload: { test: 'lease-fencing' },
        });
        leaseEventId = res.outboxEventId;
      });

      const workerAClaim = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        claimOutboxEvent(tx, { tenantId, eventId: leaseEventId, leaseMs: 120 })
      );
      expect(workerAClaim).not.toBeNull();
      expect(workerAClaim?.event.attempts).toBe(1);

      await sleep(200);

      const workerBClaim = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        claimOutboxEvent(tx, { tenantId, eventId: leaseEventId, leaseMs: 5_000 })
      );
      expect(workerBClaim).not.toBeNull();
      expect(workerBClaim?.event.attempts).toBe(2);
      expect(workerBClaim?.leaseToken).not.toBe(workerAClaim?.leaseToken);

      // Stale Worker A completion MUST be rejected cleanly!
      const staleComplete = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        completeOutboxEvent(tx, {
          tenantId,
          eventId: leaseEventId,
          leaseToken: workerAClaim!.leaseToken,
        })
      );
      expect(staleComplete).toBe(false);

      // Active Worker B completion succeeds.
      const freshComplete = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        completeOutboxEvent(tx, {
          tenantId,
          eventId: leaseEventId,
          leaseToken: workerBClaim!.leaseToken,
        })
      );
      expect(freshComplete).toBe(true);

      // 3. DLQ exhaustion (`dead_letter`), explicit redrive + audit, and multi-sink independence.
      const sharedOpId = crypto.randomUUID();
      let retracedSinkId = '';
      let webhookSinkId = '';
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const r1 = await enqueueOutboxEvent(tx, {
          tenantId,
          operationId: sharedOpId,
          eventType: 'file.shared',
          sink: 'retraced',
          payload: { sink: 'retraced' },
          maxAttempts: 2,
        });
        const r2 = await enqueueOutboxEvent(tx, {
          tenantId,
          operationId: sharedOpId,
          eventType: 'file.shared',
          sink: 'webhook',
          payload: { sink: 'webhook' },
          maxAttempts: 2,
        });
        retracedSinkId = r1.outboxEventId;
        webhookSinkId = r2.outboxEventId;
      });

      // Deliver `retraced` while `webhook` fails twice -> `webhook` moves to DLQ independently.
      const cRetraced = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        claimOutboxEvent(tx, { tenantId, eventId: retracedSinkId, leaseMs: 5_000 })
      );
      await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        completeOutboxEvent(tx, {
          tenantId,
          eventId: retracedSinkId,
          leaseToken: cRetraced!.leaseToken,
        })
      );

      for (let attempt = 1; attempt <= 2; attempt += 1) {
        const cWeb = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          claimOutboxEvent(tx, { tenantId, eventId: webhookSinkId, leaseMs: 5_000 })
        );
        const failRes = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          failOutboxEvent(tx, {
            tenantId,
            eventId: webhookSinkId,
            leaseToken: cWeb!.leaseToken,
            errorMessage: `downstream HTTP 503 attempt ${attempt}`,
            retryBackoffMs: 0,
          })
        );
        expect(failRes.applied).toBe(true);
        expect(failRes.deadLettered).toBe(attempt === 2);
      }

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const retracedRow = await tx
          .selectFrom('outbox_events')
          .select('status')
          .where('id', '=', retracedSinkId)
          .executeTakeFirst();
        const webhookRow = await tx
          .selectFrom('outbox_events')
          .select(['status', 'last_error'])
          .where('id', '=', webhookSinkId)
          .executeTakeFirst();
        expect(retracedRow?.status).toBe('delivered');
        expect(webhookRow?.status).toBe('dead_letter');
        expect(webhookRow?.last_error).toContain('HTTP 503 attempt 2');

        const redriven = await redriveDeadLetterEvent(tx, {
          tenantId,
          eventId: webhookSinkId,
          actorId: 'sec-admin-1',
        });
        expect(redriven).toBe(true);

        const afterRedrive = await tx
          .selectFrom('outbox_events')
          .select(['status', 'attempts'])
          .where('id', '=', webhookSinkId)
          .executeTakeFirst();
        expect(afterRedrive).toEqual({ status: 'pending', attempts: 0 });

        const redriveAudit = await tx
          .selectFrom('audit_logs')
          .select(['action', 'actor_id', 'target_id', 'status'])
          .where('tenant_id', '=', tenantId)
          .where('action', '=', 'outbox.redrive')
          .where('target_id', '=', webhookSinkId)
          .execute();
        expect(redriveAudit).toHaveLength(1);
        expect(redriveAudit[0]).toMatchObject({
          action: 'outbox.redrive',
          actor_id: 'sec-admin-1',
          target_id: webhookSinkId,
          status: 'allowed',
        });
      });
    });

    it('PR #12 Codex regressions: grants root owner to creator, serializes move+descendant create & concurrent idempotency, guards root promotion, and retries unregistered sinks', async () => {
      const tenantId = `tenant-codex-${crypto.randomUUID().slice(0, 8)}`;
      const adminA = 'u-codex-admin-a';
      const adminEditorOnly = 'u-codex-admin-editor';
      const memberEditor = 'u-codex-member-editor';

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'Codex Tenant', slug: tenantId }).execute();
        await tx
          .insertInto('users')
          .values([
            { id: adminA, tenant_id: tenantId, email: 'admin-a@codex.test', display_name: 'Admin A', role: 'sys_admin' },
            { id: adminEditorOnly, tenant_id: tenantId, email: 'admin-ed@codex.test', display_name: 'Admin Editor', role: 'sys_admin' },
            { id: memberEditor, tenant_id: tenantId, email: 'member-ed@codex.test', display_name: 'Member Editor', role: 'member' },
          ])
          .execute();
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });

      // 1. Finding 4954947727: Creating root folder grants direct owner permission to creator.
      const createRootRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Oltp-Tenant-Id': tenantId,
            'X-Oltp-User-Id': adminA,
          },
          body: JSON.stringify({ parentId: null, name: 'CreatorOwnedRoot' }),
        })
      );
      expect(createRootRes.status).toBe(201);
      const rootBody = (await createRootRes.json()) as { folderId: string };

      const listVisibleRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders?parentId=null', {
          headers: { 'X-Oltp-Tenant-Id': tenantId, 'X-Oltp-User-Id': adminA },
        })
      );
      expect(listVisibleRes.status).toBe(200);
      const visibleJson = (await listVisibleRes.json()) as {
        items: Array<{ id: string; effectiveRole: string | null }>;
      };
      expect(visibleJson.items).toEqual(
        expect.arrayContaining([expect.objectContaining({ id: rootBody.folderId, effectiveRole: 'owner' })])
      );

      // Creator can immediately create a child folder beneath the newly created root.
      const createChildRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Oltp-Tenant-Id': tenantId,
            'X-Oltp-User-Id': adminA,
          },
          body: JSON.stringify({ parentId: rootBody.folderId, name: 'ChildUnderNewRoot' }),
        })
      );
      expect(createChildRes.status).toBe(201);

      // 2. Finding 4954947770: Concurrent overlapping retries with same idempotencyKey reconcile cleanly.
      const concurrentIdemKey = 'idem-concurrent-retry';
      const [idemA, idemB] = await Promise.all([
        withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          createFolder(tx, {
            tenantId,
            actorId: adminA,
            parentId: rootBody.folderId,
            name: 'ConcurrentIdemFolder',
            idempotencyKey: concurrentIdemKey,
          })
        ),
        withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          createFolder(tx, {
            tenantId,
            actorId: adminA,
            parentId: rootBody.folderId,
            name: 'ConcurrentIdemFolder',
            idempotencyKey: concurrentIdemKey,
          })
        ),
      ]);
      expect(idemA.folderId).toBe(idemB.folderId);
      expect(Boolean(idemA.replayed) || Boolean(idemB.replayed)).toBe(true);

      // 3. Finding 4954947736: Serialize same-depth move with concurrent descendant folder creation.
      const parentOne = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, { tenantId, actorId: adminA, parentId: null, name: 'ParentOne' })
      );
      const parentTwo = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, { tenantId, actorId: adminA, parentId: null, name: 'ParentTwo' })
      );
      const movingBranch = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: adminA,
          parentId: parentOne.folderId,
          name: 'MovingBranch',
        })
      );

      const [, grandchild] = await Promise.all([
        withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          moveFolderSubtree(tx, {
            tenantId,
            actorId: adminA,
            folderId: movingBranch.folderId,
            targetParentId: parentTwo.folderId,
          })
        ),
        withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          createFolder(tx, {
            tenantId,
            actorId: adminA,
            parentId: movingBranch.folderId,
            name: 'RaceGrandchild',
          })
        ),
      ]);

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const closures = await tx
          .selectFrom('folder_closures')
          .select(['ancestor_id', 'depth'])
          .where('tenant_id', '=', tenantId)
          .where('descendant_id', '=', grandchild.folderId)
          .orderBy('depth', 'asc')
          .execute();
        expect(closures).toEqual([
          { ancestor_id: grandchild.folderId, depth: 0 },
          { ancestor_id: movingBranch.folderId, depth: 1 },
          { ancestor_id: parentTwo.folderId, depth: 2 },
        ]);

        const createAudit = await tx
          .selectFrom('audit_logs')
          .select(['action', 'actor_id', 'target_id', 'status'])
          .where('tenant_id', '=', tenantId)
          .where('action', '=', 'folder.create')
          .where('target_id', '=', grandchild.folderId)
          .execute();
        expect(createAudit).toHaveLength(1);
        expect(createAudit[0]).toMatchObject({
          action: 'folder.create',
          actor_id: adminA,
          target_id: grandchild.folderId,
          status: 'allowed',
        });

        const moveAudit = await tx
          .selectFrom('audit_logs')
          .select(['action', 'actor_id', 'target_id', 'status'])
          .where('tenant_id', '=', tenantId)
          .where('action', '=', 'folder.move')
          .where('target_id', '=', movingBranch.folderId)
          .execute();
        expect(moveAudit).toHaveLength(1);
        expect(moveAudit[0]).toMatchObject({
          action: 'folder.move',
          actor_id: adminA,
          target_id: movingBranch.folderId,
          status: 'allowed',
        });
      });

      // 4. Finding 4954947759: Root promotion via POST /v1/oltp/folders/:id/move requires admin + owner.
      const nestedFolder = await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const created = await createFolder(tx, {
          tenantId,
          actorId: adminA,
          parentId: parentTwo.folderId,
          name: 'PromotableFolder',
        });
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: created.folderId,
              grantee_type: 'user',
              grantee_id: memberEditor,
              role: 'editor',
              granted_by: adminA,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: created.folderId,
              grantee_type: 'user',
              grantee_id: adminEditorOnly,
              role: 'editor',
              granted_by: adminA,
            },
          ])
          .execute();
        return created;
      });

      const memberPromoteRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${nestedFolder.folderId}/move`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Oltp-Tenant-Id': tenantId,
            'X-Oltp-User-Id': memberEditor,
          },
          body: JSON.stringify({ targetParentId: null, expectedVersion: 1 }),
        })
      );
      expect(memberPromoteRes.status).toBe(403);

      const adminEditorPromoteRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${nestedFolder.folderId}/move`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Oltp-Tenant-Id': tenantId,
            'X-Oltp-User-Id': adminEditorOnly,
          },
          body: JSON.stringify({ targetParentId: null, expectedVersion: 1 }),
        })
      );
      expect(adminEditorPromoteRes.status).toBe(403);

      const ownerAdminPromoteRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${nestedFolder.folderId}/move`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Oltp-Tenant-Id': tenantId,
            'X-Oltp-User-Id': adminA,
          },
          body: JSON.stringify({ targetParentId: null, expectedVersion: 1 }),
        })
      );
      expect(ownerAdminPromoteRes.status).toBe(200);

      const moveRootDeniedAudits = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'actor_id', 'target_id', 'status'])
          .where('tenant_id', '=', tenantId)
          .where('action', '=', 'folder.move_root.denied')
          .where('target_id', '=', nestedFolder.folderId)
          .execute()
      );
      expect(moveRootDeniedAudits.length).toBeGreaterThanOrEqual(2);
      expect(moveRootDeniedAudits.every((r) => r.status === 'blocked')).toBe(true);
      expect(((await ownerAdminPromoteRes.json()) as { parentId: string | null; depth: number })).toMatchObject({
        parentId: null,
        depth: 0,
      });

      // 5. Finding 4954947744: Unregistered sink handler throws for pg-boss retry until dead_letter threshold.
      const bossStub = new PgBoss({
        connectionString: appUrl,
        migrate: false,
        createSchema: false,
        supervise: false,
      });
      await bossStub.start();
      try {
        const missingSinkOp = crypto.randomUUID();
        let missingEventId = '';
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          const enq = await enqueueOutboxEvent(tx, {
            tenantId,
            operationId: missingSinkOp,
            eventType: 'custom.event',
            sink: 'unregistered_sink',
            payload: {},
            maxAttempts: 2,
          });
          missingEventId = enq.outboxEventId;
        });

        const relayWorker = new OutboxWorker({
          db: appDbHandle.db,
          boss: bossStub,
          retryBackoffMs: 0,
          sinks: {},
        });

        // First attempt schedules durable retry dispatch cleanly inside tx -> returns 'retried'.
        await expect(
          relayWorker.processSingleDispatch({ tenantId, outboxEventId: missingEventId })
        ).resolves.toBe('retried');

        // Second attempt exhausts maxAttempts=2 -> moves cleanly to dead_letter.
        const secondAttempt = await relayWorker.processSingleDispatch({
          tenantId,
          outboxEventId: missingEventId,
        });
        expect(secondAttempt).toBe('dead_letter');
      } finally {
        await bossStub.stop({ graceful: true, timeout: 5_000 });
      }
    });

    it('PR #12 Codex round-2 regressions: runs supervision under files_app, honors 5-attempt outbox budget, revalidates move authz under lock, and paginates Unicode DB keys cleanly', async (ctx) => {
      const tenantId = `tenant-codex2-${crypto.randomUUID().slice(0, 8)}`;
      const adminId = 'u-c2-admin';
      const memberId = 'u-c2-member';

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'Codex2 Tenant', slug: tenantId }).execute();
        await tx
          .insertInto('users')
          .values([
            { id: adminId, tenant_id: tenantId, email: 'admin@c2.test', display_name: 'Admin', role: 'sys_admin' },
            { id: memberId, tenant_id: tenantId, email: 'member@c2.test', display_name: 'Member', role: 'member' },
          ])
          .execute();
      });

      // 1. Findings 4955032629 & 4955032636 & 4955032620:
      //    Start PgBoss with supervise=true as non-superuser files_app, confirm runOltpMigrations
      //    provisioned OLTP_OUTBOX_QUEUE, and drive a 5-attempt failing sink to dead_letter.
      const supervisedBossDb = createCancellablePgBossDb(appUrl);
      const supervisedAppDb = createCancellableOltpTestDb(appUrl);
      const supervisedBoss = new PgBoss({
        db: supervisedBossDb,
        migrate: false,
        createSchema: false,
        supervise: true,
      });
      const handledAttemptsByEventId = new Map<string, number>();
      const flakyFiveTenantEventIds: string[] = [];
      const supervisedWorker = new OutboxWorker({
        db: supervisedAppDb.db,
        boss: supervisedBoss,
        retryBackoffMs: 0,
        pollingIntervalSeconds: 0.5,
        sinks: {
          flaky_five: async (ev) => {
            if (ev.tenant_id === tenantId) {
              flakyFiveTenantEventIds.push(ev.id);
            }
            const attempt = (handledAttemptsByEventId.get(ev.id) ?? 0) + 1;
            handledAttemptsByEventId.set(ev.id, attempt);
            throw new Error(`boom attempt ${attempt}`);
          },
        },
      });
      const cleanupSupervised = registerBossCleanup(ctx, supervisedBoss, {
        worker: supervisedWorker,
        bossDb: supervisedBossDb,
        appDb: supervisedAppDb,
      });
      let fiveAttemptEventId = '';
      try {
        await supervisedBoss.start();
        ctx.signal.throwIfAborted();
        const queueMeta = await supervisedBoss.getQueue(OLTP_OUTBOX_QUEUE);
        expect(queueMeta?.name).toBe(OLTP_OUTBOX_QUEUE);
        await supervisedWorker.start();

        await withTenantTransaction(supervisedAppDb.db, tenantId, async (tx) => {
          const enq = await enqueueOutboxEvent(
            tx,
            {
              tenantId,
              operationId: crypto.randomUUID(),
              eventType: 'audit.test',
              sink: 'flaky_five',
              payload: { k: 1 },
              maxAttempts: 5,
            },
            supervisedBoss
          );
          fiveAttemptEventId = enq.outboxEventId;
        });

        let finalStatus: string | undefined;
        let finalAttempts = 0;
        for (let i = 0; i < 60; i += 1) {
          if (ctx.signal.aborted) {
            break;
          }
          await sleep(150, ctx.signal);
          if (ctx.signal.aborted) {
            break;
          }
          const row = await withTenantTransaction(supervisedAppDb.db, tenantId, async (tx) => {
            await sql`SET LOCAL statement_timeout = '3000'`.execute(tx);
            return tx
              .selectFrom('outbox_events')
              .select(['status', 'attempts'])
              .where('id', '=', fiveAttemptEventId)
              .executeTakeFirst();
          });
          if (row?.status === 'dead_letter') {
            finalStatus = row.status;
            finalAttempts = row.attempts;
            break;
          }
        }
        expect(finalStatus).toBe('dead_letter');
        expect(finalAttempts).toBe(5);
      } finally {
        await cleanupSupervised();
      }
      expect(handledAttemptsByEventId.get(fiveAttemptEventId)).toBe(5);
      expect(flakyFiveTenantEventIds).toEqual(Array(5).fill(fiveAttemptEventId));

      // 2. Finding 4955032610: Concurrent move losing inherited editor grant fails 403 after hierarchy lock wakeup.
      const setupFolders = await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const grantedParent = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          parentId: null,
          name: 'GrantedParent',
        });
        const isolatedDest = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          parentId: null,
          name: 'IsolatedDest',
        });
        const memberDest = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          parentId: null,
          name: 'MemberDest',
        });
        const childToMove = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          parentId: grantedParent.folderId,
          name: 'ContestedChild',
        });
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: grantedParent.folderId,
              grantee_type: 'user',
              grantee_id: memberId,
              role: 'editor',
              granted_by: adminId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: memberDest.folderId,
              grantee_type: 'user',
              grantee_id: memberId,
              role: 'editor',
              granted_by: adminId,
            },
          ])
          .execute();
        return { grantedParent, isolatedDest, memberDest, childToMove };
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });
      let httpMovePromise: Promise<Response> | null = null;
      await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        moveFolderSubtree(tx, {
          tenantId,
          actorId: adminId,
          folderId: setupFolders.childToMove.folderId,
          targetParentId: setupFolders.isolatedDest.folderId,
          beforeCommitHook: async () => {
            // Fire concurrent HTTP move while admin holds the hierarchy lock.
            httpMovePromise = Promise.resolve(
              app.fetch(
                new Request(`http://127.0.0.1/v1/oltp/folders/${setupFolders.childToMove.folderId}/move`, {
                  method: 'POST',
                  headers: {
                    'Content-Type': 'application/json',
                    'X-Oltp-Tenant-Id': tenantId,
                    'X-Oltp-User-Id': memberId,
                  },
                  body: JSON.stringify({ targetParentId: setupFolders.memberDest.folderId }),
                })
              )
            );
            await sleep(120);
          },
        })
      );
      const concurrentHttpRes = await httpMovePromise!;
      expect(concurrentHttpRes.status).toBe(403);

      // Verify child stayed in IsolatedDest (not moved by revoked member).
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const row = await tx
          .selectFrom('folders')
          .select('parent_id')
          .where('id', '=', setupFolders.childToMove.folderId)
          .executeTakeFirst();
        expect(row?.parent_id).toBe(setupFolders.isolatedDest.folderId);
      });

      // 3. Finding 4955032645: Keyset pagination uses DB lower(name) sort keys across Unicode casing (`ΟΣ`, `Ωmega`, `αβγ`).
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const uniRoot = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          parentId: null,
          name: 'UnicodeRoot',
        });
        for (const name of ['ΟΣ', 'Ωmega', 'αβγ']) {
          const sub = await createFolder(tx, {
            tenantId,
            actorId: adminId,
            parentId: uniRoot.folderId,
            name,
          });
          await tx
            .insertInto('files')
            .values({
              id: `file-${sub.folderId}`,
              tenant_id: tenantId,
              folder_id: uniRoot.folderId,
              name: `${name}.txt`,
              mime_type: 'text/plain',
              size_bytes: '10',
              created_by: adminId,
              updated_by: adminId,
            })
            .execute();
        }

        const adminUser: OltpAuthUser = {
          id: adminId,
          tenantId,
          email: 'admin@c2.test',
          role: 'sys_admin',
          userType: 'member',
          status: 'active',
        };

        const seenFolders: string[] = [];
        let fCursor: string | null = null;
        for (let guard = 0; guard < 10; guard += 1) {
          const page: {
            items: Array<{ name: string }>;
            totalCount: number;
            nextCursor: string | null;
          } = await listAuthorizedFolders(tx, adminUser, {
            parentId: uniRoot.folderId,
            limit: 1,
            cursor: decodeKeysetCursor(fCursor),
          });
          seenFolders.push(...page.items.map((i) => i.name));
          fCursor = page.nextCursor;
          if (!fCursor) break;
        }
        expect(seenFolders).toHaveLength(3);
        expect(new Set(seenFolders)).toEqual(new Set(['ΟΣ', 'Ωmega', 'αβγ']));

        const seenFiles: string[] = [];
        let flCursor: string | null = null;
        for (let guard = 0; guard < 10; guard += 1) {
          const page: {
            items: Array<{ name: string }>;
            totalCount: number;
            nextCursor: string | null;
          } = await listAndSearchAuthorizedFiles(tx, adminUser, {
            folderId: uniRoot.folderId,
            limit: 1,
            cursor: decodeKeysetCursor(flCursor),
          });
          seenFiles.push(...page.items.map((i) => i.name));
          flCursor = page.nextCursor;
          if (!flCursor) break;
        }
        expect(seenFiles).toHaveLength(3);
        expect(new Set(seenFiles)).toEqual(new Set(['ΟΣ.txt', 'Ωmega.txt', 'αβγ.txt']));
      });
    });

    it('PR #12 Codex round-3 regressions: preserves owner on root promotion, rejects stale cursors after authz_epoch advance, enforces full classification floor, and runs migrations on max:1 pool', async () => {
      // 1. Finding 4955132815: runOltpMigrations must not deadlock on a bounded max:1 admin pool.
      const singleAdminPool = new Pool({
        connectionString: ADMIN_URL!,
        max: 1,
        connectionTimeoutMillis: 3_000,
      });
      try {
        const res = await runOltpMigrations(singleAdminPool, { installPgBoss: true });
        expect(res.appliedMigrations).toEqual([]);
      } finally {
        await singleAdminPool.end();
      }

      const tenantId = `tenant-codex3-${crypto.randomUUID().slice(0, 8)}`;
      const adminId = 'u-c3-admin';

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'Codex3 Tenant', slug: tenantId }).execute();
        await tx
          .insertInto('users')
          .values({
            id: adminId,
            tenant_id: tenantId,
            email: 'admin@c3.test',
            display_name: 'Admin C3',
            role: 'sys_admin',
          })
          .execute();
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });
      const headers = {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': adminId,
      };

      // 2. Finding 4955132784: Promoting an inherited-owned nested folder to workspace root preserves direct owner grant.
      const parentRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders', {
          method: 'POST',
          headers,
          body: JSON.stringify({ parentId: null, name: 'InternalParent', classification: 'internal' }),
        })
      );
      expect(parentRes.status).toBe(201);
      const internalParent = (await parentRes.json()) as { folderId: string; classification: string };
      expect(internalParent.classification).toBe('internal');

      // 3. Finding 4955132802: Child under internal inherits internal even when omitted or requested weaker (`public`).
      const childOmittedRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders', {
          method: 'POST',
          headers,
          body: JSON.stringify({ parentId: internalParent.folderId, name: 'InheritedChild' }),
        })
      );
      expect(childOmittedRes.status).toBe(201);
      const inheritedChild = (await childOmittedRes.json()) as { folderId: string; classification: string };
      expect(inheritedChild.classification).toBe('internal');

      const childWeakerRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders', {
          method: 'POST',
          headers,
          body: JSON.stringify({
            parentId: internalParent.folderId,
            name: 'PublicAttemptChild',
            classification: 'public',
          }),
        })
      );
      expect(childWeakerRes.status).toBe(201);
      const weakerChild = (await childWeakerRes.json()) as { folderId: string; classification: string };
      expect(weakerChild.classification).toBe('internal');

      // Move a public subtree (`PublicRoot` + child + file) under `InternalParent` -> escalates subtree to `internal`.
      const publicSubtree = await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const pubRoot = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          parentId: null,
          name: 'PublicRoot',
          classification: 'public',
        });
        const pubChild = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          parentId: pubRoot.folderId,
          name: 'PublicNested',
          classification: 'public',
        });
        await tx
          .insertInto('files')
          .values([
            {
              id: `file-pub-${pubChild.folderId}`,
              tenant_id: tenantId,
              folder_id: pubChild.folderId,
              name: 'PublicDoc1.txt',
              mime_type: 'text/plain',
              created_by: adminId,
              updated_by: adminId,
              classification: 'public',
            },
            {
              id: `file-pub2-${pubChild.folderId}`,
              tenant_id: tenantId,
              folder_id: pubChild.folderId,
              name: 'PublicDoc2.txt',
              mime_type: 'text/plain',
              created_by: adminId,
              updated_by: adminId,
              classification: 'public',
            },
          ])
          .execute();
        return { pubRoot, pubChild };
      });

      // Capture page-1 cursors BEFORE move (so we can test cursor staleness on 4955132796).
      const folderPage1Res = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders?limit=1', { headers })
      );
      expect(folderPage1Res.status).toBe(200);
      const folderPage1 = (await folderPage1Res.json()) as { nextCursor: string | null };
      expect(folderPage1.nextCursor).not.toBeNull();

      const filePage1Res = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/files/search?limit=1', { headers })
      );
      expect(filePage1Res.status).toBe(200);
      const filePage1 = (await filePage1Res.json()) as { nextCursor: string | null };
      expect(filePage1.nextCursor).not.toBeNull();

      // Move PublicRoot under InternalParent -> tests full internal floor escalation + authz_epoch bump.
      const moveUnderInternalRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${publicSubtree.pubRoot.folderId}/move`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ targetParentId: internalParent.folderId, expectedVersion: 1 }),
        })
      );
      expect(moveUnderInternalRes.status).toBe(200);
      expect(
        ((await moveUnderInternalRes.json()) as { classificationEscalated: boolean }).classificationEscalated
      ).toBe(true);

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const escalatedFolder = await tx
          .selectFrom('folders')
          .select('classification')
          .where('id', '=', publicSubtree.pubChild.folderId)
          .executeTakeFirst();
        const escalatedFiles = await tx
          .selectFrom('files')
          .select('classification')
          .where('folder_id', '=', publicSubtree.pubChild.folderId)
          .execute();
        expect(escalatedFolder?.classification).toBe('internal');
        expect(escalatedFiles.map((f) => f.classification)).toEqual(['internal', 'internal']);
      });

      // 4. Finding 4955132796: Stale cursors minted before move are rejected with 409 STALE_CURSOR.
      const staleFolderRes = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/folders?limit=1&cursor=${encodeURIComponent(folderPage1.nextCursor!)}`,
          { headers }
        )
      );
      expect(staleFolderRes.status).toBe(409);
      expect(((await staleFolderRes.json()) as { code?: string }).code).toBe('STALE_CURSOR');

      const staleFileRes = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/files/search?limit=1&cursor=${encodeURIComponent(filePage1.nextCursor!)}`,
          { headers }
        )
      );
      expect(staleFileRes.status).toBe(409);
      expect(((await staleFileRes.json()) as { code?: string }).code).toBe('STALE_CURSOR');

      // Now promote `inheritedChild` (which has NO direct permission row, only inherited owner from InternalParent)
      // to workspace root -> creator MUST retain owner access after promotion!
      const promoteRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${inheritedChild.folderId}/move`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ targetParentId: null, expectedVersion: 1 }),
        })
      );
      expect(promoteRes.status).toBe(200);

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const accessAfterPromote = await resolveTargetAccess(
          tx,
          { id: adminId, tenantId, status: 'active' },
          'folder',
          inheritedChild.folderId
        );
        expect(accessAfterPromote?.effectiveRole).toBe('owner');
        expect(accessAfterPromote?.accessMode).toBe('full');
      });

      const rootsAfterPromoteRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders?parentId=null', { headers })
      );
      expect(rootsAfterPromoteRes.status).toBe(200);
      const rootsJson = (await rootsAfterPromoteRes.json()) as {
        items: Array<{ id: string; effectiveRole: string | null }>;
      };
      expect(rootsJson.items).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ id: inheritedChild.folderId, effectiveRole: 'owner' }),
        ])
      );
    });

    it('PR #12 Codex round-4 regressions: replays actor-bound idempotent move after inherited capability loss and enforces lifecycle checks in authz/check', async () => {
      const tenantId = `tenant-codex4-${crypto.randomUUID().slice(0, 8)}`;
      const adminId = 'u-c4-admin';
      const moverId = 'u-c4-mover';
      const otherId = 'u-c4-other';

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'Codex4 Tenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: adminId,
              tenant_id: tenantId,
              email: 'admin@c4.test',
              display_name: 'Admin C4',
              role: 'sys_admin',
            },
            {
              id: moverId,
              tenant_id: tenantId,
              email: 'mover@c4.test',
              display_name: 'Mover C4',
              role: 'member',
            },
            {
              id: otherId,
              tenant_id: tenantId,
              email: 'other@c4.test',
              display_name: 'Other C4',
              role: 'member',
            },
          ])
          .execute();
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });
      const adminHeaders = {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': adminId,
      };
      const moverHeaders = {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': moverId,
      };
      const otherHeaders = {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': otherId,
      };

      const { srcRoot, dstRoot, movingChild, deletedFolderId, activeFileId, pendingFileId, failedFileId, deletedFileId } =
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          const src = await createFolder(tx, {
            tenantId,
            actorId: adminId,
            parentId: null,
            name: 'SourceRoot',
            classification: 'internal',
          });
          const dst = await createFolder(tx, {
            tenantId,
            actorId: adminId,
            parentId: null,
            name: 'UploadDest',
            classification: 'internal',
          });
          const child = await createFolder(tx, {
            tenantId,
            actorId: adminId,
            parentId: src.folderId,
            name: 'MovableChild',
          });
          const delFolder = await createFolder(tx, {
            tenantId,
            actorId: adminId,
            parentId: src.folderId,
            name: 'DeletedSubfolder',
          });
          await tx
            .updateTable('folders')
            .set({ deleted_at: new Date() })
            .where('tenant_id', '=', tenantId)
            .where('id', '=', delFolder.folderId)
            .execute();

          // Grant mover `editor` on SourceRoot (gives inherited `folder.move` + `trash.restore`)
          // and `uploader` on UploadDest (gives `folder.create`, NOT `folder.move`).
          await tx
            .insertInto('permissions')
            .values([
              {
                id: crypto.randomUUID(),
                tenant_id: tenantId,
                target_type: 'folder',
                target_id: src.folderId,
                grantee_type: 'user',
                grantee_id: moverId,
                role: 'editor',
                granted_by: adminId,
              },
              {
                id: crypto.randomUUID(),
                tenant_id: tenantId,
                target_type: 'folder',
                target_id: dst.folderId,
                grantee_type: 'user',
                grantee_id: moverId,
                role: 'uploader',
                granted_by: adminId,
              },
            ])
            .execute();

          const activeId = `file-active-${crypto.randomUUID().slice(0, 8)}`;
          const pendingId = `file-pending-${crypto.randomUUID().slice(0, 8)}`;
          const failedId = `file-failed-${crypto.randomUUID().slice(0, 8)}`;
          const deletedId = `file-deleted-${crypto.randomUUID().slice(0, 8)}`;

          await tx
            .insertInto('files')
            .values([
              {
                id: activeId,
                tenant_id: tenantId,
                folder_id: src.folderId,
                name: 'Active.pdf',
                mime_type: 'application/pdf',
                upload_state: 'active',
                deleted_at: null,
                created_by: adminId,
                updated_by: adminId,
                classification: 'internal',
              },
              {
                id: pendingId,
                tenant_id: tenantId,
                folder_id: src.folderId,
                name: 'Pending.pdf',
                mime_type: 'application/pdf',
                upload_state: 'pending',
                deleted_at: null,
                created_by: adminId,
                updated_by: adminId,
                classification: 'internal',
              },
              {
                id: failedId,
                tenant_id: tenantId,
                folder_id: src.folderId,
                name: 'Failed.pdf',
                mime_type: 'application/pdf',
                upload_state: 'failed',
                deleted_at: null,
                created_by: adminId,
                updated_by: adminId,
                classification: 'internal',
              },
              {
                id: deletedId,
                tenant_id: tenantId,
                folder_id: src.folderId,
                name: 'Deleted.pdf',
                mime_type: 'application/pdf',
                upload_state: 'active',
                deleted_at: new Date(),
                created_by: adminId,
                updated_by: adminId,
                classification: 'internal',
              },
            ])
            .execute();

          return {
            srcRoot: src,
            dstRoot: dst,
            movingChild: child,
            deletedFolderId: delFolder.folderId,
            activeFileId: activeId,
            pendingFileId: pendingId,
            failedFileId: failedId,
            deletedFileId: deletedId,
          };
        });

      // 1. Finding 4955202569: First move succeeds, detaching mover's inherited `editor` capability.
      const idemKey = `idem-move-${crypto.randomUUID()}`;
      const moveBody = JSON.stringify({ targetParentId: dstRoot.folderId, expectedVersion: 1 });
      const firstMoveRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${movingChild.folderId}/move`, {
          method: 'POST',
          headers: { ...moverHeaders, 'Idempotency-Key': idemKey },
          body: moveBody,
        })
      );
      expect(firstMoveRes.status).toBe(200);
      const firstMoveJson = (await firstMoveRes.json()) as {
        operationId: string;
        parentId: string | null;
        replayed?: boolean;
      };
      expect(firstMoveJson.parentId).toBe(dstRoot.folderId);
      expect(firstMoveJson.replayed).toBeUndefined();

      // Confirm mover now only inherits `uploader` on the moved child (cannot perform a *new* move).
      const postMoveCheckRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/authz/check', {
          method: 'POST',
          headers: moverHeaders,
          body: JSON.stringify({
            targetType: 'folder',
            targetId: movingChild.folderId,
            capability: 'folder.move',
          }),
        })
      );
      expect(postMoveCheckRes.status).toBe(200);
      expect(((await postMoveCheckRes.json()) as { allowed: boolean }).allowed).toBe(false);

      // Identical retry with same actor + same Idempotency-Key replays stored 200 result instead of 403!
      const replayMoveRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${movingChild.folderId}/move`, {
          method: 'POST',
          headers: { ...moverHeaders, 'Idempotency-Key': idemKey },
          body: moveBody,
        })
      );
      expect(replayMoveRes.status).toBe(200);
      const replayMoveJson = (await replayMoveRes.json()) as {
        operationId: string;
        parentId: string | null;
        replayed?: boolean;
      };
      expect(replayMoveJson.replayed).toBe(true);
      expect(replayMoveJson.operationId).toBe(firstMoveJson.operationId);
      expect(replayMoveJson.parentId).toBe(dstRoot.folderId);

      // Same actor reusing the key with different payload gets 409 IDEMPOTENCY_CONFLICT.
      const mismatchPayloadRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${movingChild.folderId}/move`, {
          method: 'POST',
          headers: { ...moverHeaders, 'Idempotency-Key': idemKey },
          body: JSON.stringify({ targetParentId: srcRoot.folderId, expectedVersion: 1 }),
        })
      );
      expect(mismatchPayloadRes.status).toBe(409);
      expect(((await mismatchPayloadRes.json()) as { code?: string }).code).toBe(
        'IDEMPOTENCY_CONFLICT'
      );

      // Different actor reusing the same Idempotency-Key receives 409 IDEMPOTENCY_CONFLICT (never another user's result).
      const otherActorReplayRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${movingChild.folderId}/move`, {
          method: 'POST',
          headers: { ...otherHeaders, 'Idempotency-Key': idemKey },
          body: moveBody,
        })
      );
      expect(otherActorReplayRes.status).toBe(409);
      expect(((await otherActorReplayRes.json()) as { code?: string }).code).toBe(
        'IDEMPOTENCY_CONFLICT'
      );

      // 2. Finding 4955202577: POST /v1/oltp/authz/check respects upload_state and deleted_at.
      const checkAuthz = async (
        hdrs: Record<string, string>,
        targetType: 'folder' | 'file',
        targetId: string,
        capability?: string
      ) => {
        const r = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/authz/check', {
            method: 'POST',
            headers: hdrs,
            body: JSON.stringify({ targetType, targetId, ...(capability ? { capability } : {}) }),
          })
        );
        expect(r.status).toBe(200);
        return (await r.json()) as {
          allowed: boolean;
          accessMode: string | null;
          capabilities: string[];
          deleted: boolean;
          uploadState?: string;
        };
      };

      const pendingPreview = await checkAuthz(adminHeaders, 'file', pendingFileId, 'item.preview');
      expect(pendingPreview).toMatchObject({
        allowed: false,
        accessMode: null,
        capabilities: [],
        deleted: false,
        uploadState: 'pending',
      });

      const failedDefault = await checkAuthz(adminHeaders, 'file', failedFileId);
      expect(failedDefault).toMatchObject({
        allowed: false,
        accessMode: null,
        capabilities: [],
        deleted: false,
        uploadState: 'failed',
      });

      const deletedPreview = await checkAuthz(adminHeaders, 'file', deletedFileId, 'item.preview');
      expect(deletedPreview.allowed).toBe(false);
      expect(deletedPreview.accessMode).toBeNull();
      expect(deletedPreview.deleted).toBe(true);
      expect(deletedPreview.uploadState).toBe('active');
      expect(deletedPreview.capabilities).not.toContain('item.preview');

      const deletedRestore = await checkAuthz(moverHeaders, 'file', deletedFileId, 'trash.restore');
      expect(deletedRestore.allowed).toBe(true);
      expect(deletedRestore.deleted).toBe(true);

      const activePreview = await checkAuthz(moverHeaders, 'file', activeFileId, 'item.preview');
      expect(activePreview).toMatchObject({
        allowed: true,
        accessMode: 'full',
        deleted: false,
        uploadState: 'active',
      });

      const activeRestore = await checkAuthz(moverHeaders, 'file', activeFileId, 'trash.restore');
      expect(activeRestore.allowed).toBe(false);

      const deletedFolderList = await checkAuthz(
        moverHeaders,
        'folder',
        deletedFolderId,
        'folder.list'
      );
      expect(deletedFolderList.allowed).toBe(false);
      expect(deletedFolderList.accessMode).toBeNull();
      expect(deletedFolderList.deleted).toBe(true);

      const deletedFolderRestore = await checkAuthz(
        moverHeaders,
        'folder',
        deletedFolderId,
        'trash.restore'
      );
      expect(deletedFolderRestore.allowed).toBe(true);
      expect(deletedFolderRestore.deleted).toBe(true);
    });

    it('H-2 / H-3 / M-1 hardening: blocks guest sec_admin root mutations, revokes soft-deleted ancestor ACL/traversal, and secures /health + /v1/oltp/ops/health', async () => {
      const tenantId = `tenant-hardening-${crypto.randomUUID().slice(0, 8)}`;
      const ownerId = 'u-h-owner';
      const guestSecAdminId = 'u-h-guest-sec';
      const sysAdminId = 'u-h-sys';
      const memberId = 'u-h-member';

      let parentFolderId = '';
      let childFolderId = '';
      let deepFileId = '';
      let ownedSubFolderId = '';

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'Hardening Org', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: ownerId,
              tenant_id: tenantId,
              email: 'owner@h.test',
              display_name: 'Owner',
              role: 'member',
              user_type: 'member',
            },
            {
              id: guestSecAdminId,
              tenant_id: tenantId,
              email: 'guestsec@h.test',
              display_name: 'Guest SecAdmin',
              role: 'sec_admin',
              user_type: 'guest',
            },
            {
              id: sysAdminId,
              tenant_id: tenantId,
              email: 'sys@h.test',
              display_name: 'SysAdmin',
              role: 'sys_admin',
              user_type: 'member',
            },
            {
              id: memberId,
              tenant_id: tenantId,
              email: 'member@h.test',
              display_name: 'Member',
              role: 'member',
              user_type: 'member',
            },
          ])
          .execute();

        const parent = await createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@h.test',
          parentId: null,
          name: 'ParentA',
        });
        parentFolderId = parent.folderId;

        const child = await createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@h.test',
          parentId: parentFolderId,
          name: 'ChildB',
        });
        childFolderId = child.folderId;

        deepFileId = crypto.randomUUID();
        await tx
          .insertInto('files')
          .values({
            id: deepFileId,
            tenant_id: tenantId,
            folder_id: childFolderId,
            name: 'InheritedDeep.pdf',
            mime_type: 'application/pdf',
            size_bytes: '512',
            upload_state: 'active',
            classification: 'internal',
            created_by: ownerId,
            updated_by: ownerId,
          })
          .execute();

        // Separate folder owned by guestSecAdmin to test H-2 root-promotion denial.
        const ownedSub = await createFolder(tx, {
          tenantId,
          actorId: guestSecAdminId,
          actorEmail: 'guestsec@h.test',
          parentId: childFolderId,
          name: 'GuestOwnedSub',
        });
        ownedSubFolderId = ownedSub.folderId;

        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: parentFolderId,
            grantee_type: 'user',
            grantee_id: memberId,
            role: 'viewer',
            granted_by: ownerId,
          })
          .execute();
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });
      const headers = (userId: string) => ({
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantId,
        'X-Oltp-User-Id': userId,
      });

      // M-1: Unauthenticated /health must not disclose DB role or privilege flags.
      const healthRes = await app.fetch(new Request('http://127.0.0.1/health'));
      expect(healthRes.status).toBe(200);
      const healthJson = (await healthRes.json()) as Record<string, unknown>;
      expect(healthJson).toEqual({ status: 'ok', profile: 'enterprise_oltp' });
      expect(healthJson).not.toHaveProperty('runtimeRole');
      expect(healthJson).not.toHaveProperty('isSuperuser');
      expect(healthJson).not.toHaveProperty('bypassRls');

      // M-1: Authenticated /v1/oltp/ops/health allows active non-guest admin and denies member & guest sec_admin.
      const unauthOpsRes = await app.fetch(new Request('http://127.0.0.1/v1/oltp/ops/health'));
      expect(unauthOpsRes.status).toBe(401);

      const sysOpsRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/ops/health', { headers: headers(sysAdminId) })
      );
      expect(sysOpsRes.status).toBe(200);
      expect(sysOpsRes.headers.get('cache-control')).toBe('private, no-store');
      expect((await sysOpsRes.json()) as Record<string, unknown>).toMatchObject({
        status: 'ok',
        profile: 'enterprise_oltp',
        runtimeRole: APP_ROLE,
        isSuperuser: false,
        bypassRls: false,
      });

      for (const deniedUser of [memberId, guestSecAdminId]) {
        const deniedOpsRes = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/ops/health', { headers: headers(deniedUser) })
        );
        expect(deniedOpsRes.status).toBe(403);
      }

      // H-2: Guest with sec_admin role cannot create a root folder or promote a subfolder to root.
      const guestCreateRoot = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders', {
          method: 'POST',
          headers: headers(guestSecAdminId),
          body: JSON.stringify({ parentId: null, name: 'IllegalGuestRoot' }),
        })
      );
      expect(guestCreateRoot.status).toBe(403);

      const guestPromoteRoot = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/folders/${ownedSubFolderId}/move`, {
          method: 'POST',
          headers: headers(guestSecAdminId),
          body: JSON.stringify({ targetParentId: null, expectedVersion: 1 }),
        })
      );
      expect(guestPromoteRoot.status).toBe(403);

      // H-3: Before soft-deleting ParentA, member sees ChildB and InheritedDeep.pdf.
      const beforeFolderList = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/folders', { headers: headers(memberId) })
      );
      expect(((await beforeFolderList.json()) as { totalCount: number }).totalCount).toBe(3);

      const beforeFileList = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/files/search', { headers: headers(memberId) })
      );
      expect(beforeFileList.status).toBe(200);
      expect(((await beforeFileList.json()) as { totalCount: number }).totalCount).toBe(1);

      // Soft-delete ParentA -> ChildB (non-null deleted_at=null itself!), GuestOwnedSub, and InheritedDeep.pdf
      // MUST immediately lose inherited access, path traversal, list visibility, and COUNT(*).
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', parentFolderId)
          .execute();
      });

      const checkChildRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/authz/check', {
          method: 'POST',
          headers: headers(memberId),
          body: JSON.stringify({
            targetType: 'folder',
            targetId: childFolderId,
            capability: 'folder.list',
          }),
        })
      );
      const checkChild = (await checkChildRes.json()) as {
        allowed: boolean;
        accessMode: string | null;
        deleted: boolean;
      };
      expect(checkChild).toMatchObject({ allowed: false, accessMode: null, deleted: true });

      const checkFileRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/authz/check', {
          method: 'POST',
          headers: headers(memberId),
          body: JSON.stringify({
            targetType: 'file',
            targetId: deepFileId,
            capability: 'item.preview',
          }),
        })
      );
      const checkFile = (await checkFileRes.json()) as {
        allowed: boolean;
        accessMode: string | null;
        deleted: boolean;
      };
      expect(checkFile).toMatchObject({ allowed: false, accessMode: null, deleted: true });

      // Even for owner with direct child/ancestor permissions, ChildB/File are excluded from active lists (`AC-09`).
      for (const viewerId of [memberId, ownerId]) {
        const afterFoldersRes = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/folders', { headers: headers(viewerId) })
        );
        const afterFolders = (await afterFoldersRes.json()) as {
          items: unknown[];
          totalCount: number;
        };
        expect(afterFolders.totalCount).toBe(0);
        expect(afterFolders.items).toHaveLength(0);

        const afterFilesRes = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/files/search', { headers: headers(viewerId) })
        );
        expect(afterFilesRes.status).toBe(200);
        const afterFiles = (await afterFilesRes.json()) as {
          items: unknown[];
          totalCount: number;
        };
        expect(afterFiles.totalCount).toBe(0);
        expect(afterFiles.items).toHaveLength(0);
      }

      // Direct soft-deleted ParentA remains restorable via `trash.restore` by owner.
      const parentRestoreRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/authz/check', {
          method: 'POST',
          headers: headers(ownerId),
          body: JSON.stringify({
            targetType: 'folder',
            targetId: parentFolderId,
            capability: 'trash.restore',
          }),
        })
      );
      expect(await parentRestoreRes.json()).toMatchObject({ allowed: true, deleted: true });
    });

    it('0011_scale_indexes: creates scale indexes, preserves 36 FORCE RLS tables, and supports includeTotalCount: false', async () => {
      const idxRes = await adminPool.query<{ indexname: string }>(
        `SELECT indexname
           FROM pg_indexes
          WHERE schemaname = 'public'
            AND indexname = ANY($1::text[])
          ORDER BY indexname`,
        [
          [
            'idx_ai_suggestions_pending_queue',
            'idx_files_classification_keyset_c',
            'idx_files_keyset_c',
            'idx_files_name_trgm',
            'idx_folders_deleted',
            'idx_folders_keyset_c',
            'idx_folders_name_trgm',
          ],
        ]
      );
      expect(idxRes.rows.map((r) => r.indexname)).toEqual([
        'idx_ai_suggestions_pending_queue',
        'idx_files_classification_keyset_c',
        'idx_files_keyset_c',
        'idx_files_name_trgm',
        'idx_folders_deleted',
        'idx_folders_keyset_c',
        'idx_folders_name_trgm',
      ]);

      const rlsCountRes = await adminPool.query<{ total: number }>(
        `SELECT COUNT(*)::int AS total
           FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'public'
            AND c.relkind = 'r'
            AND c.relrowsecurity = true
            AND c.relforcerowsecurity = true`
      );
      expect(rlsCountRes.rows[0]?.total).toBe(48);

      const tenantId = `t-0011-${crypto.randomUUID().slice(0, 8)}`;
      const userId = `u-0011-${crypto.randomUUID().slice(0, 8)}`;
      const folderId = `fld-0011-${crypto.randomUUID().slice(0, 8)}`;
      const fileIds = [
        `f-0011-a-${crypto.randomUUID().slice(0, 6)}`,
        `f-0011-b-${crypto.randomUUID().slice(0, 6)}`,
      ];

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'ScaleIdx Tenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: userId,
            tenant_id: tenantId,
            email: `${userId}@example.test`,
            display_name: 'ScaleIdx User',
            role: 'member',
            user_type: 'member',
            status: 'active',
          })
          .execute();
        await tx
          .insertInto('folders')
          .values({
            id: folderId,
            tenant_id: tenantId,
            parent_id: null,
            name: 'AlphaFolder',
            depth: 0,
            version: '1',
            classification: 'confidential',
            created_by: userId,
          })
          .execute();
        await tx
          .insertInto('folder_closures')
          .values({ tenant_id: tenantId, ancestor_id: folderId, descendant_id: folderId, depth: 0 })
          .execute();
        await tx
          .insertInto('permissions')
          .values({
            id: `p-0011-${crypto.randomUUID().slice(0, 8)}`,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: folderId,
            grantee_type: 'user',
            grantee_id: userId,
            role: 'owner',
            granted_by: userId,
          })
          .execute();
        await tx
          .insertInto('files')
          .values([
            {
              id: fileIds[0]!,
              tenant_id: tenantId,
              folder_id: folderId,
              name: 'alpha-roadmap-q4.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '100',
              upload_state: 'active',
              classification: 'confidential',
              version: '1',
              created_by: userId,
              updated_by: userId,
            },
            {
              id: fileIds[1]!,
              tenant_id: tenantId,
              folder_id: folderId,
              name: 'beta-report.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '200',
              upload_state: 'active',
              classification: 'internal',
              version: '1',
              created_by: userId,
              updated_by: userId,
            },
          ])
          .execute();
      });

      const user = { id: userId, tenantId, status: 'active' as const };
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const fWith = await listAuthorizedFolders(tx, user, { parentId: null, limit: 1 });
        const fWithout = await listAuthorizedFolders(tx, user, {
          parentId: null,
          limit: 1,
          includeTotalCount: false,
        });
        expect(fWith.totalCount).toBe(1);
        expect(fWithout.totalCount).toBeNull();
        expect(fWithout.items).toEqual(fWith.items);
        expect(fWithout.nextCursor).toBe(fWith.nextCursor);

        const filesWith = await listAndSearchAuthorizedFiles(tx, user, {
          folderId,
          limit: 1,
        });
        const filesWithout = await listAndSearchAuthorizedFiles(tx, user, {
          folderId,
          limit: 1,
          includeTotalCount: false,
        });
        expect(filesWith.totalCount).toBe(2);
        expect(filesWithout.totalCount).toBeNull();
        expect(filesWithout.items).toEqual(filesWith.items);
        expect(filesWithout.nextCursor).toBe(filesWith.nextCursor);
      });
    });

    it('0012_trgm_search_definer: enforces fail-closed tenant-pinned trigram search, column-level least privilege, literal escape equivalence, and stale-cursor 409', async () => {
      const idxRes = await adminPool.query<{ indexname: string }>(
        `SELECT indexname
           FROM pg_indexes
          WHERE schemaname = 'public'
            AND indexname = ANY($1::text[])
          ORDER BY indexname`,
        [['idx_files_tenant_name_trgm', 'idx_folders_tenant_name_trgm']]
      );
      expect(idxRes.rows.map((r) => r.indexname)).toEqual([
        'idx_files_tenant_name_trgm',
        'idx_folders_tenant_name_trgm',
      ]);

      const rlsCountRes = await adminPool.query<{ total: number }>(
        `SELECT COUNT(*)::int AS total
           FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'public'
            AND c.relkind = 'r'
            AND c.relrowsecurity = true
            AND c.relforcerowsecurity = true`
      );
      expect(rlsCountRes.rows[0]?.total).toBe(48);

      const ownerRes = await adminPool.query<{
        rolcanlogin: boolean;
        rolsuper: boolean;
        rolbypassrls: boolean;
      }>(
        `SELECT rolcanlogin, rolsuper, rolbypassrls
           FROM pg_roles
          WHERE rolname = 'files_search_index_owner'`
      );
      expect(ownerRes.rows[0]).toEqual({
        rolcanlogin: false,
        rolsuper: false,
        rolbypassrls: true,
      });

      const pubPrivRes = await adminPool.query<{
        file_pub: boolean;
        folder_pub: boolean;
      }>(
        `SELECT
           has_function_privilege('public', 'public.search_tenant_file_ids_trgm(text,integer)', 'EXECUTE') AS file_pub,
           has_function_privilege('public', 'public.search_tenant_folder_ids_trgm(text,integer)', 'EXECUTE') AS folder_pub`
      );
      expect(pubPrivRes.rows[0]).toEqual({ file_pub: false, folder_pub: false });

      // Fail-closed: calling without `app.tenant_id` MUST return 0 rows.
      const unsetRes = await appDbHandle.pool.query<{ file_id: string }>(
        `SELECT file_id FROM public.search_tenant_file_ids_trgm('shared-secret-roadmap', 100)`
      );
      expect(unsetRes.rows).toEqual([]);

      const suffix = crypto.randomUUID().slice(0, 8);
      const tenantA = `t-0012-a-${suffix}`;
      const tenantB = `t-0012-b-${suffix}`;
      const userA = `u-0012-a-${suffix}`;
      const userB = `u-0012-b-${suffix}`;
      const folderA = `fld-0012-a-${suffix}`;
      const folderB = `fld-0012-b-${suffix}`;
      const fileA = `f-0012-a-${suffix}`;
      const fileB = `f-0012-b-${suffix}`;
      const filePct = `f-0012-pct-${suffix}`;
      const filePctDecoy = `f-0012-decoy-${suffix}`;
      const fileUnder = `f-0012-und-${suffix}`;
      const fileUnderDecoy = `f-0012-udec-${suffix}`;

      for (const [tid, uid, fid, targetFileId] of [
        [tenantA, userA, folderA, fileA],
        [tenantB, userB, folderB, fileB],
      ] as const) {
        await withTenantTransaction(appDbHandle.db, tid, async (tx) => {
          await tx.insertInto('tenants').values({ id: tid, name: tid, slug: tid }).execute();
          await tx
            .insertInto('users')
            .values({
              id: uid,
              tenant_id: tid,
              email: `${uid}@example.test`,
              display_name: uid,
              role: 'member',
              user_type: 'member',
              status: 'active',
            })
            .execute();
          await tx
            .insertInto('folders')
            .values({
              id: fid,
              tenant_id: tid,
              parent_id: null,
              name: `roadmap-folder-${tid}`,
              depth: 0,
              version: '1',
              classification: 'confidential',
              created_by: uid,
            })
            .execute();
          await tx
            .insertInto('folder_closures')
            .values({ tenant_id: tid, ancestor_id: fid, descendant_id: fid, depth: 0 })
            .execute();
          await tx
            .insertInto('permissions')
            .values({
              id: `p-${fid}`,
              tenant_id: tid,
              target_type: 'folder',
              target_id: fid,
              grantee_type: 'user',
              grantee_id: uid,
              role: 'owner',
              granted_by: uid,
            })
            .execute();
          await tx
            .insertInto('files')
            .values({
              id: targetFileId,
              tenant_id: tid,
              folder_id: fid,
              name: 'shared-secret-roadmap-q4.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '100',
              upload_state: 'active',
              classification: 'confidential',
              version: '1',
              created_by: uid,
              updated_by: uid,
            })
            .execute();
        });
      }

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('files')
          .values([
            {
              id: filePct,
              tenant_id: tenantA,
              folder_id: folderA,
              name: 'report-100%-final.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '100',
              upload_state: 'active',
              classification: 'confidential',
              version: '1',
              created_by: userA,
              updated_by: userA,
            },
            {
              id: filePctDecoy,
              tenant_id: tenantA,
              folder_id: folderA,
              name: 'report-100x-final.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '100',
              upload_state: 'active',
              classification: 'confidential',
              version: '1',
              created_by: userA,
              updated_by: userA,
            },
            {
              id: fileUnder,
              tenant_id: tenantA,
              folder_id: folderA,
              name: 'spec_v1_final.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '100',
              upload_state: 'active',
              classification: 'confidential',
              version: '1',
              created_by: userA,
              updated_by: userA,
            },
            {
              id: fileUnderDecoy,
              tenant_id: tenantA,
              folder_id: folderA,
              name: 'specXv1Xfinal.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '100',
              upload_state: 'active',
              classification: 'confidential',
              version: '1',
              created_by: userA,
              updated_by: userA,
            },
          ])
          .execute();
      });

      const user = { id: userA, tenantId: tenantA, status: 'active' as const };
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        // Cross-tenant isolation: Tenant A sees only fileA (never fileB).
        const candRes = await sql<{ file_id: string }>`
          SELECT file_id
            FROM public.search_tenant_file_ids_trgm('shared-secret-roadmap', 100)
        `.execute(tx);
        expect(candRes.rows.map((r) => r.file_id)).toEqual([fileA]);

        // Literal `%` and `_` escaping equivalence.
        const pctRes = await listAndSearchAuthorizedFiles(tx, user, {
          query: '100%',
          limit: 50,
        });
        expect(pctRes.items.map((i) => i.id)).toEqual([filePct]);

        const underRes = await listAndSearchAuthorizedFiles(tx, user, {
          query: 'spec_v1',
          limit: 50,
        });
        expect(underRes.items.map((i) => i.id)).toEqual([fileUnder]);

        // Multi-term search (`['roadmap', 'q4']`).
        const multiRes = await listAndSearchAuthorizedFiles(tx, user, {
          queryTerms: ['roadmap', 'q4'],
          limit: 50,
        });
        expect(multiRes.items.map((i) => i.id)).toEqual([fileA]);

        // Supplementary Unicode term (`📁a`: UTF-16 length 3, PG char_length 2) must
        // fall back to outer ILIKE instead of short-circuiting to 0 rows.
        const emojiFileId = `f-0012-emoji-${suffix}`;
        await tx
          .insertInto('files')
          .values({
            id: emojiFileId,
            tenant_id: tenantA,
            folder_id: folderA,
            name: 'plan-📁alpha.pdf',
            extension: 'pdf',
            mime_type: 'application/pdf',
            size_bytes: '100',
            upload_state: 'active',
            classification: 'confidential',
            version: '1',
            created_by: userA,
            updated_by: userA,
          })
          .execute();
        const emojiRes = await listAndSearchAuthorizedFiles(tx, user, {
          query: '📁a',
          limit: 50,
        });
        expect(emojiRes.items.map((i) => i.id)).toEqual([emojiFileId]);

        // Stale cursor on a 0-match search must STILL throw `StaleCursorError` (409).
        await expect(
          listAndSearchAuthorizedFiles(tx, user, {
            query: 'no-such-term-xyz',
            cursor: {
              sortVal: 'a',
              id: 'file-0',
              authzEpoch: '999:999',
              sortBy: 'name',
              sortDir: 'asc',
            },
          })
        ).rejects.toThrow(StaleCursorError);
      });
    });

    it('Issue #51 Batch A: guards folder move destination/root-promotion and cursor principalHash mismatch', async () => {
      const tenantId = `t-batcha-${crypto.randomUUID().slice(0, 8)}`;
      const adminId = `admin-${crypto.randomUUID().slice(0, 8)}`;
      const memberId = `mem-${crypto.randomUUID().slice(0, 8)}`;
      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });
      let srcParentId = '';
      let srcChildId = '';
      let dstFolderId = '';

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'Batch A Tenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: adminId,
              tenant_id: tenantId,
              email: 'admin@batcha.test',
              display_name: 'Admin',
              role: 'sys_admin',
            },
            {
              id: memberId,
              tenant_id: tenantId,
              email: 'member@batcha.test',
              display_name: 'Member',
              role: 'member',
            },
          ])
          .execute();
        const srcParent = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: 'admin@batcha.test',
          parentId: null,
          name: 'SrcParent',
        });
        const srcChild = await createFolder(tx, {
          tenantId,
          actorId: memberId,
          actorEmail: 'member@batcha.test',
          parentId: srcParent.folderId,
          name: 'SrcChild',
        });
        const dst = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: 'admin@batcha.test',
          parentId: null,
          name: 'DstViewerOnly',
        });
        srcParentId = srcParent.folderId;
        srcChildId = srcChild.folderId;
        dstFolderId = dst.folderId;
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: srcChildId,
              grantee_type: 'user',
              grantee_id: memberId,
              role: 'owner',
              granted_by: adminId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: dstFolderId,
              grantee_type: 'user',
              grantee_id: memberId,
              role: 'viewer',
              granted_by: adminId,
            },
          ])
          .execute();
        await tx
          .insertInto('files')
          .values([
            {
              id: `f-ba-1-${crypto.randomUUID().slice(0, 6)}`,
              tenant_id: tenantId,
              folder_id: dstFolderId,
              name: 'alpha.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '10',
              upload_state: 'active',
              classification: 'public',
              version: '1',
              created_by: adminId,
              updated_by: adminId,
            },
            {
              id: `f-ba-2-${crypto.randomUUID().slice(0, 6)}`,
              tenant_id: tenantId,
              folder_id: dstFolderId,
              name: 'beta.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '10',
              upload_state: 'active',
              classification: 'public',
              version: '1',
              created_by: adminId,
              updated_by: adminId,
            },
          ])
          .execute();
      });

      expect(srcParentId).toBeTruthy();

      // app.ts:2987 — missing folder.create on destination folder returns 403
      const moveNoDstCreate = await app.request(`/v1/oltp/folders/${srcChildId}/move`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Oltp-Tenant-Id': tenantId,
          'X-Oltp-User-Id': memberId,
        },
        body: JSON.stringify({ targetParentId: dstFolderId, expectedVersion: 1 }),
      });
      expect(moveNoDstCreate.status).toBe(403);

      // app.ts:3008 — non-admin owner cannot promote nested folder to root
      const moveToRootDenied = await app.request(`/v1/oltp/folders/${srcChildId}/move`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Oltp-Tenant-Id': tenantId,
          'X-Oltp-User-Id': memberId,
        },
        body: JSON.stringify({ targetParentId: null, expectedVersion: 1 }),
      });
      expect(moveToRootDenied.status).toBe(403);

      // repositories/authorization-repository.ts:1144 — cursor principalHash mismatch throws StaleCursorError
      const adminUser: OltpAuthUser = {
        id: adminId,
        tenantId,
        email: 'admin@batcha.test',
        role: 'sys_admin',
        userType: 'member',
        status: 'active',
      };
      const memberUser: OltpAuthUser = {
        id: memberId,
        tenantId,
        email: 'member@batcha.test',
        role: 'member',
        userType: 'member',
        status: 'active',
      };
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const page1 = await listAndSearchAuthorizedFiles(tx, adminUser, { limit: 1 });
        expect(page1.nextCursor).toBeTruthy();
        const decoded = decodeKeysetCursor(page1.nextCursor!);
        expect(decoded).toBeTruthy();
        await expect(
          listAndSearchAuthorizedFiles(tx, memberUser, {
            limit: 1,
            cursor: decoded!,
          })
        ).rejects.toThrow(StaleCursorError);
      });
    });
  }
);
