import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RULE_SCHEMA, SEMANTICS_STRICT_1 } from '@draflow/rules';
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
import { createFolder, lockTenantFolderHierarchy } from '../../src/repositories/folder-repository.js';
import {
  assertGroupCanAddGuestInTx,
  grantOrUpdatePermission,
  isGroupContainingExternalGuestsInTx,
  revokeFileShareGrantById,
  revokePermissionById,
  updatePermissionById,
} from '../../src/repositories/permission-repository.js';
import { createApiToken } from '../../src/repositories/api-token-repository.js';
import { createFilesMcpServer } from '../../src/mcp/server.js';
import {
  getExternalShareExpiryPolicy,
  listActiveExternalPartnerShareGrants,
  previewExternalShareExpiryPolicyChange,
  updateExternalShareExpiryPolicy,
} from '../../src/repositories/governance-repository.js';
import {
  resolveAuthzEpoch,
  signOpaqueCursorPayload,
} from '../../src/repositories/authorization-repository.js';
import {
  cleanupExpiredSyncUploadSessions,
  commitSyncUpload,
  getSyncDelta,
  initSyncUpload,
  uploadSyncChunk,
} from '../../src/repositories/sync-repository.js';
import {
  cleanupExpiredUploadOperations,
  getUploadOperation,
} from '../../src/repositories/upload-operation-repository.js';
import { AuditCapacityExceededError } from '../../src/observability/audit-types.js';
import {
  issueDeliveryTicket,
  reauthorizeDelivery,
} from '../../src/repositories/delivery-repository.js';
import {
  executeBulkOrFolderPurge,
  hasTrashedFolderPurgeGrantInTx,
  hasTrashedTrashRestoreGrantInTx,
  previewTrashRestore,
  restoreFromTrash,
  verifyAndAuditMcpDelivery,
} from '../../src/repositories/version-retention-repository.js';
import { purgeTrashedFileInTx } from '../../src/repositories/cas-repository.js';
import {
  decideGovernanceApproval,
  publishGovernanceRule,
  publishGovernanceWorkflow,
  triggerGovernanceEvent,
} from '../../src/repositories/draflow-governance-repository.js';
import {
  createScimToken,
  scimDeleteGroup,
  scimPatchGroup,
} from '../../src/repositories/scim-repository.js';
import {
  createFilesNote,
  saveFilesNote,
  softDeleteFilesNote,
} from '../../src/repositories/note-repository.js';
import {
  deleteTimelineComment,
  editTimelineComment,
  submitTimelineComment,
} from '../../src/repositories/timeline-repository.js';
import {
  createFsSyncObjectStore,
  type SyncObjectStore,
} from '../../src/repositories/sync-object-store.js';
import { LOCAL_DEV_SESSION_COOKIE, sha256Hex } from '../../src/domain/oidc.js';
import { PUBLIC_LINK_GRANTEE_LABEL } from '../../src/domain/external-share-expiry.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_ext_share_expiry';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const APP_ORIGIN = 'http://127.0.0.1:3000';
const TICKET_SECRET = crypto.randomBytes(32).toString('hex');
const DAY_MS = 86_400_000;

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

describe.skipIf(!ADMIN_URL)(
  'Issue #46 (C-03b): tenant-configurable external share expiry policy, universal expiry enforcement, concurrency & history separation',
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
      dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD), { max: 10 });
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-ext-expiry-'));
      objectStore = createFsSyncObjectStore(tmpDir);
    });

    afterAll(async () => {
      await dbHandle?.close();
      await adminPool?.end();
      if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    async function seedTenantWithUsers(opts: { includePolicy?: boolean } = {}) {
      const tenantId = `tenant-ext-${crypto.randomUUID().slice(0, 8)}`;
      const sysAdminId = crypto.randomUUID();
      const secAdminId = crypto.randomUUID();
      const ownerId = crypto.randomUUID();
      const memberId = crypto.randomUUID();
      const guestId = crypto.randomUUID();
      const guestGroupId = crypto.randomUUID();
      const internalGroupId = crypto.randomUUID();

      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: `Org ${tenantId}`, slug: tenantId })
          .execute();

        if (opts.includePolicy !== false) {
          await tx
            .insertInto('tenant_policies')
            .values({ tenant_id: tenantId })
            .execute();
        }

        await tx
          .insertInto('users')
          .values([
            {
              id: sysAdminId,
              tenant_id: tenantId,
              email: `sys@${tenantId}.test`,
              display_name: 'Sys Admin',
              role: 'sys_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: secAdminId,
              tenant_id: tenantId,
              email: `sec@${tenantId}.test`,
              display_name: 'Sec Admin',
              role: 'sec_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: ownerId,
              tenant_id: tenantId,
              email: `owner@${tenantId}.test`,
              display_name: 'Owner User',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: memberId,
              tenant_id: tenantId,
              email: `member@${tenantId}.test`,
              display_name: 'Internal Member',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: guestId,
              tenant_id: tenantId,
              email: `guest@${tenantId}.test`,
              display_name: 'External Guest',
              role: 'member',
              user_type: 'guest',
              status: 'active',
            },
          ])
          .execute();

        await tx
          .insertInto('groups')
          .values([
            { id: guestGroupId, tenant_id: tenantId, name: 'Partner Group' },
            { id: internalGroupId, tenant_id: tenantId, name: 'Internal Group' },
          ])
          .execute();

        await tx
          .insertInto('group_members')
          .values([
            { tenant_id: tenantId, group_id: guestGroupId, user_id: guestId },
            { tenant_id: tenantId, group_id: internalGroupId, user_id: memberId },
          ])
          .execute();
      });

      const sysAdminUser = {
        id: sysAdminId,
        tenantId,
        email: `sys@${tenantId}.test`,
        role: 'sys_admin' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const secAdminUser = {
        id: secAdminId,
        tenantId,
        email: `sec@${tenantId}.test`,
        role: 'sec_admin' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const ownerUser = {
        id: ownerId,
        tenantId,
        email: `owner@${tenantId}.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const guestUser = {
        id: guestId,
        tenantId,
        email: `guest@${tenantId}.test`,
        role: 'member' as const,
        userType: 'guest' as const,
        status: 'active' as const,
      };

      const folderRes = await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: ownerUser.email,
          name: 'SharedProject',
          parentId: null,
          classification: 'internal',
        })
      );
      const fileId = crypto.randomUUID();
      const versionId = crypto.randomUUID();
      const fileContent = Buffer.from('external-share-expiry-test-body', 'utf8');
      const fileSha = crypto.createHash('sha256').update(fileContent).digest('hex');
      const objectKey = `${tenantId}/files/${fileId}/v1`;
      await objectStore.putObject(objectKey, fileContent);

      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: fileId,
            tenant_id: tenantId,
            folder_id: folderRes.folderId,
            name: 'quarterly-report.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: String(fileContent.byteLength),
            upload_state: 'active',
            classification: 'internal',
            current_version_id: versionId,
            created_by: ownerId,
            updated_by: ownerId,
          })
          .execute();
        await tx
          .insertInto('file_objects')
          .values({
            tenant_id: tenantId,
            file_id: fileId,
            file_version: '1',
            version_id: versionId,
            object_key: objectKey,
            mime_type: 'text/plain',
            content_sha256: fileSha,
            size_bytes: String(fileContent.byteLength),
            created_by: ownerId,
          })
          .execute();
      });

      const app = createOltpApp({
        db: dbHandle.db,
        allowTestHeaderAuth: true,
        dataPlane: {
          gatewayBaseUrl: 'http://127.0.0.1:18080',
          ticketSecret: TICKET_SECRET,
          internalToken: crypto.randomBytes(24).toString('hex'),
        },
        syncObjectStore: objectStore,
        oidc: {
          providers: [],
          appOrigin: APP_ORIGIN,
          stateCookieKey: crypto.randomBytes(32).toString('hex'),
          allowInsecureLocalCookies: true,
        },
      });

      const cookieCache = new Map<string, string>();
      async function cookieFor(userId: string): Promise<string> {
        const cached = cookieCache.get(userId);
        if (cached) return cached;
        const rawToken = crypto.randomBytes(32).toString('base64url');
        const tokenHash = await sha256Hex(rawToken);
        await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
          await tx
            .insertInto('sessions')
            .values({
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              user_id: userId,
              token_hash: tokenHash,
              ip_address: '127.0.0.1',
              user_agent: 'vitest',
              expires_at: new Date(Date.now() + DAY_MS),
            })
            .execute();
        });
        const cookie = `${LOCAL_DEV_SESSION_COOKIE}=${rawToken}`;
        cookieCache.set(userId, cookie);
        return cookie;
      }

      async function webFetch(
        userId: string,
        reqPath: string,
        init?: { method?: string; body?: unknown; headers?: Record<string, string> }
      ) {
        const cookie = await cookieFor(userId);
        const method = init?.method ?? 'GET';
        const isSharingMutation =
          (method === 'POST' || method === 'PATCH' || method === 'DELETE') &&
          (reqPath === '/api/permissions' ||
            reqPath.startsWith('/api/permissions/') ||
            reqPath.startsWith('/api/share-grants/') ||
            reqPath.startsWith('/v1/oltp/governance/share-grants/'));
        const hasIdemHeader = Object.keys(init?.headers ?? {}).some(
          (k) => k.toLowerCase() === 'idempotency-key'
        );
        return app.fetch(
          new Request(`${APP_ORIGIN}${reqPath}`, {
            method,
            headers: {
              Cookie: cookie,
              Origin: APP_ORIGIN,
              ...(isSharingMutation && !hasIdemHeader
                ? { 'Idempotency-Key': crypto.randomUUID() }
                : {}),
              ...(init?.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
              ...(init?.headers ?? {}),
            },
            ...(init?.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
          })
        );
      }

      async function testAuthFetch(
        userId: string,
        reqPath: string,
        init?: { method?: string; body?: unknown; headers?: Record<string, string> }
      ) {
        const method = init?.method ?? 'GET';
        const isSharingMutation =
          (method === 'POST' || method === 'PATCH' || method === 'DELETE') &&
          (reqPath === '/api/permissions' ||
            reqPath.startsWith('/api/permissions/') ||
            reqPath.startsWith('/api/share-grants/') ||
            reqPath.startsWith('/v1/oltp/governance/share-grants/'));
        const hasIdemHeader = Object.keys(init?.headers ?? {}).some(
          (k) => k.toLowerCase() === 'idempotency-key'
        );
        return app.fetch(
          new Request(`http://127.0.0.1${reqPath}`, {
            method,
            headers: {
              'X-Oltp-Tenant-Id': tenantId,
              'X-Oltp-User-Id': userId,
              ...(isSharingMutation && !hasIdemHeader
                ? { 'Idempotency-Key': crypto.randomUUID() }
                : {}),
              ...(init?.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
              ...(init?.headers ?? {}),
            },
            ...(init?.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
          })
        );
      }

      return {
        tenantId,
        sysAdminId,
        secAdminId,
        ownerId,
        memberId,
        guestId,
        guestGroupId,
        internalGroupId,
        folderId: folderRes.folderId,
        fileId,
        versionId,
        sysAdminUser,
        secAdminUser,
        ownerUser,
        guestUser,
        app,
        webFetch,
        testAuthFetch,
      };
    }

    it('P1-01 & P2-02: supports initial migration backfill when already required, paginates preview across both share types without truncation, and enforces fail-closed missing policy', async () => {
      const ctx = await seedTenantWithUsers();

      // Simulate pre-0021 non-expiring guest permissions + external_partner share grants while policy is ALREADY `required`
      const permIds: string[] = [];
      for (let i = 0; i < 3; i++) {
        const pid = crypto.randomUUID();
        permIds.push(pid);
        const fRes = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
          createFolder(tx, {
            tenantId: ctx.tenantId,
            actorId: ctx.ownerId,
            actorEmail: ctx.ownerUser.email,
            name: `LegacyFolder-${i}`,
            parentId: null,
            classification: 'internal',
          })
        );
        await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
          await tx
            .insertInto('permissions')
            .values({
              id: pid,
              tenant_id: ctx.tenantId,
              target_type: 'folder',
              target_id: fRes.folderId,
              grantee_type: 'user',
              grantee_id: ctx.guestId,
              role: 'viewer',
              version: '1',
              expires_at: null,
              granted_by: ctx.ownerId,
            })
            .execute();
        });
      }
      const grantIds: string[] = [];
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        for (let i = 0; i < 2; i++) {
          const gid = crypto.randomUUID();
          grantIds.push(gid);
          await tx
            .insertInto('file_share_grants')
            .values({
              id: gid,
              tenant_id: ctx.tenantId,
              file_id: ctx.fileId,
              scope: 'external_partner',
              granted_by: ctx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: null,
            })
            .execute();
        }
      });

      // Paginate through preview with limit=2 across ALL 3 permissions + 2 share grants
      const collectedIds: string[] = [];
      let cursor: string | undefined;
      let digest = '';
      let pages = 0;
      while (true) {
        pages += 1;
        const pRes = await ctx.webFetch(
          ctx.sysAdminId,
          '/api/admin/external-share-expiry/preview',
          {
            method: 'POST',
            body: { mode: 'required', maxDays: null, limit: 2, ...(cursor ? { cursor } : {}) },
          }
        );
        expect(pRes.status).toBe(200);
        const page = (await pRes.json()) as {
          needsBackfill: boolean;
          totalNoExpiryCount: number;
          totalAffectedCount: number;
          impactDigest: string;
          hasMore: boolean;
          nextCursor: string | null;
          existingNoExpiryShares: Array<{ id: string; shareType: string; granteeLabel: string }>;
        };
        expect(page.needsBackfill).toBe(true);
        expect(page.totalNoExpiryCount).toBe(5);
        expect(page.totalAffectedCount).toBe(5);
        if (!digest) digest = page.impactDigest;
        else expect(page.impactDigest).toBe(digest);
        for (const item of page.existingNoExpiryShares) {
          collectedIds.push(item.id);
          if (item.shareType === 'share_grant') {
            expect(item.granteeLabel).toBe(PUBLIC_LINK_GRANTEE_LABEL);
          }
        }
        if (!page.hasMore) {
          expect(page.nextCursor).toBeNull();
          break;
        }
        cursor = page.nextCursor!;
        expect(pages).toBeLessThan(10);
      }
      expect(pages).toBe(3);
      expect(new Set(collectedIds)).toEqual(new Set([...permIds, ...grantIds]));

      // R2-P2-01: Mid-pagination change to an already traversed row MUST return 409 IMPACT_CHANGED,
      // and cursor mismatch with proposed mode/maxDays MUST return 400 INVALID_REQUEST.
      const page1Res = await ctx.webFetch(
        ctx.sysAdminId,
        '/api/admin/external-share-expiry/preview',
        {
          method: 'POST',
          body: { mode: 'required', maxDays: null, limit: 2 },
        }
      );
      expect(page1Res.status).toBe(200);
      const page1Json = (await page1Res.json()) as {
        nextCursor: string | null;
        hasMore: boolean;
      };
      expect(page1Json.hasMore).toBe(true);
      expect(page1Json.nextCursor).not.toBeNull();
      const mismatchedPolicyRes = await ctx.webFetch(
        ctx.sysAdminId,
        '/api/admin/external-share-expiry/preview',
        {
          method: 'POST',
          body: { mode: 'optional', maxDays: null, limit: 2, cursor: page1Json.nextCursor },
        }
      );
      expect(mismatchedPolicyRes.status).toBe(400);
      // Temporarily insert an older non-expiring external permission (before page 1's items), verify 409, then clean up.
      const midPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: midPermId,
            tenant_id: ctx.tenantId,
            target_type: 'file',
            target_id: ctx.fileId,
            grantee_type: 'user',
            grantee_id: ctx.guestId,
            role: 'viewer',
            version: '1',
            expires_at: null,
            granted_by: ctx.ownerId,
            created_at: new Date('2020-01-01T00:00:00.000Z'),
            updated_at: new Date('2020-01-01T00:00:00.000Z'),
          })
          .execute();
      });
      const stalePage2Res = await ctx.webFetch(
        ctx.sysAdminId,
        '/api/admin/external-share-expiry/preview',
        {
          method: 'POST',
          body: { mode: 'required', maxDays: null, limit: 2, cursor: page1Json.nextCursor },
        }
      );
      expect(stalePage2Res.status).toBe(409);
      expect(((await stalePage2Res.json()) as { code: string }).code).toBe('IMPACT_CHANGED');
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .deleteFrom('permissions')
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', midPermId)
          .execute();
      });

      // R3-P2-01: Mid-pagination version bump of a page-1 non-expiring external permission MUST return
      // 409 IMPACT_CHANGED across ALL 3 modes (required, optional, AND disabled).
      for (const testMode of ['required', 'optional', 'disabled'] as const) {
        const modePage1Res = await ctx.webFetch(
          ctx.sysAdminId,
          '/api/admin/external-share-expiry/preview',
          {
            method: 'POST',
            body: { mode: testMode, maxDays: null, limit: 2 },
          }
        );
        expect(modePage1Res.status).toBe(200);
        const modePage1 = (await modePage1Res.json()) as {
          nextCursor: string | null;
          hasMore: boolean;
          existingNoExpiryShares: Array<{ id: string; shareType: string }>;
        };
        expect(modePage1.hasMore).toBe(true);
        expect(modePage1.nextCursor).not.toBeNull();
        const firstPerm = modePage1.existingNoExpiryShares.find(
          (i) => i.shareType === 'permission'
        );
        expect(firstPerm).toBeDefined();
        await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
          tx
            .updateTable('permissions')
            .set({ version: sql<string>`version + 1` })
            .where('tenant_id', '=', ctx.tenantId)
            .where('id', '=', firstPerm!.id)
            .execute()
        );
        const staleModePage2 = await ctx.webFetch(
          ctx.sysAdminId,
          '/api/admin/external-share-expiry/preview',
          {
            method: 'POST',
            body: { mode: testMode, maxDays: null, limit: 2, cursor: modePage1.nextCursor },
          }
        );
        expect(staleModePage2.status, `mode=${testMode}`).toBe(409);
        expect(((await staleModePage2.json()) as { code: string }).code).toBe('IMPACT_CHANGED');
      }

      // Missing expectedImpactDigest rejected (400)
      const missingDigestRes = await ctx.webFetch(
        ctx.sysAdminId,
        '/api/admin/external-share-expiry',
        {
          method: 'PATCH',
          body: {
            mode: 'required',
            maxDays: null,
            backfillExpiresAt: new Date(Date.now() + 7 * DAY_MS).toISOString(),
            expectedVersion: '1',
          },
        }
      );
      expect(missingDigestRes.status).toBe(400);
      expect(((await missingDigestRes.json()) as { code: string }).code).toBe(
        'IMPACT_DIGEST_REQUIRED'
      );

      // Refresh digest after the R3-P2-01 version-bump loop above intentionally invalidated the prior digest.
      const freshPreviewRes = await ctx.webFetch(
        ctx.sysAdminId,
        '/api/admin/external-share-expiry/preview',
        {
          method: 'POST',
          body: { mode: 'required', maxDays: null, limit: 10 },
        }
      );
      expect(freshPreviewRes.status).toBe(200);
      const freshDigest = ((await freshPreviewRes.json()) as { impactDigest: string }).impactDigest;

      // Apply backfill WHILE ALREADY `required` with valid impactDigest succeeds atomically
      const backfillAt = new Date(Date.now() + 7 * DAY_MS);
      const applyRes = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: {
          mode: 'required',
          maxDays: null,
          backfillExpiresAt: backfillAt.toISOString(),
          expectedVersion: '1',
          expectedImpactDigest: freshDigest,
        },
      });
      expect(applyRes.status).toBe(200);
      const applied = (await applyRes.json()) as {
        changed: boolean;
        updatedPermissionRows: number;
        updatedShareGrantRows: number;
        version: string;
      };
      expect(applied.changed).toBe(true);
      expect(applied.updatedPermissionRows).toBe(3);
      expect(applied.updatedShareGrantRows).toBe(2);

      // P3-01: Subsequent no-op PATCH (same mode/maxDays, 0 non-expiring) leaves version/history/audit untouched
      const beforeNoOp = await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => ({
        histCount: (
          await tx.selectFrom('tenant_policy_change_history').select('id').where('tenant_id', '=', ctx.tenantId).execute()
        ).length,
        auditCount: (
          await tx
            .selectFrom('audit_logs')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .where('action', '=', 'governance.external_share_expiry_policy.update')
            .execute()
        ).length,
        outboxCount: (
          await tx
            .selectFrom('outbox_events')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .where('event_type', '=', 'governance.external_share_expiry_policy.update')
            .execute()
        ).length,
      }));
      const noOpRes = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'required', maxDays: null, expectedVersion: applied.version },
      });
      expect(noOpRes.status).toBe(200);
      const noOpJson = (await noOpRes.json()) as { changed: boolean; version: string; changeHistoryId: string | null };
      expect(noOpJson.changed).toBe(false);
      expect(noOpJson.version).toBe(applied.version);
      expect(noOpJson.changeHistoryId).toBeNull();
      const afterNoOp = await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => ({
        histCount: (
          await tx.selectFrom('tenant_policy_change_history').select('id').where('tenant_id', '=', ctx.tenantId).execute()
        ).length,
        auditCount: (
          await tx
            .selectFrom('audit_logs')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .where('action', '=', 'governance.external_share_expiry_policy.update')
            .execute()
        ).length,
        outboxCount: (
          await tx
            .selectFrom('outbox_events')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .where('event_type', '=', 'governance.external_share_expiry_policy.update')
            .execute()
        ).length,
      }));
      expect(afterNoOp).toEqual(beforeNoOp);

      // Missing tenant_policies fails closed (503) for external share creation
      const missingCtx = await seedTenantWithUsers({ includePolicy: false });
      const failClosedRes = await missingCtx.webFetch(missingCtx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'folder',
          targetId: missingCtx.folderId,
          granteeType: 'user',
          granteeId: missingCtx.guestId,
          role: 'viewer',
          expiresAt: new Date(Date.now() + 7 * DAY_MS).toISOString(),
        },
      });
      expect(failClosedRes.status).toBe(503);
      expect(((await failClosedRes.json()) as { code: string }).code).toBe(
        'EXTERNAL_SHARE_POLICY_UNAVAILABLE'
      );
    });

    it('P1-02 & P2-03 & P2-04: rejects stale impactDigest on concurrent share insert (409 IMPACT_CHANGED), bumps user/tenant epochs & sync_changes on bulk apply, and uses post-lock timestamp', async () => {
      const ctx = await seedTenantWithUsers();
      // Relax to optional first
      const toOpt = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'optional', maxDays: null, reason: 'enable optional', expectedVersion: '1' },
      });
      expect(toOpt.status).toBe(200);

      // Grant initial guest share without expiry
      const firstPermRes = await ctx.webFetch(ctx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'folder',
          targetId: ctx.folderId,
          granteeType: 'user',
          granteeId: ctx.guestId,
          role: 'viewer',
        },
      });
      expect(firstPermRes.status).toBe(201);
      const firstPerm = (await firstPermRes.json()) as { id: string };

      // Preview switching to required + maxDays=14
      const preview1 = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: ctx.sysAdminUser,
        mode: 'required',
        maxDays: 14,
      });
      expect(preview1.totalAffectedCount).toBe(1);

      // Concurrent 2nd write adds another guest share on a new file without changing tenant_policies.version
      const file2Id = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: file2Id,
            tenant_id: ctx.tenantId,
            folder_id: ctx.folderId,
            name: 'second-report.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '10',
            upload_state: 'active',
            classification: 'internal',
            created_by: ctx.ownerId,
            updated_by: ctx.ownerId,
          })
          .execute();
      });
      expect(
        (
          await ctx.webFetch(ctx.ownerId, '/api/permissions', {
            method: 'POST',
            body: {
              targetType: 'file',
              targetId: file2Id,
              granteeType: 'user',
              granteeId: ctx.guestId,
              role: 'viewer',
            },
          })
        ).status
      ).toBe(201);

      // Apply with stale impactDigest MUST fail 409 IMPACT_CHANGED with zero DB mutation
      const staleApply = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: {
          mode: 'required',
          maxDays: 14,
          backfillExpiresAt: new Date(Date.now() + 7 * DAY_MS).toISOString(),
          expectedVersion: '2',
          expectedImpactDigest: preview1.impactDigest,
        },
      });
      expect(staleApply.status).toBe(409);
      expect(((await staleApply.json()) as { code: string }).code).toBe('IMPACT_CHANGED');

      // Verify zero mutation from rejected apply
      const afterStale = await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        const tp = await tx
          .selectFrom('tenant_policies')
          .select(['external_share_expiry_mode', 'version'])
          .where('tenant_id', '=', ctx.tenantId)
          .executeTakeFirstOrThrow();
        const p = await tx
          .selectFrom('permissions')
          .select('expires_at')
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', firstPerm.id)
          .executeTakeFirstOrThrow();
        return { tp, p };
      });
      expect(afterStale.tp.external_share_expiry_mode).toBe('optional');
      expect(String(afterStale.tp.version)).toBe('2');
      expect(afterStale.p.expires_at).toBeNull();

      // Capture guest epoch + sync_changes cursor before real apply
      const preEpochs = await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        const u = await tx
          .selectFrom('users')
          .select('permission_epoch')
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', ctx.guestId)
          .executeTakeFirstOrThrow();
        const t = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', ctx.tenantId)
          .executeTakeFirstOrThrow();
        const seqRes = await sql<{ seq: string }>`
          SELECT COALESCE(MAX(seq), 0)::text AS seq FROM sync_changes WHERE tenant_id = ${ctx.tenantId}
        `.execute(tx);
        return {
          userEpoch: BigInt(u.permission_epoch),
          tenantEpoch: BigInt(t.authz_epoch),
          maxSeq: BigInt(seqRes.rows[0]?.seq ?? '0'),
        };
      });

      // Re-preview & apply; test P2-04 post-lock timestamp by advancing a marker in onAfterLocksAcquired
      const preview2 = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: ctx.sysAdminUser,
        mode: 'required',
        maxDays: 14,
      });
      expect(preview2.totalAffectedCount).toBe(2);
      const beforeCallMs = Date.now();
      let afterLockMs = 0;
      const applied = await updateExternalShareExpiryPolicy(dbHandle.db, {
        user: ctx.sysAdminUser,
        expectedVersion: '2',
        expectedImpactDigest: preview2.impactDigest,
        mode: 'required',
        maxDays: 14,
        backfillExpiresAt: new Date(beforeCallMs + 10 * DAY_MS),
        onAfterLocksAcquired: async () => {
          await new Promise((r) => setTimeout(r, 80));
          const tsRes = await sql<{ ts: Date }>`SELECT clock_timestamp() AS ts`.execute(
            dbHandle.db
          );
          afterLockMs = new Date(tsRes.rows[0]!.ts).getTime();
        },
      });
      expect(new Date(applied.updatedAt).getTime()).toBeGreaterThanOrEqual(afterLockMs);

      // P2-03: verify user permission_epoch, tenant authz_epoch, and sync_changes were all updated
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        const u = await tx
          .selectFrom('users')
          .select('permission_epoch')
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', ctx.guestId)
          .executeTakeFirstOrThrow();
        const t = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', ctx.tenantId)
          .executeTakeFirstOrThrow();
        expect(BigInt(u.permission_epoch)).toBeGreaterThan(preEpochs.userEpoch);
        expect(BigInt(t.authz_epoch)).toBeGreaterThan(preEpochs.tenantEpoch);
        const newChanges = await tx
          .selectFrom('sync_changes')
          .select(['entity_type', 'entity_id', 'action'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('seq', '>', preEpochs.maxSeq.toString())
          .where('entity_type', '=', 'permission')
          .execute();
        expect(newChanges.length).toBeGreaterThanOrEqual(2);
      });
    });

    it('P2-01 & P2-05 & P2-06 & P2-07: covers role-only update under disabled, required maxDays relaxation reason, discriminating restore/purge expiry checks, notes/timeline/sync delta/search COUNT/DELETE lifecycle', async () => {
      const ctx = await seedTenantWithUsers();
      const keptExpiry = new Date(Date.now() + 20 * DAY_MS);

      // Grant guest editor with expiry + check `required / 7d -> required / null` requires reason (P2-05)
      const setMax7 = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'required', maxDays: 7, expectedVersion: '1' },
      });
      expect(setMax7.status).toBe(200);

      const relaxMaxNoReason = await ctx.webFetch(
        ctx.sysAdminId,
        '/api/admin/external-share-expiry',
        {
          method: 'PATCH',
          body: { mode: 'required', maxDays: null, expectedVersion: '2' },
        }
      );
      expect(relaxMaxNoReason.status).toBe(400);
      expect(((await relaxMaxNoReason.json()) as { code: string }).code).toBe(
        'POLICY_CHANGE_REASON_REQUIRED'
      );

      const maxRelaxReason = 'MAX-DAYS-RELAX-SECRET-445566';
      const relaxBefore = await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => ({
        auditCount: (
          await tx
            .selectFrom('audit_logs')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .where('action', '=', 'governance.external_share_expiry_policy.update')
            .execute()
        ).length,
        outboxCount: (
          await tx
            .selectFrom('outbox_events')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .where('event_type', '=', 'governance.external_share_expiry_policy.update')
            .execute()
        ).length,
      }));
      const relaxMaxOk = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'required', maxDays: null, reason: maxRelaxReason, expectedVersion: '2' },
      });
      expect(relaxMaxOk.status).toBe(200);
      const relaxMaxJson = (await relaxMaxOk.json()) as { changeHistoryId: string };
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        const hist = await tx
          .selectFrom('tenant_policy_change_history')
          .select('reason')
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', relaxMaxJson.changeHistoryId)
          .executeTakeFirstOrThrow();
        expect(hist.reason).toBe(maxRelaxReason);
        const audits = await tx
          .selectFrom('audit_logs')
          .select(['id', 'operation_id', 'metadata_json'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('action', '=', 'governance.external_share_expiry_policy.update')
          .orderBy('created_at', 'desc')
          .execute();
        const outboxes = await tx
          .selectFrom('outbox_events')
          .select(['id', 'operation_id', 'payload_json'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('event_type', '=', 'governance.external_share_expiry_policy.update')
          .orderBy('created_at', 'desc')
          .execute();
        // R2-P2-05: Assert exact cardinality (+1 audit & +1 outbox) and correlated operation_id
        expect(audits.length).toBe(relaxBefore.auditCount + 1);
        expect(outboxes.length).toBe(relaxBefore.outboxCount + 1);
        const matchedAudit = audits.find(
          (a) =>
            (a.metadata_json as { changeHistoryId?: string } | null)?.changeHistoryId ===
            relaxMaxJson.changeHistoryId
        );
        expect(matchedAudit).toBeDefined();
        expect(matchedAudit?.operation_id).toBeTruthy();
        const matchedOutbox = outboxes.find(
          (o) => o.operation_id === matchedAudit?.operation_id
        );
        expect(matchedOutbox).toBeDefined();
        for (const a of audits) {
          expect(JSON.stringify(a.metadata_json)).not.toContain(maxRelaxReason);
        }
        for (const o of outboxes) {
          expect(JSON.stringify(o.payload_json)).not.toContain(maxRelaxReason);
        }
      });

      // Grant guest editor permission on folder with keptExpiry
      const grantRes = await ctx.webFetch(ctx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'folder',
          targetId: ctx.folderId,
          granteeType: 'user',
          granteeId: ctx.guestId,
          role: 'editor',
          expiresAt: keptExpiry.toISOString(),
        },
      });
      expect(grantRes.status).toBe(201);
      const grantJson = (await grantRes.json()) as { id: string; version: number };

      // Create a Nobita note inside shared folder as owner
      const noteRes = await ctx.webFetch(ctx.ownerId, '/api/notes', {
        method: 'POST',
        body: {
          folderId: ctx.folderId,
          name: 'Shared Note',
          idempotencyKey: `note-${crypto.randomUUID()}`,
        },
      });
      expect(noteRes.status).toBe(201);
      const noteFileId = ((await noteRes.json()) as { file: { id: string } }).file.id;

      // Before expiry: guest can read note, read timeline, post participant comment, and search with COUNT parity
      expect((await ctx.webFetch(ctx.guestId, `/api/notes/${noteFileId}`)).status).toBe(200);
      expect((await ctx.webFetch(ctx.guestId, `/api/items/file/${ctx.fileId}/timeline`)).status).toBe(200);
      const commentBefore = await ctx.webFetch(
        ctx.guestId,
        `/api/items/file/${ctx.fileId}/timeline/comments`,
        {
          method: 'POST',
          body: {
            submissionId: `sub-${crypto.randomUUID()}`,
            audience: 'participants',
            body: { format: 'plain', text: 'guest comment before expiry' },
          },
        }
      );
      expect(commentBefore.status).toBe(200);

      const oltpSearchBefore = await ctx.testAuthFetch(
        ctx.guestId,
        '/v1/oltp/files/search?q=quarterly&includeTotalCount=true'
      );
      expect(oltpSearchBefore.status).toBe(200);
      const searchBeforeBody = (await oltpSearchBefore.json()) as {
        items: Array<{ id: string }>;
        totalCount: number;
      };
      expect(searchBeforeBody.totalCount).toBe(1);
      expect(searchBeforeBody.items.map((i) => i.id)).toContain(ctx.fileId);

      // Switch to disabled (requires reason; MUST preserve existing keptExpiry intact!)
      const secretReason = 'SWITCH-DISABLED-SECRET-987654';
      const disableRes = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'disabled', maxDays: null, reason: secretReason, expectedVersion: '3' },
      });
      expect(disableRes.status).toBe(200);
      const afterDisablePerm = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select('expires_at')
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', grantJson.id)
          .executeTakeFirstOrThrow()
      );
      expect(afterDisablePerm.expires_at?.toISOString()).toBe(keptExpiry.toISOString());

      // P2-01 + R2-P2-05: Role-only updates (PATCH and POST omitting expiresAt) succeed under `disabled`,
      // preserve expires_at, AND emit exactly 1 correlated audit_log + outbox_event on PATCH!
      const patchAuditBefore = await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => ({
        auditCount: (
          await tx
            .selectFrom('audit_logs')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .where('action', '=', 'permission.updated')
            .execute()
        ).length,
        outboxCount: (
          await tx
            .selectFrom('outbox_events')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .where('event_type', '=', 'permission.updated')
            .execute()
        ).length,
      }));
      const patchRoleOnly = await ctx.webFetch(ctx.ownerId, `/api/permissions/${grantJson.id}`, {
        method: 'PATCH',
        body: { role: 'viewer', expectedVersion: grantJson.version },
      });
      expect(patchRoleOnly.status).toBe(200);
      const v2 = ((await patchRoleOnly.json()) as { version: number }).version;
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        const audits = await tx
          .selectFrom('audit_logs')
          .select(['operation_id', 'metadata_json'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('action', '=', 'permission.updated')
          .execute();
        const outboxes = await tx
          .selectFrom('outbox_events')
          .select(['operation_id', 'payload_json'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('event_type', '=', 'permission.updated')
          .execute();
        expect(audits.length).toBe(patchAuditBefore.auditCount + 1);
        expect(outboxes.length).toBe(patchAuditBefore.outboxCount + 1);
        const latestAudit = audits.find(
          (a) =>
            (a.metadata_json as { permissionId?: string; role?: string } | null)?.permissionId ===
              grantJson.id &&
            (a.metadata_json as { role?: string } | null)?.role === 'viewer'
        );
        expect(latestAudit?.operation_id).toBeTruthy();
        const matchedOutbox = outboxes.find((o) => o.operation_id === latestAudit?.operation_id);
        expect(matchedOutbox).toBeDefined();
        expect((matchedOutbox?.payload_json as { permissionId?: string; role?: string } | null)).toMatchObject({
          permissionId: grantJson.id,
          role: 'viewer',
        });
        expect(JSON.stringify(latestAudit?.metadata_json)).not.toContain(maxRelaxReason);
        expect(JSON.stringify(latestAudit?.metadata_json)).not.toContain(secretReason);
        expect(JSON.stringify(matchedOutbox?.payload_json)).not.toContain(maxRelaxReason);
        expect(JSON.stringify(matchedOutbox?.payload_json)).not.toContain(secretReason);
      });

      const postRoleOnly = await ctx.webFetch(ctx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'folder',
          targetId: ctx.folderId,
          granteeType: 'user',
          granteeId: ctx.guestId,
          role: 'editor',
          expectedPermissionId: grantJson.id,
          expectedVersion: v2,
        },
      });
      expect(postRoleOnly.status).toBe(200);
      const preservedPerm = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select('expires_at')
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', grantJson.id)
          .executeTakeFirstOrThrow()
      );
      expect(preservedPerm.expires_at?.toISOString()).toBe(keptExpiry.toISOString());

      // R2-P2-02: Issue delivery ticket AFTER both role-only updates and confirm it reauthorizes BEFORE expiry.
      const ticketBefore = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        issueDeliveryTicket(tx, ctx.guestUser, {
          fileId: ctx.fileId,
          intent: 'preview',
          gatewayBaseUrl: 'http://127.0.0.1:18080',
          ticketSecret: TICKET_SECRET,
        })
      );
      if ('denied' in ticketBefore) throw new Error('expected ticket');
      const reauthBefore = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        reauthorizeDelivery(tx, {
          ticketJti: ticketBefore.jti,
          tenantId: ctx.tenantId,
          actorId: ctx.guestId,
          fileId: ctx.fileId,
          fileVersion: ticketBefore.fileVersion,
          authzEpoch: ticketBefore.authzEpoch,
          intent: 'preview',
        })
      );
      expect(reauthBefore.allowed).toBe(true);

      // R2-P1-02 + R2-P2-02: Capture sync bootstrap, emit a real change, confirm guest sees it before expiry,
      // then naturally expire via SQL (zero other DB writes) and verify delta returns resetRequired: true!
      const syncBootBefore = await ctx.webFetch(ctx.guestId, '/api/sync/bootstrap');
      expect(syncBootBefore.status).toBe(200);
      const bootJson = (await syncBootBefore.json()) as {
        currentSeq: number;
        authzEpoch: string;
        rootFolders: Array<{ id: string }>;
      };
      expect(bootJson.rootFolders.map((f) => f.id)).toContain(ctx.folderId);

      // Emit an observable sync event while grant is active
      const liveFolderRes = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: ctx.tenantId,
          actorId: ctx.ownerId,
          actorEmail: ctx.ownerUser.email,
          name: 'ObservableChild',
          parentId: ctx.folderId,
          classification: 'internal',
        })
      );
      const syncDeltaBefore = await ctx.webFetch(
        ctx.guestId,
        `/api/sync/delta?sinceSeq=${bootJson.currentSeq}&authzEpoch=${encodeURIComponent(bootJson.authzEpoch)}`
      );
      expect(syncDeltaBefore.status).toBe(200);
      const deltaBeforeJson = (await syncDeltaBefore.json()) as {
        resetRequired: boolean;
        nextSeq: number;
        authzEpoch: string;
        changes: Array<{ entityId?: string }>;
      };
      expect(deltaBeforeJson.resetRequired).toBe(false);
      expect(deltaBeforeJson.changes.map((c) => c.entityId)).toContain(liveFolderRes.folderId);

      // Natural expiry: direct timestamp flip ONLY (no epoch bump, no sync_changes write)
      await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        tx
          .updateTable('permissions')
          .set({ expires_at: new Date(Date.now() - 1000) })
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', grantJson.id)
          .execute()
      );

      expect((await ctx.webFetch(ctx.guestId, `/api/files/${ctx.fileId}`)).status).toBe(404);
      expect((await ctx.webFetch(ctx.guestId, `/api/notes/${noteFileId}`)).status).toBe(403);
      expect((await ctx.webFetch(ctx.guestId, `/api/items/file/${ctx.fileId}/timeline`)).status).toBe(403);
      expect(
        (
          await ctx.webFetch(ctx.guestId, `/api/items/file/${ctx.fileId}/timeline/comments`, {
            method: 'POST',
            body: {
              submissionId: `sub-after-${crypto.randomUUID()}`,
              audience: 'participants',
              body: { format: 'plain', text: 'must be blocked' },
            },
          })
        ).status
      ).toBe(403);

      const oltpSearchAfter = await ctx.testAuthFetch(
        ctx.guestId,
        '/v1/oltp/files/search?q=quarterly&includeTotalCount=true'
      );
      expect(oltpSearchAfter.status).toBe(200);
      const searchAfterBody = (await oltpSearchAfter.json()) as {
        items: Array<{ id: string }>;
        totalCount: number;
      };
      expect(searchAfterBody.totalCount).toBe(0);
      expect(searchAfterBody.items).toHaveLength(0);

      // Web sync delta detects natural expiry via resolveAuthzEpoch and returns resetRequired: true!
      const syncDeltaAfter = await ctx.webFetch(
        ctx.guestId,
        `/api/sync/delta?sinceSeq=${deltaBeforeJson.nextSeq}&authzEpoch=${encodeURIComponent(deltaBeforeJson.authzEpoch)}`
      );
      expect(syncDeltaAfter.status).toBe(200);
      const deltaAfterJson = (await syncDeltaAfter.json()) as {
        resetRequired: boolean;
        authzEpoch: string;
        changes: Array<{ itemId?: string }>;
      };
      expect(deltaAfterJson.resetRequired).toBe(true);
      expect(deltaAfterJson.authzEpoch).not.toBe(deltaBeforeJson.authzEpoch);
      expect(deltaAfterJson.changes).toHaveLength(0);

      // Re-bootstrap omits the expired folder completely
      const syncBootAfter = await ctx.webFetch(ctx.guestId, '/api/sync/bootstrap');
      expect(syncBootAfter.status).toBe(200);
      const bootAfterJson = (await syncBootAfter.json()) as {
        rootFolders: Array<{ id: string }>;
      };
      expect(bootAfterJson.rootFolders.map((f) => f.id)).not.toContain(ctx.folderId);

      // sync-repository getSyncDelta also denies after natural expiry
      await expect(
        withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
          getSyncDelta(tx, ctx.guestUser, {
            folderId: ctx.folderId,
            sinceSeq: bootJson.currentSeq,
            clientAuthzEpoch: bootJson.authzEpoch,
          })
        )
      ).rejects.toMatchObject({ status: 403 });

      // Pre-expiry delivery ticket fails with AUTHZ_EPOCH_STALE, AND even with the refreshed epoch it fails on access check!
      const reauthAfterStale = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        reauthorizeDelivery(tx, {
          ticketJti: ticketBefore.jti,
          tenantId: ctx.tenantId,
          actorId: ctx.guestId,
          fileId: ctx.fileId,
          fileVersion: ticketBefore.fileVersion,
          authzEpoch: ticketBefore.authzEpoch,
          intent: 'preview',
        })
      );
      expect(reauthAfterStale.allowed).toBe(false);
      expect((reauthAfterStale as { code?: string }).code).toBe('AUTHZ_EPOCH_STALE');

      const refreshedEpoch = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        resolveAuthzEpoch(tx, ctx.tenantId, ctx.guestId)
      );
      const reauthAfterFreshEpoch = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        reauthorizeDelivery(tx, {
          ticketJti: ticketBefore.jti,
          tenantId: ctx.tenantId,
          actorId: ctx.guestId,
          fileId: ctx.fileId,
          fileVersion: ticketBefore.fileVersion,
          authzEpoch: refreshedEpoch,
          intent: 'preview',
        })
      );
      expect(reauthAfterFreshEpoch.allowed).toBe(false);
      expect((reauthAfterFreshEpoch as { code?: string }).code).not.toBe('AUTHZ_EPOCH_STALE');

      // P2-06: Discriminating restore/purge grant tests (true BEFORE expiry -> false AFTER expiry)
      const purgeFolder = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: ctx.tenantId,
          actorId: ctx.ownerId,
          actorEmail: ctx.ownerUser.email,
          name: 'PurgeFolder',
          parentId: null,
          classification: 'internal',
        })
      );
      const memberPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: memberPermId,
            tenant_id: ctx.tenantId,
            target_type: 'folder',
            target_id: purgeFolder.folderId,
            grantee_type: 'user',
            grantee_id: ctx.memberId,
            role: 'co_owner',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: ctx.ownerId,
          })
          .execute();
      });
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        expect(
          await hasTrashedFolderPurgeGrantInTx(tx, ctx.tenantId, ctx.memberId, purgeFolder.folderId)
        ).toBe(true);
        expect(
          await hasTrashedTrashRestoreGrantInTx(tx, ctx.tenantId, ctx.memberId, {
            targetType: 'folder',
            targetId: purgeFolder.folderId,
            folderId: purgeFolder.folderId,
          })
        ).toBe(true);
      });
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .updateTable('permissions')
          .set({ expires_at: new Date(Date.now() - 1000) })
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', memberPermId)
          .execute();
      });
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        expect(
          await hasTrashedFolderPurgeGrantInTx(tx, ctx.tenantId, ctx.memberId, purgeFolder.folderId)
        ).toBe(false);
        expect(
          await hasTrashedTrashRestoreGrantInTx(tx, ctx.tenantId, ctx.memberId, {
            targetType: 'folder',
            targetId: purgeFolder.folderId,
            folderId: purgeFolder.folderId,
          })
        ).toBe(false);
      });

      // DELETE /api/permissions/:id revokes early and blocks next request immediately
      const revokeMemberRes = await ctx.webFetch(ctx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'folder',
          targetId: ctx.folderId,
          granteeType: 'user',
          granteeId: ctx.memberId,
          role: 'viewer',
        },
      });
      expect(revokeMemberRes.status).toBe(201);
      const revPerm = (await revokeMemberRes.json()) as { id: string; version: number };
      expect((await ctx.webFetch(ctx.memberId, `/api/files/${ctx.fileId}`)).status).toBe(200);
      expect(
        (
          await ctx.webFetch(
            ctx.ownerId,
            `/api/permissions/${revPerm.id}?expectedVersion=${revPerm.version}`,
            { method: 'DELETE' }
          )
        ).status
      ).toBe(200);
      expect((await ctx.webFetch(ctx.memberId, `/api/files/${ctx.fileId}`)).status).toBe(404);
    });

    it('P1-03 & P2-07: serializes real Draflow external_partner share_allow approval commits with concurrent policy tightening and enforces exact cutoff clamping', async () => {
      const ctx = await seedTenantWithUsers();
      // Configure optional + maxDays=90 so Draflow can initially accept 48h or null expiry
      const toOpt = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'optional', maxDays: 90, reason: 'Draflow test', expectedVersion: '1' },
      });
      expect(toOpt.status).toBe(200);

      // Publish rule & approval workflow for share_allow
      const ruleRes = await ctx.testAuthFetch(ctx.secAdminId, '/v1/oltp/governance/rules', {
        method: 'POST',
        body: {
          rule: {
            schema: RULE_SCHEMA,
            schemaVersion: 1,
            id: 'rule-ext-share',
            revision: 1,
            semanticsVersion: SEMANTICS_STRICT_1,
            title: 'External Share Rule v1',
            inputSchema: {
              id: 'gov-input',
              revision: 1,
              fields: {
                classification: { type: 'string', required: true, nullable: false },
              },
            },
            when: { field: 'classification', op: 'eq', value: 'internal' },
          },
        },
      });
      expect(ruleRes.status).toBe(201);
      const wfRes = await ctx.testAuthFetch(ctx.secAdminId, '/v1/oltp/governance/workflows', {
        method: 'POST',
        body: {
          definitionId: 'wf-ext-share',
          revision: 1,
          name: 'External Share Approval v1',
          triggerEvent: 'file.share_requested',
          pinnedRuleId: 'rule-ext-share',
          pinnedRuleRevision: 1,
          approvalPolicyId: 'pol-ext-share',
          approvalPolicyRevision: 1,
        },
      });
      expect(wfRes.status).toBe(201);

      // Trigger share_allow (external_partner, 48h)
      const trigRes = await ctx.testAuthFetch(ctx.ownerId, '/v1/oltp/governance/events', {
        method: 'POST',
        headers: { 'Idempotency-Key': 'ext-share-race-1' },
        body: {
          triggerEvent: 'file.share_requested',
          targetFileId: ctx.fileId,
          purpose: 'share_allow',
          actionPayload: { scope: 'external_partner', expiresInHours: 48 },
          eventFacts: { classification: 'internal' },
        },
      });
      expect(trigRes.status).toBe(201);
      const approvalId = ((await trigRes.json()) as { approval: { id: string } }).approval.id;

      // Also verify preserving an earlier expiry (12h < 24h maxDays=1) during the real-time race
      const earlierDate = new Date(Date.now() + 12 * 3600_000);
      const earlyGrantId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .insertInto('file_share_grants')
          .values({
            id: earlyGrantId,
            tenant_id: ctx.tenantId,
            file_id: ctx.fileId,
            scope: 'external_partner',
            granted_by: ctx.ownerId,
            approved_by: null,
            operation_id: crypto.randomUUID(),
            expires_at: earlierDate,
          })
          .execute();
      });

      const preTighten = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: ctx.sysAdminUser,
        mode: 'required',
        maxDays: 1,
      });

      // Run concurrent Draflow approval commit and policy tightening (maxDays=1)
      const [approveRes, tightenResult] = await Promise.all([
        ctx.testAuthFetch(ctx.secAdminId, `/v1/oltp/governance/approvals/${approvalId}/decide`, {
          method: 'POST',
          body: { decision: 'approved', expectedTargetVersion: '1' },
        }),
        updateExternalShareExpiryPolicy(dbHandle.db, {
          user: ctx.sysAdminUser,
          expectedVersion: '2',
          expectedImpactDigest: preTighten.impactDigest,
          mode: 'required',
          maxDays: 1,
        }).catch((err: unknown) => err),
      ]);

      expect(approveRes.status).toBe(200);
      const approveBody = (await approveRes.json()) as {
        operation: { status: string; result?: { granteeLabel?: string } };
      };
      // Valid serial outcomes:
      // 1) Policy tightened first -> approve refused (48h > 1d)
      // 2) Approve committed first -> policy tighten saw IMPACT_CHANGED (409)
      if (approveBody.operation.status === 'refused') {
        expect((tightenResult as { mode?: string }).mode).toBe('required');
      } else {
        expect(approveBody.operation.status).toBe('committed');
        expect((tightenResult as { code?: string }).code).toBe('IMPACT_CHANGED');

        // Re-preview after Draflow won the race: the committed 48h grant must appear and be clamped on retry
        const retryPreview = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
          user: ctx.sysAdminUser,
          mode: 'required',
          maxDays: 1,
        });
        expect(retryPreview.affectedExceedingShareGrantsCount).toBeGreaterThanOrEqual(1);
        const beforeRetryMs = Date.now();
        const retryUpdate = await updateExternalShareExpiryPolicy(dbHandle.db, {
          user: ctx.sysAdminUser,
          expectedVersion: '2',
          expectedImpactDigest: retryPreview.impactDigest,
          mode: 'required',
          maxDays: 1,
        });
        expect(retryUpdate.mode).toBe('required');
        const clampedGrant = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
          tx
            .selectFrom('file_share_grants')
            .select(['id', 'expires_at'])
            .where('tenant_id', '=', ctx.tenantId)
            .where('file_id', '=', ctx.fileId)
            .where('id', '!=', earlyGrantId)
            .executeTakeFirstOrThrow()
        );
        expect(clampedGrant.expires_at).not.toBeNull();
        expect(clampedGrant.expires_at!.getTime()).toBeLessThanOrEqual(
          beforeRetryMs + 24 * 3600_000 + 5_000
        );
      }

      // Earlier 12h grant MUST never be extended
      const earlyRow = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        tx
          .selectFrom('file_share_grants')
          .select('expires_at')
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', earlyGrantId)
          .executeTakeFirstOrThrow()
      );
      expect(earlyRow.expires_at?.toISOString()).toBe(earlierDate.toISOString());

      // Verify cross-tenant RLS + group-guest fail-closed + SCIM rejection
      const ctxB = await seedTenantWithUsers();
      await expect(
        withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
          await tx
            .insertInto('permissions')
            .values({
              id: crypto.randomUUID(),
              tenant_id: ctx.tenantId,
              target_type: 'folder',
              target_id: ctx.folderId,
              grantee_type: 'group',
              grantee_id: ctx.internalGroupId,
              role: 'viewer',
              version: '1',
              expires_at: null,
              granted_by: ctx.ownerId,
            })
            .execute();
          await assertGroupCanAddGuestInTx(tx, ctx.tenantId, ctx.internalGroupId);
        })
      ).rejects.toMatchObject({ code: 'GROUP_HAS_NON_EXPIRING_PERMISSIONS', status: 409 });

      expect(
        await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
          isGroupContainingExternalGuestsInTx(tx, ctx.tenantId, ctx.guestGroupId)
        )
      ).toBe(true);

      const createdScim = await createScimToken(dbHandle.db, ctx.sysAdminUser, {
        name: 'test-scim',
        idpIssuer: 'https://idp.example.test',
      });
      const scimPatchRes = await ctx.app.fetch(
        new Request(`http://127.0.0.1/scim/v2/Groups/${ctx.internalGroupId}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${createdScim.token}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({
            schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
            Operations: [{ op: 'add', path: 'members', value: [{ value: ctx.guestId }] }],
          }),
        })
      );
      expect(scimPatchRes.status).toBe(400);

      // R2-P2-03: Positive two-tenant FORCE RLS isolation on tenant_policy_change_history
      const ctxBReason = 'TENANT-B-HISTORY-SECRET-112233';
      const ctxBUpdate = await ctxB.webFetch(ctxB.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'optional', maxDays: 30, reason: ctxBReason, expectedVersion: '1' },
      });
      expect(ctxBUpdate.status).toBe(200);
      const ctxBHistoryId = ((await ctxBUpdate.json()) as { changeHistoryId: string }).changeHistoryId;

      const ctxAReason = 'TENANT-A-HISTORY-SECRET-445566';
      const ctxAUpdate = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'optional', maxDays: 30, reason: ctxAReason, expectedVersion: '3' },
      });
      expect(ctxAUpdate.status).toBe(200);
      const ctxAHistoryId = ((await ctxAUpdate.json()) as { changeHistoryId: string }).changeHistoryId;

      // Positive same-tenant reads in BOTH directions
      const aOwnHist = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        tx.selectFrom('tenant_policy_change_history').select(['id', 'tenant_id']).execute()
      );
      expect(aOwnHist.map((r) => r.id)).toContain(ctxAHistoryId);
      expect(aOwnHist.every((r) => r.tenant_id === ctx.tenantId)).toBe(true);
      expect(aOwnHist.map((r) => r.id)).not.toContain(ctxBHistoryId);

      const bOwnHist = await withTenantTransaction(dbHandle.db, ctxB.tenantId, (tx) =>
        tx.selectFrom('tenant_policy_change_history').select(['id', 'tenant_id']).execute()
      );
      expect(bOwnHist.map((r) => r.id)).toContain(ctxBHistoryId);
      expect(bOwnHist.every((r) => r.tenant_id === ctxB.tenantId)).toBe(true);
      expect(bOwnHist.map((r) => r.id)).not.toContain(ctxAHistoryId);

      // Filtered cross-tenant queries in both directions return 0 rows
      const aReadsB = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        tx
          .selectFrom('tenant_policy_change_history')
          .select('id')
          .where('tenant_id', '=', ctxB.tenantId)
          .execute()
      );
      expect(aReadsB).toHaveLength(0);
      const bReadsA = await withTenantTransaction(dbHandle.db, ctxB.tenantId, (tx) =>
        tx
          .selectFrom('tenant_policy_change_history')
          .select('id')
          .where('tenant_id', '=', ctx.tenantId)
          .execute()
      );
      expect(bReadsA).toHaveLength(0);

      // Missing tenant context returns 0 rows
      const noCtxHist = await dbHandle.db
        .selectFrom('tenant_policy_change_history')
        .select('id')
        .execute();
      expect(noCtxHist).toHaveLength(0);
      const policyB = await getExternalShareExpiryPolicy(dbHandle.db, { user: ctxB.sysAdminUser });
      expect(policyB.mode).toBe('optional');
    });

    it('R2-P1-01 & R2-P2-03 & R2-P2-04 & R2-P2-05: enforces durable permanent owner continuity, exact cutoff clamping, scale-safe bulk apply (>500 perms & 70k ANY array), and outbox-capacity rollback', async () => {
      const ctx = await seedTenantWithUsers();
      // 1) Switch to optional so owner expiry tests isolate LAST_OWNER_LOCKOUT rather than mode errors
      const optRes = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'optional', maxDays: 90, reason: 'Owner continuity test', expectedVersion: '1' },
      });
      expect(optRes.status).toBe(200);

      // Locate sole permanent owner permission on ctx.folderId
      const ownerPerm = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select(['id', 'version'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('target_type', '=', 'folder')
          .where('target_id', '=', ctx.folderId)
          .where('grantee_id', '=', ctx.ownerId)
          .where('role', '=', 'owner')
          .executeTakeFirstOrThrow()
      );
      const futureIso = new Date(Date.now() + 7 * DAY_MS).toISOString();

      // POST & PATCH setting expiresAt on sole permanent owner -> 409 LAST_OWNER_LOCKOUT
      const postExpireOwner = await ctx.webFetch(ctx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'folder',
          targetId: ctx.folderId,
          granteeType: 'user',
          granteeId: ctx.ownerId,
          role: 'owner',
          expiresAt: futureIso,
          expectedPermissionId: ownerPerm.id,
          expectedVersion: Number(ownerPerm.version),
        },
      });
      expect(postExpireOwner.status).toBe(409);
      expect(((await postExpireOwner.json()) as { code: string }).code).toBe('LAST_OWNER_LOCKOUT');

      const patchExpireOwner = await ctx.webFetch(
        ctx.ownerId,
        `/api/permissions/${ownerPerm.id}`,
        {
          method: 'PATCH',
          body: { expiresAt: futureIso, expectedVersion: Number(ownerPerm.version) },
        }
      );
      expect(patchExpireOwner.status).toBe(409);
      expect(((await patchExpireOwner.json()) as { code: string }).code).toBe('LAST_OWNER_LOCKOUT');

      // co_owner attempting PATCH expiresAt on owner permission (omitting role) -> 403 FORBIDDEN
      const coOwnerRes = await ctx.webFetch(ctx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'folder',
          targetId: ctx.folderId,
          granteeType: 'user',
          granteeId: ctx.memberId,
          role: 'co_owner',
        },
      });
      expect(coOwnerRes.status).toBe(201);
      const coOwnerPerm = (await coOwnerRes.json()) as { id: string; version: number };
      const coOwnerAttempt = await ctx.webFetch(
        ctx.memberId,
        `/api/permissions/${ownerPerm.id}`,
        {
          method: 'PATCH',
          body: { expiresAt: futureIso, expectedVersion: Number(ownerPerm.version) },
        }
      );
      expect(coOwnerAttempt.status).toBe(403);

      // Adding a FINITE-expiry second owner does NOT allow deleting the last permanent owner!
      const expiringOwnerRes = await ctx.webFetch(ctx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'folder',
          targetId: ctx.folderId,
          granteeType: 'user',
          granteeId: ctx.sysAdminId,
          role: 'owner',
          expiresAt: futureIso,
        },
      });
      expect(expiringOwnerRes.status).toBe(201);
      const expOwnerJson = (await expiringOwnerRes.json()) as { id: string; version: number };

      const deleteLastPermanent = await ctx.webFetch(
        ctx.ownerId,
        `/api/permissions/${ownerPerm.id}?expectedVersion=${ownerPerm.version}`,
        { method: 'DELETE' }
      );
      expect(deleteLastPermanent.status).toBe(409);
      expect(((await deleteLastPermanent.json()) as { code: string }).code).toBe(
        'LAST_OWNER_LOCKOUT'
      );

      // Deleting the expiring owner while permanent owner remains succeeds (200)
      const deleteExpiringOwner = await ctx.webFetch(
        ctx.ownerId,
        `/api/permissions/${expOwnerJson.id}?expectedVersion=${expOwnerJson.version}`,
        { method: 'DELETE' }
      );
      expect(deleteExpiringOwner.status).toBe(200);

      // Bulk backfill on a folder whose ONLY permanent owner is an external-guest-containing group -> 409 LAST_OWNER_LOCKOUT
      const grpOwnedFolderId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .insertInto('folders')
          .values({
            id: grpOwnedFolderId,
            tenant_id: ctx.tenantId,
            parent_id: null,
            name: 'GroupOwnedOnly',
            depth: 0,
            classification: 'internal',
            created_by: ctx.sysAdminId,
          })
          .execute();
        await tx
          .insertInto('folder_closures')
          .values({
            tenant_id: ctx.tenantId,
            ancestor_id: grpOwnedFolderId,
            descendant_id: grpOwnedFolderId,
            depth: 0,
          })
          .execute();
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: ctx.tenantId,
            target_type: 'folder',
            target_id: grpOwnedFolderId,
            grantee_type: 'group',
            grantee_id: ctx.guestGroupId,
            role: 'owner',
            version: '1',
            expires_at: null,
            granted_by: ctx.sysAdminId,
          })
          .execute();
      });
      const bulkPreviewBlocked = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: ctx.sysAdminUser,
        mode: 'required',
        maxDays: 7,
      });
      await expect(
        updateExternalShareExpiryPolicy(dbHandle.db, {
          user: ctx.sysAdminUser,
          expectedVersion: '2',
          expectedImpactDigest: bulkPreviewBlocked.impactDigest,
          mode: 'required',
          maxDays: 7,
          backfillExpiresAt: new Date(Date.now() + 3 * DAY_MS),
        })
      ).rejects.toMatchObject({ code: 'LAST_OWNER_LOCKOUT', status: 409 });

      // Add a permanent internal member owner -> bulk backfill succeeds!
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: ctx.tenantId,
            target_type: 'folder',
            target_id: grpOwnedFolderId,
            grantee_type: 'user',
            grantee_id: ctx.memberId,
            role: 'owner',
            version: '1',
            expires_at: null,
            granted_by: ctx.sysAdminId,
          })
          .execute();
      });

      // 2) R2-P2-05 & R3-P2-02: Outbox-capacity halt rolls back BOTH updatePermissionById (checking the
      // actual coOwnerPerm.id row!) and updateExternalShareExpiryPolicy (checking policy, history, & affected rows)!
      const permRollbackBefore = await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => ({
        perm: await tx
          .selectFrom('permissions')
          .select(['role', 'version', 'expires_at'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', coOwnerPerm.id)
          .executeTakeFirstOrThrow(),
        memberEpoch: (
          await tx
            .selectFrom('users')
            .select('permission_epoch')
            .where('tenant_id', '=', ctx.tenantId)
            .where('id', '=', ctx.memberId)
            .executeTakeFirstOrThrow()
        ).permission_epoch,
        tenantEpoch: (
          await tx
            .selectFrom('tenants')
            .select('authz_epoch')
            .where('id', '=', ctx.tenantId)
            .executeTakeFirstOrThrow()
        ).authz_epoch,
        syncCount: (
          await tx.selectFrom('sync_changes').select('seq').where('tenant_id', '=', ctx.tenantId).execute()
        ).length,
        auditCount: (
          await tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', ctx.tenantId).execute()
        ).length,
        outboxCount: (
          await tx.selectFrom('outbox_events').select('id').where('tenant_id', '=', ctx.tenantId).execute()
        ).length,
        histCount: (
          await tx
            .selectFrom('tenant_policy_change_history')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .execute()
        ).length,
        grpFolderPerm: await tx
          .selectFrom('permissions')
          .select(['version', 'expires_at'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('target_id', '=', grpOwnedFolderId)
          .where('grantee_id', '=', ctx.guestGroupId)
          .executeTakeFirstOrThrow(),
      }));
      await expect(
        updatePermissionById(
          dbHandle.db,
          { auditCapacityPolicy: { maxPendingCount: 0, enforceWriteHalt: true } },
          { user: ctx.ownerUser, ipAddress: '127.0.0.1', correlationId: 'test-halt' },
          {
            permissionId: coOwnerPerm.id,
            role: 'viewer',
            expiresAtProvided: false,
            expiresAt: null,
            expectedVersion: coOwnerPerm.version,
            idempotencyKey: crypto.randomUUID(),
          }
        )
      ).rejects.toBeInstanceOf(AuditCapacityExceededError);

      await expect(
        updateExternalShareExpiryPolicy(dbHandle.db, {
          user: ctx.sysAdminUser,
          expectedVersion: '2',
          expectedImpactDigest: bulkPreviewBlocked.impactDigest,
          mode: 'required',
          maxDays: 7,
          backfillExpiresAt: new Date(Date.now() + 3 * DAY_MS),
          auditCapacityPolicy: { maxPendingCount: 0, enforceWriteHalt: true },
        })
      ).rejects.toBeInstanceOf(AuditCapacityExceededError);
      const policyAfterHalt = await getExternalShareExpiryPolicy(dbHandle.db, {
        user: ctx.sysAdminUser,
      });
      expect(policyAfterHalt.mode).toBe('optional');
      expect(policyAfterHalt.version).toBe('2');
      const permRollbackAfter = await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => ({
        perm: await tx
          .selectFrom('permissions')
          .select(['role', 'version', 'expires_at'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('id', '=', coOwnerPerm.id)
          .executeTakeFirstOrThrow(),
        memberEpoch: (
          await tx
            .selectFrom('users')
            .select('permission_epoch')
            .where('tenant_id', '=', ctx.tenantId)
            .where('id', '=', ctx.memberId)
            .executeTakeFirstOrThrow()
        ).permission_epoch,
        tenantEpoch: (
          await tx
            .selectFrom('tenants')
            .select('authz_epoch')
            .where('id', '=', ctx.tenantId)
            .executeTakeFirstOrThrow()
        ).authz_epoch,
        syncCount: (
          await tx.selectFrom('sync_changes').select('seq').where('tenant_id', '=', ctx.tenantId).execute()
        ).length,
        auditCount: (
          await tx.selectFrom('audit_logs').select('id').where('tenant_id', '=', ctx.tenantId).execute()
        ).length,
        outboxCount: (
          await tx.selectFrom('outbox_events').select('id').where('tenant_id', '=', ctx.tenantId).execute()
        ).length,
        histCount: (
          await tx
            .selectFrom('tenant_policy_change_history')
            .select('id')
            .where('tenant_id', '=', ctx.tenantId)
            .execute()
        ).length,
        grpFolderPerm: await tx
          .selectFrom('permissions')
          .select(['version', 'expires_at'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('target_id', '=', grpOwnedFolderId)
          .where('grantee_id', '=', ctx.guestGroupId)
          .executeTakeFirstOrThrow(),
      }));
      expect(permRollbackAfter).toEqual(permRollbackBefore);

      // R3-P1-01: Trashed (restorable) folder whose sole permanent owner is a guest-containing group
      // MUST block required-mode backfill (409 LAST_OWNER_LOCKOUT) so restoring cannot leave 0 permanent owners.
      const trashedCtx = await seedTenantWithUsers();
      const trashedGrpFolderId = crypto.randomUUID();
      const trashedGrpPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, trashedCtx.tenantId, async (tx) => {
        await tx
          .insertInto('folders')
          .values({
            id: trashedGrpFolderId,
            tenant_id: trashedCtx.tenantId,
            parent_id: null,
            name: 'TrashedGroupOwned',
            depth: 0,
            classification: 'internal',
            created_by: trashedCtx.sysAdminId,
            deleted_at: new Date(),
          })
          .execute();
        await tx
          .insertInto('folder_closures')
          .values({
            tenant_id: trashedCtx.tenantId,
            ancestor_id: trashedGrpFolderId,
            descendant_id: trashedGrpFolderId,
            depth: 0,
          })
          .execute();
        await tx
          .insertInto('permissions')
          .values({
            id: trashedGrpPermId,
            tenant_id: trashedCtx.tenantId,
            target_type: 'folder',
            target_id: trashedGrpFolderId,
            grantee_type: 'group',
            grantee_id: trashedCtx.guestGroupId,
            role: 'owner',
            version: '1',
            expires_at: null,
            granted_by: trashedCtx.sysAdminId,
          })
          .execute();
      });
      const trashedPreview = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: trashedCtx.sysAdminUser,
        mode: 'required',
        maxDays: 7,
      });
      await expect(
        updateExternalShareExpiryPolicy(dbHandle.db, {
          user: trashedCtx.sysAdminUser,
          expectedVersion: '1',
          expectedImpactDigest: trashedPreview.impactDigest,
          mode: 'required',
          maxDays: 7,
          backfillExpiresAt: new Date(Date.now() + 3 * DAY_MS),
        })
      ).rejects.toMatchObject({ code: 'LAST_OWNER_LOCKOUT', status: 409 });
      const trashedPermUnchanged = await withTenantTransaction(dbHandle.db, trashedCtx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select('expires_at')
          .where('id', '=', trashedGrpPermId)
          .executeTakeFirstOrThrow()
      );
      expect(trashedPermUnchanged.expires_at).toBeNull();

      // Add a permanent internal member owner on the trashed folder -> backfill succeeds cleanly!
      await withTenantTransaction(dbHandle.db, trashedCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: trashedCtx.tenantId,
            target_type: 'folder',
            target_id: trashedGrpFolderId,
            grantee_type: 'user',
            grantee_id: trashedCtx.memberId,
            role: 'owner',
            version: '1',
            expires_at: null,
            granted_by: trashedCtx.sysAdminId,
          })
          .execute()
      );
      const trashedBackfillOk = await updateExternalShareExpiryPolicy(dbHandle.db, {
        user: trashedCtx.sysAdminUser,
        expectedVersion: '1',
        expectedImpactDigest: trashedPreview.impactDigest,
        mode: 'required',
        maxDays: 7,
        backfillExpiresAt: new Date(Date.now() + 3 * DAY_MS),
      });
      expect(trashedBackfillOk.updatedPermissionRows).toBe(1);

      // R3-P1-02: Promoting a nested folder to workspace root MUST clear finite expires_at on the
      // actor's direct owner permission and bump its version + audit ownerExpiryCleared.
      const promoCtx = await seedTenantWithUsers();
      await promoCtx.webFetch(promoCtx.sysAdminId, '/api/admin/external-share-expiry', {
        method: 'PATCH',
        body: { mode: 'optional', maxDays: 90, reason: 'Promotion test', expectedVersion: '1' },
      });
      const parentRes = await withTenantTransaction(dbHandle.db, promoCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: promoCtx.tenantId,
          actorId: promoCtx.sysAdminId,
          actorEmail: promoCtx.sysAdminUser.email,
          name: 'PromoParent',
          parentId: null,
          classification: 'internal',
        })
      );
      const childRes = await withTenantTransaction(dbHandle.db, promoCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: promoCtx.tenantId,
          actorId: promoCtx.sysAdminId,
          actorEmail: promoCtx.sysAdminUser.email,
          name: 'PromoChild',
          parentId: parentRes.folderId,
          classification: 'internal',
        })
      );
      const expiringDirectOwnerId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, promoCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: expiringDirectOwnerId,
            tenant_id: promoCtx.tenantId,
            target_type: 'folder',
            target_id: childRes.folderId,
            grantee_type: 'user',
            grantee_id: promoCtx.sysAdminId,
            role: 'owner',
            version: '1',
            expires_at: new Date(Date.now() + 5 * DAY_MS),
            granted_by: promoCtx.sysAdminId,
          })
          .execute()
      );
      const promoteRes = await promoCtx.webFetch(
        promoCtx.sysAdminId,
        `/api/folders/${childRes.folderId}/move`,
        {
          method: 'POST',
          body: { targetParentId: null, expectedVersion: 1 },
        }
      );
      expect(promoteRes.status).toBe(200);
      await withTenantTransaction(dbHandle.db, promoCtx.tenantId, async (tx) => {
        const promotedPerm = await tx
          .selectFrom('permissions')
          .select(['role', 'expires_at', 'version'])
          .where('id', '=', expiringDirectOwnerId)
          .executeTakeFirstOrThrow();
        expect(promotedPerm.role).toBe('owner');
        expect(promotedPerm.expires_at).toBeNull();
        expect(Number(promotedPerm.version)).toBe(2);
        const moveAudit = await tx
          .selectFrom('audit_logs')
          .select('metadata_json')
          .where('tenant_id', '=', promoCtx.tenantId)
          .where('action', '=', 'folder.move')
          .where('target_id', '=', childRes.folderId)
          .executeTakeFirstOrThrow();
        expect(
          (moveAudit.metadata_json as { ownerExpiryCleared?: boolean } | null)?.ownerExpiryCleared
        ).toBe(true);
      });

      // R3-P2-03: Concurrent update between tenant_policies read and history read in getExternalShareExpiryPolicy
      // MUST never return torn (v1 policy + v2 history); enforceRead retries on version drift and delivers consistent v2.
      const snapCtx = await seedTenantWithUsers();
      let injectedCommit = false;
      const snapResult = await getExternalShareExpiryPolicy(dbHandle.db, {
        user: snapCtx.sysAdminUser,
        onAfterPolicyRead: async () => {
          if (injectedCommit) return;
          injectedCommit = true;
          await updateExternalShareExpiryPolicy(dbHandle.db, {
            user: snapCtx.sysAdminUser,
            expectedVersion: '1',
            mode: 'optional',
            maxDays: 45,
            reason: 'Concurrent snapshot update',
          });
        },
      });
      expect(injectedCommit).toBe(true);
      expect(snapResult.version).toBe('2');
      expect(snapResult.mode).toBe('optional');
      expect(snapResult.maxDays).toBe(45);
      expect(snapResult.recentHistory[0]?.newMode).toBe('optional');
      expect(snapResult.recentHistory[0]?.newMaxDays).toBe(45);

      // C-12d: Cover enforceRead/enforceWrite refusal paths in getExternalShareExpiryPolicy & updateExternalShareExpiryPolicy
      // (:1867 & :2963 missing tenant_policies -> 503 EXTERNAL_SHARE_POLICY_UNAVAILABLE)
      const missingPolicyCtx = await seedTenantWithUsers({ includePolicy: false });
      await expect(
        getExternalShareExpiryPolicy(dbHandle.db, { user: missingPolicyCtx.sysAdminUser })
      ).rejects.toMatchObject({ code: 'EXTERNAL_SHARE_POLICY_UNAVAILABLE', status: 503 });
      await expect(
        updateExternalShareExpiryPolicy(dbHandle.db, {
          user: missingPolicyCtx.sysAdminUser,
          expectedVersion: '1',
          mode: 'optional',
          maxDays: 30,
          reason: 'Missing policy check',
        })
      ).rejects.toMatchObject({ code: 'EXTERNAL_SHARE_POLICY_UNAVAILABLE', status: 503 });

      // (:1874 repeated concurrent epoch bump exhausts enforceRead's single stale retry -> 409 STALE_ACCESS_EPOCH)
      const staleReadCtx = await seedTenantWithUsers();
      await expect(
        getExternalShareExpiryPolicy(dbHandle.db, {
          user: staleReadCtx.sysAdminUser,
          onAfterPolicyRead: async () => {
            await withTenantTransaction(dbHandle.db, staleReadCtx.tenantId, (tx) =>
              tx
                .updateTable('tenants')
                .set({ authz_epoch: sql<string>`authz_epoch + 1` })
                .where('id', '=', staleReadCtx.tenantId)
                .execute()
            );
          },
        })
      ).rejects.toMatchObject({ code: 'STALE_ACCESS_EPOCH', status: 409 });

      // (:1858 & :1866 caller suspended between load and finalCheck -> 403 FORBIDDEN)
      const suspendedReadCtx = await seedTenantWithUsers();
      await expect(
        getExternalShareExpiryPolicy(dbHandle.db, {
          user: suspendedReadCtx.sysAdminUser,
          onAfterPolicyRead: async () => {
            await withTenantTransaction(dbHandle.db, suspendedReadCtx.tenantId, (tx) =>
              tx
                .updateTable('users')
                .set({ status: 'suspended' })
                .where('tenant_id', '=', suspendedReadCtx.tenantId)
                .where('id', '=', suspendedReadCtx.sysAdminId)
                .execute()
            );
          },
        })
      ).rejects.toMatchObject({ code: 'FORBIDDEN', status: 403 });

      // 3) R2-P2-03: Deterministic exact cutoff clamping (updatedAt + 86_400_000) for BOTH permissions & file_share_grants
      const clampCtx = await seedTenantWithUsers();
      const fixedNow = new Date('2027-06-01T12:00:00.000Z');
      const exactCutoff = new Date(fixedNow.getTime() + DAY_MS);
      const tenDays = new Date(fixedNow.getTime() + 10 * DAY_MS);
      const twelveHours = new Date(fixedNow.getTime() + 12 * 3600_000);
      const longPermId = crypto.randomUUID();
      const shortPermId = crypto.randomUUID();
      const longGrantId = crypto.randomUUID();
      const shortGrantId = crypto.randomUUID();
      const extraFolderIds = Array.from({ length: 520 }, () => crypto.randomUUID());

      await withTenantTransaction(dbHandle.db, clampCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: longPermId,
              tenant_id: clampCtx.tenantId,
              target_type: 'folder',
              target_id: clampCtx.folderId,
              grantee_type: 'user',
              grantee_id: clampCtx.guestId,
              role: 'viewer',
              version: '1',
              expires_at: tenDays,
              granted_by: clampCtx.ownerId,
            },
            {
              id: shortPermId,
              tenant_id: clampCtx.tenantId,
              target_type: 'file',
              target_id: clampCtx.fileId,
              grantee_type: 'user',
              grantee_id: clampCtx.guestId,
              role: 'viewer',
              version: '1',
              expires_at: twelveHours,
              granted_by: clampCtx.ownerId,
            },
          ])
          .execute();
        await tx
          .insertInto('file_share_grants')
          .values([
            {
              id: longGrantId,
              tenant_id: clampCtx.tenantId,
              file_id: clampCtx.fileId,
              scope: 'external_partner',
              granted_by: clampCtx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: tenDays,
            },
            {
              id: shortGrantId,
              tenant_id: clampCtx.tenantId,
              file_id: clampCtx.fileId,
              scope: 'external_partner',
              granted_by: clampCtx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: twelveHours,
            },
          ])
          .execute();
        // R2-P2-04: Seed 520 extra folders + external permissions to cross the 500-row sync_changes chunk boundary
        for (let i = 0; i < extraFolderIds.length; i += 200) {
          const slice = extraFolderIds.slice(i, i + 200);
          await tx
            .insertInto('folders')
            .values(
              slice.map((fid, idx) => ({
                id: fid,
                tenant_id: clampCtx.tenantId,
                parent_id: null,
                name: `ScaleFolder-${i + idx}`,
                depth: 0,
                classification: 'internal' as const,
                created_by: clampCtx.ownerId,
              }))
            )
            .execute();
          await tx
            .insertInto('folder_closures')
            .values(
              slice.map((fid) => ({
                tenant_id: clampCtx.tenantId,
                ancestor_id: fid,
                descendant_id: fid,
                depth: 0,
              }))
            )
            .execute();
          await tx
            .insertInto('permissions')
            .values(
              slice.map((fid) => ({
                id: crypto.randomUUID(),
                tenant_id: clampCtx.tenantId,
                target_type: 'folder' as const,
                target_id: fid,
                grantee_type: 'user' as const,
                grantee_id: clampCtx.guestId,
                role: 'viewer' as const,
                version: '1',
                expires_at: tenDays,
                granted_by: clampCtx.ownerId,
              }))
            )
            .execute();
        }
      });

      const clampPreview = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: clampCtx.sysAdminUser,
        mode: 'required',
        maxDays: 1,
        now: fixedNow,
      });
      expect(clampPreview.affectedExceedingPermissionsCount).toBe(521);
      expect(clampPreview.affectedExceedingShareGrantsCount).toBe(2 - 1);
      const syncBefore = await withTenantTransaction(dbHandle.db, clampCtx.tenantId, (tx) =>
        tx
          .selectFrom('sync_changes')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', clampCtx.tenantId)
          .where('entity_type', '=', 'permission')
          .executeTakeFirstOrThrow()
      );

      const clampApplied = await updateExternalShareExpiryPolicy(dbHandle.db, {
        user: clampCtx.sysAdminUser,
        expectedVersion: '1',
        expectedImpactDigest: clampPreview.impactDigest,
        mode: 'required',
        maxDays: 1,
        now: fixedNow,
      });
      expect(clampApplied.updatedAt).toBe(fixedNow.toISOString());
      expect(clampApplied.updatedPermissionRows).toBe(521);
      expect(clampApplied.updatedShareGrantRows).toBe(1);

      await withTenantTransaction(dbHandle.db, clampCtx.tenantId, async (tx) => {
        const longP = await tx
          .selectFrom('permissions')
          .select('expires_at')
          .where('id', '=', longPermId)
          .executeTakeFirstOrThrow();
        const shortP = await tx
          .selectFrom('permissions')
          .select('expires_at')
          .where('id', '=', shortPermId)
          .executeTakeFirstOrThrow();
        const longG = await tx
          .selectFrom('file_share_grants')
          .select('expires_at')
          .where('id', '=', longGrantId)
          .executeTakeFirstOrThrow();
        const shortG = await tx
          .selectFrom('file_share_grants')
          .select('expires_at')
          .where('id', '=', shortGrantId)
          .executeTakeFirstOrThrow();
        expect(longP.expires_at?.getTime()).toBe(exactCutoff.getTime());
        expect(longG.expires_at?.getTime()).toBe(exactCutoff.getTime());
        expect(shortP.expires_at?.getTime()).toBe(twelveHours.getTime());
        expect(shortG.expires_at?.getTime()).toBe(twelveHours.getTime());
        const syncAfter = await tx
          .selectFrom('sync_changes')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', clampCtx.tenantId)
          .where('entity_type', '=', 'permission')
          .executeTakeFirstOrThrow();
        expect(Number(syncAfter.cnt) - Number(syncBefore.cnt)).toBe(521);
      });

      // Verify 70,000-element PG array parameter binds as ONE parameter (exceeds 65,535 IN limit)
      const largeArr = Array.from({ length: 70_000 }, (_, i) => `u-${i}`);
      const arrRes = await withTenantTransaction(dbHandle.db, clampCtx.tenantId, (tx) =>
        sql<{ len: string }>`SELECT array_length(${largeArr}::text[], 1)::text AS len`.execute(tx)
      );
      expect(arrRes.rows[0]?.len).toBe('70000');

      // C-12d: Kill remaining authz mutation guards on permission-repository.ts (:915, :943, :969)
      // and governance-repository.ts (:2219, :2236).
      const guardCtx = await seedTenantWithUsers();
      const guardFuture = new Date(Date.now() + 7 * DAY_MS).toISOString();
      const guestFileGrant = await guardCtx.webFetch(guardCtx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'file',
          targetId: guardCtx.fileId,
          granteeType: 'user',
          granteeId: guardCtx.guestId,
          role: 'viewer',
          expiresAt: guardFuture,
        },
      });
      expect(guestFileGrant.status).toBe(201);
      const guestFilePerm = (await guestFileGrant.json()) as { id: string; version: number };

      // :915 — caller without permission.manage (guest viewer) cannot PATCH permission -> 403
      const noManagePatch = await guardCtx.webFetch(
        guardCtx.guestId,
        `/api/permissions/${guestFilePerm.id}`,
        {
          method: 'PATCH',
          body: { role: 'editor', expectedVersion: guestFilePerm.version },
        }
      );
      expect(noManagePatch.status).toBe(403);
      expect(((await noManagePatch.json()) as { code: string }).code).toBe(
        'MANAGE_PERMISSION_REQUIRED'
      );

      // :943 — uploader role on file target rejected on PATCH -> 400 INVALID_ROLE
      const uploaderOnFilePatch = await guardCtx.webFetch(
        guardCtx.ownerId,
        `/api/permissions/${guestFilePerm.id}`,
        {
          method: 'PATCH',
          body: { role: 'uploader', expectedVersion: guestFilePerm.version },
        }
      );
      expect(uploaderOnFilePatch.status).toBe(400);
      expect(((await uploaderOnFilePatch.json()) as { code: string }).code).toBe('INVALID_ROLE');

      // :969 — guest grantee cannot be escalated to co_owner on PATCH -> 403 GUEST_ROLE_RESTRICTED
      const guestCoOwnerPatch = await guardCtx.webFetch(
        guardCtx.ownerId,
        `/api/permissions/${guestFilePerm.id}`,
        {
          method: 'PATCH',
          body: { role: 'co_owner', expectedVersion: guestFilePerm.version },
        }
      );
      expect(guestCoOwnerPatch.status).toBe(403);
      expect(((await guestCoOwnerPatch.json()) as { code: string }).code).toBe(
        'GUEST_ROLE_RESTRICTED'
      );

      async function waitForBlockedAdvisoryLock(holderPid: number) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const waiting = await adminPool.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
               FROM pg_locks waiter
               JOIN pg_locks holder
                 ON holder.database = waiter.database
                AND holder.locktype = 'advisory'
                AND waiter.locktype = 'advisory'
                AND holder.classid = waiter.classid
                AND holder.objid = waiter.objid
                AND holder.objsubid = waiter.objsubid
              WHERE holder.pid = $1
                AND holder.granted
                AND NOT waiter.granted`,
            [holderPid]
          );
          if (Number(waiting.rows[0]?.cnt ?? '0') > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for blocked advisory lock held by pid=${holderPid}`);
      }

      // :2236 — epoch bumped between pre-flight and lock acquisition -> 409 STALE_ACCESS_EPOCH
      let epochRaceErr: unknown;
      let pendingEpochUpdate: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, guardCtx.tenantId, async (tx) => {
        const holderPidRow = await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx);
        const holderPid = holderPidRow.rows[0]!.pid;
        await lockTenantFolderHierarchy(tx, guardCtx.tenantId);
        pendingEpochUpdate = updateExternalShareExpiryPolicy(dbHandle.db, {
          user: guardCtx.sysAdminUser,
          expectedVersion: '1',
          mode: 'optional',
          maxDays: 30,
          reason: 'Epoch race test',
        }).then(
          () => undefined,
          (err: unknown) => {
            epochRaceErr = err;
          }
        );
        await waitForBlockedAdvisoryLock(holderPid);
        await tx
          .updateTable('tenants')
          .set({ authz_epoch: sql<string>`authz_epoch + 1` })
          .where('id', '=', guardCtx.tenantId)
          .execute();
      });
      await pendingEpochUpdate;
      expect(epochRaceErr).toMatchObject({ code: 'STALE_ACCESS_EPOCH', status: 409 });

      // :2219 — caller suspended between pre-flight and lock acquisition -> 403 FORBIDDEN
      let suspendRaceErr: unknown;
      let pendingSuspendUpdate: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, guardCtx.tenantId, async (tx) => {
        const holderPidRow = await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx);
        const holderPid = holderPidRow.rows[0]!.pid;
        await lockTenantFolderHierarchy(tx, guardCtx.tenantId);
        pendingSuspendUpdate = updateExternalShareExpiryPolicy(dbHandle.db, {
          user: guardCtx.sysAdminUser,
          expectedVersion: '1',
          mode: 'optional',
          maxDays: 30,
          reason: 'Suspend race test',
        }).then(
          () => undefined,
          (err: unknown) => {
            suspendRaceErr = err;
          }
        );
        await waitForBlockedAdvisoryLock(holderPid);
        await tx
          .updateTable('users')
          .set({ status: 'suspended' })
          .where('tenant_id', '=', guardCtx.tenantId)
          .where('id', '=', guardCtx.sysAdminId)
          .execute();
      });
      await pendingSuspendUpdate;
      expect(suspendRaceErr).toMatchObject({ code: 'FORBIDDEN', status: 403 });
    });

    it('Round 4 regressions: post-lock expiry & actor suspension, MCP extended epoch, 20x1000-char Japanese history, preview final check, Cache-Control, and invalid reason codes', async () => {
      async function waitForBlockedAdvisoryLock(holderPid: number) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const waiting = await adminPool.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
               FROM pg_locks waiter
               JOIN pg_locks holder
                 ON holder.database = waiter.database
                AND holder.locktype = 'advisory'
                AND waiter.locktype = 'advisory'
                AND holder.classid = waiter.classid
                AND holder.objid = waiter.objid
                AND holder.objsubid = waiter.objsubid
              WHERE holder.pid = $1
                AND holder.granted
                AND NOT waiter.granted`,
            [holderPid]
          );
          if (Number(waiting.rows[0]?.cnt ?? '0') > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for blocked advisory lock held by pid=${holderPid}`);
      }

      // R4-P1-01 (hardened per R5-P3-02): co_owner grant expires strictly AFTER lock-wait begins (verified via DB clock_timestamp)
      const r4p101Ctx = await seedTenantWithUsers();
      const targetPermId = crypto.randomUUID();
      const coOwnerPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, r4p101Ctx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: coOwnerPermId,
              tenant_id: r4p101Ctx.tenantId,
              target_type: 'folder',
              target_id: r4p101Ctx.folderId,
              grantee_type: 'user',
              grantee_id: r4p101Ctx.memberId,
              role: 'co_owner',
              version: '1',
              expires_at: new Date(Date.now() + 60_000),
              granted_by: r4p101Ctx.ownerId,
            },
            {
              id: targetPermId,
              tenant_id: r4p101Ctx.tenantId,
              target_type: 'folder',
              target_id: r4p101Ctx.folderId,
              grantee_type: 'user',
              grantee_id: r4p101Ctx.guestId,
              role: 'viewer',
              version: '1',
              expires_at: new Date(Date.now() + 2 * DAY_MS),
              granted_by: r4p101Ctx.ownerId,
            },
          ])
          .execute();
      });
      const memberActor = {
        user: {
          id: r4p101Ctx.memberId,
          tenantId: r4p101Ctx.tenantId,
          email: `member@${r4p101Ctx.tenantId}.test`,
          role: 'member' as const,
          userType: 'member' as const,
          status: 'active' as const,
        },
        ipAddress: '127.0.0.1',
        correlationId: 'r4-p1-01-corr',
      };
      const beforeP101 = await withTenantTransaction(dbHandle.db, r4p101Ctx.tenantId, async (tx) => ({
        perm: await tx
          .selectFrom('permissions')
          .select(['version', 'expires_at'])
          .where('id', '=', targetPermId)
          .executeTakeFirstOrThrow(),
        epoch: await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', r4p101Ctx.tenantId)
          .executeTakeFirstOrThrow(),
        syncCnt: await tx
          .selectFrom('sync_changes')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', r4p101Ctx.tenantId)
          .executeTakeFirstOrThrow(),
        auditCnt: await tx
          .selectFrom('audit_logs')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', r4p101Ctx.tenantId)
          .where('action', '=', 'permission.updated')
          .executeTakeFirstOrThrow(),
      }));
      let p101Err: unknown;
      let p101Pending: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, r4p101Ctx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await lockTenantFolderHierarchy(tx, r4p101Ctx.tenantId);
        // Set exact expiry relative to DB clock right before starting the waiting transaction.
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${r4p101Ctx.tenantId}
             AND id = ${coOwnerPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        p101Pending = updatePermissionById(
          dbHandle.db,
          {},
          memberActor,
          {
            permissionId: targetPermId,
            expectedVersion: 1,
            expiresAtProvided: true,
            expiresAt: new Date(Date.now() + 7 * DAY_MS),
            idempotencyKey: crypto.randomUUID(),
          }
        ).then(
          () => undefined,
          (err: unknown) => {
            p101Err = err;
          }
        );
        await waitForBlockedAdvisoryLock(holderPid);
        // Verify the waiter actually started BEFORE expiration, then wait until DB clock passes expTs + 100ms.
        const waitStartedTs = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
        expect(new Date(waitStartedTs.rows[0]!.ts).getTime()).toBeLessThan(expTs.getTime());
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const cur = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          if (new Date(cur.rows[0]!.ts).getTime() > expTs.getTime() + 100) break;
          await new Promise((r) => setTimeout(r, 25));
        }
      });
      await p101Pending;
      expect(p101Err).toMatchObject({ status: 403, code: 'MANAGE_PERMISSION_REQUIRED' });
      const afterP101 = await withTenantTransaction(dbHandle.db, r4p101Ctx.tenantId, async (tx) => ({
        perm: await tx
          .selectFrom('permissions')
          .select(['version', 'expires_at'])
          .where('id', '=', targetPermId)
          .executeTakeFirstOrThrow(),
        epoch: await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', r4p101Ctx.tenantId)
          .executeTakeFirstOrThrow(),
        syncCnt: await tx
          .selectFrom('sync_changes')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', r4p101Ctx.tenantId)
          .executeTakeFirstOrThrow(),
        auditCnt: await tx
          .selectFrom('audit_logs')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', r4p101Ctx.tenantId)
          .where('action', '=', 'permission.updated')
          .executeTakeFirstOrThrow(),
      }));
      expect(afterP101.perm.version).toBe(beforeP101.perm.version);
      expect(afterP101.perm.expires_at?.getTime()).toBe(beforeP101.perm.expires_at?.getTime());
      expect(afterP101.epoch.authz_epoch).toBe(beforeP101.epoch.authz_epoch);
      expect(afterP101.syncCnt.cnt).toBe(beforeP101.syncCnt.cnt);
      expect(afterP101.auditCnt.cnt).toBe(beforeP101.auditCnt.cnt);

      // R4-P1-02: owner suspended while waiting on hierarchy lock -> 403 FORBIDDEN on POST/PATCH/DELETE
      const r4p102Ctx = await seedTenantWithUsers();
      const p102PermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, r4p102Ctx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: p102PermId,
            tenant_id: r4p102Ctx.tenantId,
            target_type: 'folder',
            target_id: r4p102Ctx.folderId,
            grantee_type: 'user',
            grantee_id: r4p102Ctx.guestId,
            role: 'viewer',
            version: '1',
            expires_at: new Date(Date.now() + 2 * DAY_MS),
            granted_by: r4p102Ctx.ownerId,
          })
          .execute();
      });
      const ownerActor = {
        user: r4p102Ctx.ownerUser,
        ipAddress: '127.0.0.1',
        correlationId: 'r4-p1-02-corr',
      };
      const runSuspendedRace = async (fn: () => Promise<unknown>) => {
        let raceErr: unknown;
        let pending: Promise<void> | undefined;
        await withTenantTransaction(dbHandle.db, r4p102Ctx.tenantId, async (tx) => {
          const holderPid = (
            await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
          ).rows[0]!.pid;
          await lockTenantFolderHierarchy(tx, r4p102Ctx.tenantId);
          pending = fn().then(
            () => undefined,
            (err: unknown) => {
              raceErr = err;
            }
          );
          await waitForBlockedAdvisoryLock(holderPid);
          await tx
            .updateTable('users')
            .set({ status: 'suspended' })
            .where('tenant_id', '=', r4p102Ctx.tenantId)
            .where('id', '=', r4p102Ctx.ownerId)
            .execute();
        });
        await pending;
        expect(raceErr).toMatchObject({ status: 403, code: 'FORBIDDEN' });
      };
      await runSuspendedRace(() =>
        grantOrUpdatePermission(dbHandle.db, {}, ownerActor, {
          targetType: 'folder',
          targetId: r4p102Ctx.folderId,
          granteeType: 'user',
          granteeId: r4p102Ctx.memberId,
          role: 'viewer',
          expiresAtProvided: false,
          expiresAt: null,
          idempotencyKey: crypto.randomUUID(),
        })
      );
      await runSuspendedRace(() =>
        updatePermissionById(dbHandle.db, {}, ownerActor, {
          permissionId: p102PermId,
          expectedVersion: 1,
          expiresAtProvided: true,
          expiresAt: new Date(Date.now() + 5 * DAY_MS),
          idempotencyKey: crypto.randomUUID(),
        })
      );
      await runSuspendedRace(() =>
        revokePermissionById(dbHandle.db, {}, ownerActor, {
          permissionId: p102PermId,
          expectedVersion: 1,
          idempotencyKey: crypto.randomUUID(),
        })
      );
      await expect(
        updatePermissionById(dbHandle.db, {}, ownerActor, {
          permissionId: `missing-${crypto.randomUUID()}`,
          expectedVersion: 1,
          expiresAtProvided: true,
          expiresAt: new Date(Date.now() + 5 * DAY_MS),
        })
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
      await expect(
        revokePermissionById(dbHandle.db, {}, ownerActor, {
          permissionId: `missing-${crypto.randomUUID()}`,
          expectedVersion: 1,
        })
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
      const afterP102 = await withTenantTransaction(dbHandle.db, r4p102Ctx.tenantId, async (tx) => ({
        perm: await tx
          .selectFrom('permissions')
          .select(['version', 'expires_at'])
          .where('id', '=', p102PermId)
          .executeTakeFirstOrThrow(),
        memberPerm: await tx
          .selectFrom('permissions')
          .select('id')
          .where('tenant_id', '=', r4p102Ctx.tenantId)
          .where('grantee_id', '=', r4p102Ctx.memberId)
          .executeTakeFirst(),
        auditCnt: await tx
          .selectFrom('audit_logs')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', r4p102Ctx.tenantId)
          .where('action', 'in', ['permission.granted', 'permission.updated', 'permission.revoked'])
          .executeTakeFirstOrThrow(),
      }));
      expect(afterP102.perm.version).toBe('1');
      expect(afterP102.memberPerm).toBeUndefined();
      expect(afterP102.auditCnt.cnt).toBe('0');

      // R4-P2-01: MCP find_files audit-and-verify succeeds with extended authzEpoch after an unrelated grant expired
      const mcpCtx = await seedTenantWithUsers();
      const mcpExpiredFolder = await withTenantTransaction(dbHandle.db, mcpCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: mcpCtx.tenantId,
          actorId: mcpCtx.ownerId,
          actorEmail: mcpCtx.ownerUser.email,
          name: 'ExpiredGrantFolder',
          parentId: null,
          classification: 'internal',
        })
      );
      await withTenantTransaction(dbHandle.db, mcpCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: mcpCtx.tenantId,
              target_type: 'folder',
              target_id: mcpExpiredFolder.folderId,
              grantee_type: 'user',
              grantee_id: mcpCtx.memberId,
              role: 'viewer',
              version: '1',
              expires_at: new Date(Date.now() - 60_000),
              granted_by: mcpCtx.ownerId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: mcpCtx.tenantId,
              target_type: 'folder',
              target_id: mcpCtx.folderId,
              grantee_type: 'user',
              grantee_id: mcpCtx.memberId,
              role: 'viewer',
              version: '1',
              expires_at: null,
              granted_by: mcpCtx.ownerId,
            },
          ])
          .execute();
      });
      const mcpMemberUser = {
        id: mcpCtx.memberId,
        tenantId: mcpCtx.tenantId,
        email: `member@${mcpCtx.tenantId}.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const mcpTok = await createApiToken(
        dbHandle.db,
        mcpMemberUser,
        {
          name: 'MCP Expiry Epoch Token',
          purpose: 'R4-P2-01',
          scopes: ['search:read', 'files:versions:read'],
          folderIds: [mcpCtx.folderId],
          includeSubfolders: true,
          expiresInDays: 7,
        },
        {}
      );
      const mcpApp = createOltpApp({
        db: dbHandle.db,
        allowTestHeaderAuth: false,
        mcpSyntheticAllowedTenantIds: [mcpCtx.tenantId],
        dataPlane: {
          gatewayBaseUrl: 'http://127.0.0.1:18080',
          ticketSecret: TICKET_SECRET,
          internalToken: crypto.randomBytes(24).toString('hex'),
        },
        syncObjectStore: objectStore,
      });
      const meRes = await mcpApp.fetch(
        new Request('http://127.0.0.1/v1/oltp/auth/me', {
          method: 'GET',
          headers: { Authorization: `Bearer ${mcpTok.token}` },
        })
      );
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as { accessEpoch: string };
      expect(meJson.accessEpoch).toContain(':x1:');

      const searchRes = await mcpApp.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/files/search?q=quarterly&folderId=${encodeURIComponent(mcpCtx.folderId)}`,
          {
            method: 'GET',
            headers: { Authorization: `Bearer ${mcpTok.token}` },
          }
        )
      );
      expect(searchRes.status).toBe(200);
      const searchJson = (await searchRes.json()) as {
        accessEpoch: string;
        items: Array<{ id: string; currentVersionId: string | null }>;
      };
      expect(searchJson.accessEpoch).toBe(meJson.accessEpoch);
      expect(searchJson.items.some((i) => i.id === mcpCtx.fileId)).toBe(true);
      const targetItem = searchJson.items.find((i) => i.id === mcpCtx.fileId)!;
      const singleVerRes = await mcpApp.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/files/${encodeURIComponent(mcpCtx.fileId)}/versions/${encodeURIComponent(targetItem.currentVersionId!)}`,
          {
            method: 'GET',
            headers: { Authorization: `Bearer ${mcpTok.token}` },
          }
        )
      );
      expect(singleVerRes.status).toBe(200);
      const singleVerJson = (await singleVerRes.json()) as { accessEpoch: string };
      expect(singleVerJson.accessEpoch).toBe(meJson.accessEpoch);

      const mcpVerifyRes = await mcpApp.fetch(
        new Request('http://127.0.0.1/v1/oltp/mcp/audit-and-verify', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${mcpTok.token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            toolName: 'find_files',
            expectedAccessEpoch: searchJson.accessEpoch,
            syntheticOnly: true,
            folderId: mcpCtx.folderId,
            includeSubfolders: true,
            deliveredFileIds: [targetItem.id],
            deliveredFileCurrentVersionIds: [targetItem.currentVersionId],
            resultCount: 1,
          }),
        })
      );
      expect(mcpVerifyRes.status).toBe(200);

      const mcpVerifySingleRes = await mcpApp.fetch(
        new Request('http://127.0.0.1/v1/oltp/mcp/audit-and-verify', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${mcpTok.token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            toolName: 'get_file_version',
            expectedAccessEpoch: singleVerJson.accessEpoch,
            syntheticOnly: true,
            fileId: mcpCtx.fileId,
            versionId: targetItem.currentVersionId,
            expectedCurrentVersionId: targetItem.currentVersionId,
            resultCount: 1,
          }),
        })
      );
      expect(mcpVerifySingleRes.status).toBe(200);

      // End-to-end in-process MCP server JSON-RPC tools/call with extended :x1: epoch
      const mcpServer = createFilesMcpServer(
        {
          enabled: true,
          syntheticOnly: true,
          enableDiscoveryTools: true,
          allowDisplayName: true,
          baseUrl: 'http://127.0.0.1',
          apiToken: mcpTok.token,
          expectedActorId: mcpCtx.memberId,
          folderAliases: {
            shared: { folderId: mcpCtx.folderId, includeSubfolders: true },
          },
          requestTimeoutMs: 5_000,
          maxOutputBytes: 64 * 1024,
          maxRetries: 1,
          rateLimitPerMinute: 60,
          defaultPageLimit: 10,
          maxPageLimit: 50,
        },
        {
          fetchImpl: async (input, init) =>
            mcpApp.fetch(input instanceof Request ? input : new Request(String(input), init)),
        }
      );
      const initRes = await mcpServer.handleMessage({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-06-18',
          capabilities: {},
          clientInfo: { name: 'ext-expiry-test', version: '1.0.0' },
        },
      });
      expect(initRes).toBeDefined();
      expect(initRes!.error).toBeUndefined();
      expect(initRes!.result).toBeDefined();
      await mcpServer.handleMessage({
        jsonrpc: '2.0',
        method: 'notifications/initialized',
      });
      const findToolRes = await mcpServer.handleMessage({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'find_files',
          arguments: { folderAlias: 'shared', nameQuery: 'quarterly' },
        },
      });
      expect(findToolRes).toBeDefined();
      expect(findToolRes!.error).toBeUndefined();
      const findResult = findToolRes!.result as {
        isError?: boolean;
        content?: Array<{ type: string; text?: string }>;
      };
      expect(findResult).toBeDefined();
      expect(findResult.isError).toBeFalsy();
      const findText = findResult.content?.map((c) => c.text ?? '').join('') ?? '';
      expect(findText).toContain(mcpCtx.fileId);
      expect(findText).toContain(targetItem.currentVersionId!);

      const getVerToolRes = await mcpServer.handleMessage({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'get_file_version',
          arguments: {
            fileId: mcpCtx.fileId,
            versionId: targetItem.currentVersionId,
          },
        },
      });
      expect(getVerToolRes).toBeDefined();
      expect(getVerToolRes!.error).toBeUndefined();
      const getVerResult = getVerToolRes!.result as {
        isError?: boolean;
        content?: Array<{ type: string; text?: string }>;
      };
      expect(getVerResult).toBeDefined();
      expect(getVerResult.isError).toBeFalsy();
      const getVerText = getVerResult.content?.map((c) => c.text ?? '').join('') ?? '';
      expect(getVerText).toContain(mcpCtx.fileId);
      expect(getVerText).toContain(targetItem.currentVersionId!);

      // R4-P2-02 + R4-P2-04 + R4-P3-01: 20x1000-char multibyte Japanese history, Cache-Control, invalid reason codes
      const histCtx = await seedTenantWithUsers();
      const japaneseReason =
        `${'あ'.repeat(996)}"\\'` + '済';
      expect(japaneseReason.length).toBe(1000);
      await withTenantTransaction(dbHandle.db, histCtx.tenantId, async (tx) => {
        const baseMs = Date.now() - 60_000;
        await tx
          .insertInto('tenant_policy_change_history')
          .values(
            Array.from({ length: 20 }, (_, i) => ({
              id: crypto.randomUUID(),
              tenant_id: histCtx.tenantId,
              operation_id: `op-r4-${i}`,
              actor_id: histCtx.sysAdminId,
              actor_email: histCtx.sysAdminUser.email,
              policy_field: 'external_share_expiry',
              previous_mode: 'required' as const,
              new_mode: 'optional' as const,
              previous_max_days: null,
              new_max_days: null,
              reason: japaneseReason,
              affected_share_count: 0,
              created_at: new Date(baseMs + i * 1000),
            }))
          )
          .execute();
      });

      const oltpGetRes = await histCtx.testAuthFetch(
        histCtx.sysAdminId,
        '/v1/oltp/governance/tenant-policy/external-share-expiry'
      );
      expect(oltpGetRes.status).toBe(200);
      expect(oltpGetRes.headers.get('cache-control')).toBe('private, no-store');
      const oltpGetJson = (await oltpGetRes.json()) as {
        recentHistory: Array<{ reason: string | null }>;
      };
      expect(oltpGetJson.recentHistory).toHaveLength(20);
      expect(oltpGetJson.recentHistory[0]?.reason).toBe(japaneseReason);

      const bffGetRes = await histCtx.webFetch(
        histCtx.sysAdminId,
        '/api/admin/external-share-expiry'
      );
      expect(bffGetRes.status).toBe(200);
      expect(bffGetRes.headers.get('cache-control')).toBe('private, no-store');
      const bffGetJson = (await bffGetRes.json()) as {
        recentHistory: Array<{ reason: string | null }>;
      };
      expect(bffGetJson.recentHistory).toHaveLength(20);
      expect(bffGetJson.recentHistory[0]?.reason).toBe(japaneseReason);

      // R4-P2-02 (LIMIT_EXCEEDED -> 500 RESPONSE_LIMIT_EXCEEDED): 20 oversized history rows exceed 160 KiB budget
      const oversizeHistCtx = await seedTenantWithUsers();
      const oversizedEmail = 'a'.repeat(9_000);
      await withTenantTransaction(dbHandle.db, oversizeHistCtx.tenantId, async (tx) => {
        const baseMs = Date.now() - 60_000;
        await tx
          .insertInto('tenant_policy_change_history')
          .values(
            Array.from({ length: 20 }, (_, i) => ({
              id: crypto.randomUUID(),
              tenant_id: oversizeHistCtx.tenantId,
              operation_id: `op-r4-oversize-${i}`,
              actor_id: oversizeHistCtx.sysAdminId,
              actor_email: oversizedEmail,
              policy_field: 'external_share_expiry',
              previous_mode: 'required' as const,
              new_mode: 'optional' as const,
              previous_max_days: null,
              new_max_days: null,
              reason: 'oversize test',
              affected_share_count: 0,
              created_at: new Date(baseMs + i * 1000),
            }))
          )
          .execute();
      });
      await expect(
        getExternalShareExpiryPolicy(dbHandle.db, { user: oversizeHistCtx.sysAdminUser })
      ).rejects.toMatchObject({ status: 500, code: 'RESPONSE_LIMIT_EXCEEDED' });

      // R4-P2-04: Cache-Control on preview + PATCH (200 and 400)
      const oltpPreviewRes = await histCtx.testAuthFetch(
        histCtx.sysAdminId,
        '/v1/oltp/governance/tenant-policy/external-share-expiry/preview',
        { method: 'POST', body: { mode: 'optional', maxDays: null } }
      );
      expect(oltpPreviewRes.status).toBe(200);
      expect(oltpPreviewRes.headers.get('cache-control')).toBe('private, no-store');

      // R4-P3-01: reason: null -> 400 POLICY_CHANGE_REASON_REQUIRED; reason: 7 -> 400 INVALID_REQUEST
      const nullReasonRes = await histCtx.testAuthFetch(
        histCtx.sysAdminId,
        '/v1/oltp/governance/tenant-policy/external-share-expiry',
        {
          method: 'PATCH',
          body: { mode: 'optional', maxDays: null, expectedVersion: '1', reason: null },
        }
      );
      expect(nullReasonRes.status).toBe(400);
      expect(nullReasonRes.headers.get('cache-control')).toBe('private, no-store');
      expect(((await nullReasonRes.json()) as { code: string }).code).toBe(
        'POLICY_CHANGE_REASON_REQUIRED'
      );

      const numReasonRes = await histCtx.testAuthFetch(
        histCtx.sysAdminId,
        '/v1/oltp/governance/tenant-policy/external-share-expiry',
        {
          method: 'PATCH',
          body: { mode: 'optional', maxDays: null, expectedVersion: '1', reason: 7 },
        }
      );
      expect(numReasonRes.status).toBe(400);
      expect(numReasonRes.headers.get('cache-control')).toBe('private, no-store');
      expect(((await numReasonRes.json()) as { code: string }).code).toBe('INVALID_REQUEST');

      const numReasonRepoErr = await updateExternalShareExpiryPolicy(dbHandle.db, {
        user: histCtx.sysAdminUser,
        expectedVersion: '1',
        mode: 'optional',
        maxDays: null,
        reason: 7,
      }).catch((err: unknown) => err);
      expect(numReasonRepoErr).toMatchObject({ status: 400, code: 'INVALID_REQUEST' });

      const nullReasonRepoErr = await updateExternalShareExpiryPolicy(dbHandle.db, {
        user: histCtx.sysAdminUser,
        expectedVersion: '1',
        mode: 'optional',
        maxDays: null,
        reason: null,
      }).catch((err: unknown) => err);
      expect(nullReasonRepoErr).toMatchObject({
        status: 400,
        code: 'POLICY_CHANGE_REASON_REQUIRED',
      });

      // R4-P3-01 (AccessKit INVALID_INPUT mapping): invalid mode value reaches enforceWrite -> 400 INVALID_REQUEST
      const badModeRepoErr = await updateExternalShareExpiryPolicy(dbHandle.db, {
        user: histCtx.sysAdminUser,
        expectedVersion: '1',
        mode: 123 as unknown as 'required',
        maxDays: null,
      }).catch((err: unknown) => err);
      expect(badModeRepoErr).toMatchObject({ status: 400, code: 'INVALID_REQUEST' });

      const okPatchRes = await histCtx.testAuthFetch(
        histCtx.sysAdminId,
        '/v1/oltp/governance/tenant-policy/external-share-expiry',
        {
          method: 'PATCH',
          body: {
            mode: 'optional',
            maxDays: null,
            expectedVersion: '1',
            reason: 'Cache header check',
          },
        }
      );
      expect(okPatchRes.status).toBe(200);
      expect(okPatchRes.headers.get('cache-control')).toBe('private, no-store');

      // R4-P2-03: previewExternalShareExpiryPolicyChange final check after inventory read
      const previewSuspendCtx = await seedTenantWithUsers();
      await expect(
        previewExternalShareExpiryPolicyChange(dbHandle.db, {
          user: previewSuspendCtx.sysAdminUser,
          mode: 'optional',
          maxDays: null,
          onAfterInventoryRead: async () => {
            await withTenantTransaction(dbHandle.db, previewSuspendCtx.tenantId, (tx) =>
              tx
                .updateTable('users')
                .set({ status: 'suspended' })
                .where('tenant_id', '=', previewSuspendCtx.tenantId)
                .where('id', '=', previewSuspendCtx.sysAdminId)
                .execute()
            );
          },
        })
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

      const previewDemoteCtx = await seedTenantWithUsers();
      await expect(
        previewExternalShareExpiryPolicyChange(dbHandle.db, {
          user: previewDemoteCtx.sysAdminUser,
          mode: 'optional',
          maxDays: null,
          onAfterInventoryRead: async () => {
            await withTenantTransaction(dbHandle.db, previewDemoteCtx.tenantId, (tx) =>
              tx
                .updateTable('users')
                .set({ role: 'member' })
                .where('tenant_id', '=', previewDemoteCtx.tenantId)
                .where('id', '=', previewDemoteCtx.sysAdminId)
                .execute()
            );
          },
        })
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

      const previewEpochCtx = await seedTenantWithUsers();
      await expect(
        previewExternalShareExpiryPolicyChange(dbHandle.db, {
          user: previewEpochCtx.sysAdminUser,
          mode: 'optional',
          maxDays: null,
          onAfterInventoryRead: async () => {
            await withTenantTransaction(dbHandle.db, previewEpochCtx.tenantId, (tx) =>
              tx
                .updateTable('tenants')
                .set({ authz_epoch: sql<string>`authz_epoch + 1` })
                .where('id', '=', previewEpochCtx.tenantId)
                .execute()
            );
          },
        })
      ).rejects.toMatchObject({ status: 409, code: 'STALE_ACCESS_EPOCH' });

      const previewVerCtx = await seedTenantWithUsers();
      await expect(
        previewExternalShareExpiryPolicyChange(dbHandle.db, {
          user: previewVerCtx.sysAdminUser,
          mode: 'optional',
          maxDays: null,
          onAfterInventoryRead: async () => {
            await withTenantTransaction(dbHandle.db, previewVerCtx.tenantId, (tx) =>
              tx
                .updateTable('tenant_policies')
                .set({ version: sql<string>`version + 1` })
                .where('tenant_id', '=', previewVerCtx.tenantId)
                .execute()
            );
          },
        })
      ).rejects.toMatchObject({ status: 409, code: 'STALE_ACCESS_EPOCH' });
    });

    it('Round 5 regressions: post-lock expiry on restore/purge/move/Draflow, SCIM group lock serialization, sync root-delete expiry, governanceAccessEpoch, MCP post-audit savepoint rollback, share-grant early revoke, and direct maxDays bounds', async () => {
      async function waitForBlockedAdvisoryLock(holderPid: number) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const waiting = await adminPool.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
               FROM pg_locks waiter
               JOIN pg_locks holder
                 ON holder.database = waiter.database
                AND holder.locktype = 'advisory'
                AND waiter.locktype = 'advisory'
                AND holder.classid = waiter.classid
                AND holder.objid = waiter.objid
                AND holder.objsubid = waiter.objsubid
              WHERE holder.pid = $1
                AND holder.granted
                AND NOT waiter.granted`,
            [holderPid]
          );
          if (Number(waiting.rows[0]?.cnt ?? '0') > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for blocked advisory lock held by pid=${holderPid}`);
      }

      async function setExpiryAfterDbNowAndWait<T>(
        tenantId: string,
        permissionId: string,
        startWaiter: () => Promise<T>,
        intervalMs = 500
      ): Promise<T> {
        let waiterPromise: Promise<T> | undefined;
        await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
          const holderPid = (
            await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
          ).rows[0]!.pid;
          await lockTenantFolderHierarchy(tx, tenantId);
          const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
            UPDATE permissions
               SET expires_at = clock_timestamp() + (${intervalMs} || ' milliseconds')::interval
             WHERE tenant_id = ${tenantId}
               AND id = ${permissionId}
            RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
          `.execute(tx);
          const expTs = new Date(expSet.rows[0]!.exp_ts);
          expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
          waiterPromise = startWaiter();
          await waitForBlockedAdvisoryLock(holderPid);
          const waitStart = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          expect(new Date(waitStart.rows[0]!.ts).getTime()).toBeLessThan(expTs.getTime());
          const deadline = Date.now() + 3000;
          while (Date.now() < deadline) {
            const cur = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
            if (new Date(cur.rows[0]!.ts).getTime() > expTs.getTime() + 100) break;
            await new Promise((r) => setTimeout(r, 25));
          }
        });
        return waiterPromise!;
      }

      // R5-P1-01 (a): restoreFromTrash rejects grant expiring while blocked on hierarchy lock
      const r5Ctx = await seedTenantWithUsers();
      const memberUser = {
        id: r5Ctx.memberId,
        tenantId: r5Ctx.tenantId,
        email: `member@${r5Ctx.tenantId}.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const restorePermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, r5Ctx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: restorePermId,
            tenant_id: r5Ctx.tenantId,
            target_type: 'file',
            target_id: r5Ctx.fileId,
            grantee_type: 'user',
            grantee_id: r5Ctx.memberId,
            role: 'co_owner',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: r5Ctx.ownerId,
          })
          .execute();
        await tx
          .updateTable('files')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', r5Ctx.tenantId)
          .where('id', '=', r5Ctx.fileId)
          .execute();
      });
      const restoreErr = await setExpiryAfterDbNowAndWait(r5Ctx.tenantId, restorePermId, () =>
        restoreFromTrash(dbHandle.db, memberUser, {
          targetType: 'file',
          targetId: r5Ctx.fileId,
        }).catch((err: unknown) => err)
      );
      expect(restoreErr).toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
      const stillTrashed = await withTenantTransaction(dbHandle.db, r5Ctx.tenantId, (tx) =>
        tx
          .selectFrom('files')
          .select('deleted_at')
          .where('id', '=', r5Ctx.fileId)
          .executeTakeFirstOrThrow()
      );
      expect(stillTrashed.deleted_at).not.toBeNull();

      // R5-P1-01 (b): purgeTrashedFileInTx rejects grant expiring while blocked on hierarchy lock
      const purgeErr = await setExpiryAfterDbNowAndWait(r5Ctx.tenantId, restorePermId, () =>
        withTenantTransaction(dbHandle.db, r5Ctx.tenantId, (tx) =>
          purgeTrashedFileInTx(tx, memberUser, { fileId: r5Ctx.fileId })
        ).catch((err: unknown) => err)
      );
      expect(purgeErr).toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
      const stillExists = await withTenantTransaction(dbHandle.db, r5Ctx.tenantId, (tx) =>
        tx.selectFrom('files').select('id').where('id', '=', r5Ctx.fileId).executeTakeFirst()
      );
      expect(stillExists?.id).toBe(r5Ctx.fileId);

      // R5-P1-01 (c): POST /v1/oltp/folders/:id/move rejects grant expiring while blocked on hierarchy lock
      const moveCtx = await seedTenantWithUsers();
      const moveMemberUser = {
        id: moveCtx.memberId,
        tenantId: moveCtx.tenantId,
        email: `member@${moveCtx.tenantId}.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const moveSrc = await withTenantTransaction(dbHandle.db, moveCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: moveCtx.tenantId,
          actorId: moveCtx.ownerId,
          actorEmail: moveCtx.ownerUser.email,
          name: 'MoveSrc',
          parentId: moveCtx.folderId,
          classification: 'internal',
        })
      );
      const moveDst = await withTenantTransaction(dbHandle.db, moveCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: moveCtx.tenantId,
          actorId: moveCtx.ownerId,
          actorEmail: moveCtx.ownerUser.email,
          name: 'MoveDst',
          parentId: null,
          classification: 'internal',
        })
      );
      const moveSrcPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, moveCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: moveSrcPermId,
              tenant_id: moveCtx.tenantId,
              target_type: 'folder',
              target_id: moveSrc.folderId,
              grantee_type: 'user',
              grantee_id: moveCtx.memberId,
              role: 'co_owner',
              version: '1',
              expires_at: new Date(Date.now() + 60_000),
              granted_by: moveCtx.ownerId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: moveCtx.tenantId,
              target_type: 'folder',
              target_id: moveDst.folderId,
              grantee_type: 'user',
              grantee_id: moveCtx.memberId,
              role: 'editor',
              version: '1',
              expires_at: null,
              granted_by: moveCtx.ownerId,
            },
          ])
          .execute();
      });
      const moveRes = await setExpiryAfterDbNowAndWait(moveCtx.tenantId, moveSrcPermId, () =>
        moveCtx.testAuthFetch(moveCtx.memberId, `/v1/oltp/folders/${moveSrc.folderId}/move`, {
          method: 'POST',
          body: { targetParentId: moveDst.folderId, expectedVersion: 1 },
        })
      );
      expect(moveRes.status).toBe(403);
      const unmovedRow = await withTenantTransaction(dbHandle.db, moveCtx.tenantId, (tx) =>
        tx
          .selectFrom('folders')
          .select('parent_id')
          .where('id', '=', moveSrc.folderId)
          .executeTakeFirstOrThrow()
      );
      expect(unmovedRow.parent_id).toBe(moveCtx.folderId);
      void moveMemberUser;

      // R5-P1-01 (d): Draflow decideGovernanceApproval refuses share_allow if requester grant expires during hierarchy lock wait
      const draCtx = await seedTenantWithUsers();
      const draMemberUser = {
        id: draCtx.memberId,
        tenantId: draCtx.tenantId,
        email: `member@${draCtx.tenantId}.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const draReqPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, draCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: draReqPermId,
            tenant_id: draCtx.tenantId,
            target_type: 'file',
            target_id: draCtx.fileId,
            grantee_type: 'user',
            grantee_id: draCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: draCtx.ownerId,
          })
          .execute();
      });
      await withTenantTransaction(dbHandle.db, draCtx.tenantId, async (tx) => {
        await publishGovernanceRule(tx, draCtx.secAdminUser, {
          rule: {
            schema: RULE_SCHEMA,
            schemaVersion: 1,
            id: 'r5-share-rule',
            revision: 1,
            semanticsVersion: SEMANTICS_STRICT_1,
            title: 'R5 Share Rule',
            inputSchema: {
              id: 'r5-in',
              revision: 1,
              fields: { classification: { type: 'string', required: true, nullable: false } },
            },
            when: { field: 'classification', op: 'eq', value: 'internal' },
          },
        });
        await publishGovernanceWorkflow(tx, draCtx.secAdminUser, {
          definitionId: 'r5-share-wf',
          revision: 1,
          name: 'R5 Share Workflow',
          triggerEvent: 'file.share_requested',
          pinnedRuleId: 'r5-share-rule',
          pinnedRuleRevision: 1,
          approvalPolicyId: 'pol-r5-share',
          approvalPolicyRevision: 1,
        });
      });
      const draTrigger = await withTenantTransaction(dbHandle.db, draCtx.tenantId, (tx) =>
        triggerGovernanceEvent(tx, draMemberUser, {
          idempotencyKey: `r5-dra-${crypto.randomUUID()}`,
          triggerEvent: 'file.share_requested',
          targetFileId: draCtx.fileId,
          purpose: 'share_allow',
          definitionId: 'r5-share-wf',
          definitionRevision: 1,
          actionPayload: { scope: 'external_partner', expiresInHours: 24 },
        })
      );
      if (!('approval' in draTrigger) || !draTrigger.approval) {
        throw new Error('expected approval request for R5 Draflow test');
      }
      const approvalId = draTrigger.approval.id;
      const draDecideRes = await setExpiryAfterDbNowAndWait(draCtx.tenantId, draReqPermId, () =>
        withTenantTransaction(dbHandle.db, draCtx.tenantId, (tx) =>
          decideGovernanceApproval(tx, draCtx.secAdminUser, {
            requestId: approvalId,
            decision: 'approved',
          })
        )
      );
      if (!('operation' in draDecideRes)) {
        throw new Error('expected GovernanceOperationBundle from decideGovernanceApproval');
      }
      expect(draDecideRes.operation.status).toBe('refused');
      expect(draDecideRes.operation.failureReason).toContain('REQUESTER_AUTHZ_REVOKED');
      const draGrantCnt = await withTenantTransaction(dbHandle.db, draCtx.tenantId, (tx) =>
        tx
          .selectFrom('file_share_grants')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', draCtx.tenantId)
          .executeTakeFirstOrThrow()
      );
      expect(draGrantCnt.cnt).toBe('0');

      // R5-P2-01: Concurrent SCIM group membership changes + permission mutations + group delete serialize cleanly without deadlock
      const scimCtx = await seedTenantWithUsers();
      const extraMemberId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, scimCtx.tenantId, async (tx) => {
        await tx
          .insertInto('users')
          .values({
            id: extraMemberId,
            tenant_id: scimCtx.tenantId,
            email: `extra@${scimCtx.tenantId}.test`,
            display_name: 'Extra Member',
            role: 'member',
            user_type: 'member',
            status: 'active',
          })
          .execute();
      });
      const scimTok = await createScimToken(dbHandle.db, scimCtx.sysAdminUser, {
        name: 'R5 SCIM',
        idpIssuer: `https://idp.${scimCtx.tenantId}.test`,
      });
      const scimAuth = {
        scimTokenId: scimTok.scimToken.id,
        tenantId: scimCtx.tenantId,
        idpIssuer: scimTok.scimToken.idpIssuer,
        tokenName: scimTok.scimToken.name,
      };
      const [scimPatchRes, permGrantRes] = await Promise.all([
        scimPatchGroup(
          dbHandle.db,
          scimAuth,
          scimCtx.internalGroupId,
          { addMemberIds: [extraMemberId], removeMemberIds: [] },
          { correlationId: 'r5-scim-patch' }
        ),
        grantOrUpdatePermission(
          dbHandle.db,
          {},
          { user: scimCtx.ownerUser, ipAddress: '127.0.0.1', correlationId: 'r5-perm-grant' },
          {
            targetType: 'folder',
            targetId: scimCtx.folderId,
            granteeType: 'group',
            granteeId: scimCtx.internalGroupId,
            role: 'viewer',
            expiresAtProvided: false,
            expiresAt: null,
            idempotencyKey: crypto.randomUUID(),
          }
        ),
      ]);
      expect(scimPatchRes?.members.some((m) => m.value === extraMemberId)).toBe(true);
      expect(permGrantRes.created).toBe(true);
      const [scimDelRes, permUpdRes] = await Promise.allSettled([
        scimDeleteGroup(dbHandle.db, scimAuth, scimCtx.internalGroupId, {
          correlationId: 'r5-scim-del',
        }),
        updatePermissionById(
          dbHandle.db,
          {},
          { user: scimCtx.ownerUser, ipAddress: '127.0.0.1', correlationId: 'r5-perm-upd' },
          {
            permissionId: permGrantRes.permissionId,
            expectedVersion: 1,
            role: 'editor',
            expiresAtProvided: false,
            expiresAt: null,
            idempotencyKey: crypto.randomUUID(),
          }
        ),
      ]);
      // Either SCIM deleted first (perm update sees 404) or perm update ran first (both succeed); zero deadlocks.
      expect(scimDelRes.status).toBe('fulfilled');
      if (permUpdRes.status === 'rejected') {
        expect(permUpdRes.reason).toMatchObject({ status: 404, code: 'NOT_FOUND' });
      }

      // R5-P2-02: Web /api/sync/delta root-folder deletion event checks expiry for BOTH direct-user and group grants
      const syncCtx = await seedTenantWithUsers();
      const delFolderUser = await withTenantTransaction(dbHandle.db, syncCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: syncCtx.tenantId,
          actorId: syncCtx.ownerId,
          actorEmail: syncCtx.ownerUser.email,
          name: 'DeletedRootDirect',
          parentId: null,
          classification: 'internal',
        })
      );
      const delFolderGroup = await withTenantTransaction(dbHandle.db, syncCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: syncCtx.tenantId,
          actorId: syncCtx.ownerId,
          actorEmail: syncCtx.ownerUser.email,
          name: 'DeletedRootGroup',
          parentId: null,
          classification: 'internal',
        })
      );
      const directDelPermId = crypto.randomUUID();
      const groupDelPermId = crypto.randomUUID();
      let baselineSeq = '0';
      await withTenantTransaction(dbHandle.db, syncCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: directDelPermId,
              tenant_id: syncCtx.tenantId,
              target_type: 'folder',
              target_id: delFolderUser.folderId,
              grantee_type: 'user',
              grantee_id: syncCtx.memberId,
              role: 'viewer',
              version: '1',
              expires_at: new Date(Date.now() + 60_000),
              granted_by: syncCtx.ownerId,
            },
            {
              id: groupDelPermId,
              tenant_id: syncCtx.tenantId,
              target_type: 'folder',
              target_id: delFolderGroup.folderId,
              grantee_type: 'group',
              grantee_id: syncCtx.internalGroupId,
              role: 'viewer',
              version: '1',
              expires_at: new Date(Date.now() + 60_000),
              granted_by: syncCtx.ownerId,
            },
          ])
          .execute();
        const cur = await tx
          .selectFrom('sync_changes')
          .select(sql<string>`COALESCE(MAX(seq), 0)::text`.as('max_seq'))
          .where('tenant_id', '=', syncCtx.tenantId)
          .executeTakeFirstOrThrow();
        baselineSeq = cur.max_seq;
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', syncCtx.tenantId)
          .where('id', 'in', [delFolderUser.folderId, delFolderGroup.folderId])
          .execute();
        await tx
          .insertInto('sync_changes')
          .values([
            {
              tenant_id: syncCtx.tenantId,
              entity_type: 'folder',
              entity_id: delFolderUser.folderId,
              folder_id: null,
              action: 'folder.deleted',
              payload_json: { name: 'DeletedRootDirect' },
            },
            {
              tenant_id: syncCtx.tenantId,
              entity_type: 'folder',
              entity_id: delFolderGroup.folderId,
              folder_id: null,
              action: 'folder.deleted',
              payload_json: { name: 'DeletedRootGroup' },
            },
          ])
          .execute();
      });
      const epochBeforeDel = await withTenantTransaction(dbHandle.db, syncCtx.tenantId, (tx) =>
        resolveAuthzEpoch(tx, syncCtx.tenantId, syncCtx.memberId)
      );
      const deltaBeforeRes = await syncCtx.webFetch(
        syncCtx.memberId,
        `/api/sync/delta?sinceSeq=${baselineSeq}&authzEpoch=${encodeURIComponent(epochBeforeDel)}`
      );
      expect(deltaBeforeRes.status).toBe(200);
      const deltaBefore = (await deltaBeforeRes.json()) as {
        resetRequired: boolean;
        changes: Array<{ entityId?: string }>;
      };
      expect(deltaBefore.resetRequired).toBe(false);
      expect(deltaBefore.changes.map((c) => c.entityId)).toEqual(
        expect.arrayContaining([delFolderUser.folderId, delFolderGroup.folderId])
      );
      // Expire both grants and re-check with current epoch -> BOTH deletion events must be hidden.
      await withTenantTransaction(dbHandle.db, syncCtx.tenantId, (tx) =>
        tx
          .updateTable('permissions')
          .set({ expires_at: new Date(Date.now() - 5_000) })
          .where('tenant_id', '=', syncCtx.tenantId)
          .where('id', 'in', [directDelPermId, groupDelPermId])
          .execute()
      );
      const epochAfterDel = await withTenantTransaction(dbHandle.db, syncCtx.tenantId, (tx) =>
        resolveAuthzEpoch(tx, syncCtx.tenantId, syncCtx.memberId)
      );
      const deltaAfterRes = await syncCtx.webFetch(
        syncCtx.memberId,
        `/api/sync/delta?sinceSeq=${baselineSeq}&authzEpoch=${encodeURIComponent(epochAfterDel)}`
      );
      expect(deltaAfterRes.status).toBe(200);
      const deltaAfter = (await deltaAfterRes.json()) as {
        resetRequired: boolean;
        changes: Array<{ entityId?: string }>;
      };
      expect(deltaAfter.resetRequired).toBe(false);
      expect(deltaAfter.changes.map((c) => c.entityId)).not.toContain(delFolderUser.folderId);
      expect(deltaAfter.changes.map((c) => c.entityId)).not.toContain(delFolderGroup.folderId);

      // R5-P2-03: /v1/oltp/auth/me exposes governanceAccessEpoch compatible with X-AccessKit-Expected-Epoch
      const epochCtx = await seedTenantWithUsers();
      await withTenantTransaction(dbHandle.db, epochCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: epochCtx.tenantId,
            target_type: 'folder',
            target_id: epochCtx.folderId,
            grantee_type: 'user',
            grantee_id: epochCtx.sysAdminId,
            role: 'viewer',
            version: '1',
            expires_at: new Date(Date.now() - 60_000),
            granted_by: epochCtx.ownerId,
          })
          .execute()
      );
      const meEpochRes = await epochCtx.testAuthFetch(epochCtx.sysAdminId, '/v1/oltp/auth/me');
      expect(meEpochRes.status).toBe(200);
      const meEpochJson = (await meEpochRes.json()) as {
        accessEpoch: string;
        governanceAccessEpoch: string;
      };
      expect(meEpochJson.accessEpoch).toContain(':x1:');
      expect(meEpochJson.governanceAccessEpoch).toMatch(/^\d+:\d+$/);
      expect(meEpochJson.accessEpoch.startsWith(`${meEpochJson.governanceAccessEpoch}:x1:`)).toBe(
        true
      );
      const govHeaders = { 'x-accesskit-expected-epoch': meEpochJson.governanceAccessEpoch };
      expect(
        (
          await epochCtx.testAuthFetch(
            epochCtx.sysAdminId,
            '/v1/oltp/governance/tenant-policy/external-share-expiry',
            { headers: govHeaders }
          )
        ).status
      ).toBe(200);
      expect(
        (
          await epochCtx.testAuthFetch(
            epochCtx.sysAdminId,
            '/v1/oltp/governance/tenant-policy/external-share-expiry/preview',
            { method: 'POST', body: { mode: 'optional', maxDays: null }, headers: govHeaders }
          )
        ).status
      ).toBe(200);
      expect(
        (
          await epochCtx.testAuthFetch(
            epochCtx.sysAdminId,
            '/v1/oltp/governance/tenant-policy/external-share-expiry',
            {
              method: 'PATCH',
              body: { mode: 'optional', maxDays: null, expectedVersion: '1', reason: 'Epoch split test' },
              headers: govHeaders,
            }
          )
        ).status
      ).toBe(200);

      // R5-P2-04: MCP savepoint rolls back allowed audit/outbox if a permission expires during audit persistence
      const mcpSpCtx = await seedTenantWithUsers();
      const baseMs = Date.now();
      const expPermAt = new Date(baseMs + 2_000);
      await withTenantTransaction(dbHandle.db, mcpSpCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: mcpSpCtx.tenantId,
            target_type: 'folder',
            target_id: mcpSpCtx.folderId,
            grantee_type: 'user',
            grantee_id: mcpSpCtx.memberId,
            role: 'viewer',
            version: '1',
            expires_at: expPermAt,
            granted_by: mcpSpCtx.ownerId,
          })
          .execute()
      );
      const mcpSpMember = {
        id: mcpSpCtx.memberId,
        tenantId: mcpSpCtx.tenantId,
        email: `member@${mcpSpCtx.tenantId}.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const mcpSpTok = await createApiToken(
        dbHandle.db,
        mcpSpMember,
        {
          name: 'R5 MCP Savepoint Token',
          purpose: 'R5-P2-04',
          scopes: ['search:read', 'files:versions:read'],
          folderIds: [mcpSpCtx.folderId],
          includeSubfolders: true,
          expiresInDays: 7,
        },
        {}
      );
      const initialEpoch = await withTenantTransaction(dbHandle.db, mcpSpCtx.tenantId, (tx) =>
        resolveAuthzEpoch(tx, mcpSpCtx.tenantId, mcpSpCtx.memberId, { asOf: new Date(baseMs) })
      );
      let currentClock = new Date(baseMs);
      const mcpSpResult = await verifyAndAuditMcpDelivery(
        dbHandle.db,
        {
          ...mcpSpMember,
          apiToken: {
            id: mcpSpTok.apiToken.id,
            tokenPrefix: mcpSpTok.apiToken.tokenPrefix,
            scopes: ['search:read', 'files:versions:read'],
            folderIds: [mcpSpCtx.folderId],
            includeSubfolders: true,
            expiresAt: new Date(Date.now() + 7 * DAY_MS).toISOString(),
          },
        },
        {
          toolName: 'find_files',
          expectedAccessEpoch: initialEpoch,
          syntheticOnly: true,
          folderId: mcpSpCtx.folderId,
          includeSubfolders: true,
          deliveredFileIds: [mcpSpCtx.fileId],
          deliveredFileCurrentVersionIds: [mcpSpCtx.versionId],
          resultCount: 1,
          correlationId: 'r5-p2-04-corr',
        },
        {
          mcpSyntheticAllowedTenantIds: [mcpSpCtx.tenantId],
          nowFn: () => currentClock,
          onAfterMcpAllowedAuditWrite: async () => {
            currentClock = new Date(baseMs + 5_000);
          },
        }
      );
      expect(mcpSpResult).toMatchObject({ ok: false, status: 409, code: 'STALE_CONTEXT', auditRecorded: true });
      const mcpSpAudits = await withTenantTransaction(dbHandle.db, mcpSpCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('action')
          .where('tenant_id', '=', mcpSpCtx.tenantId)
          .where('correlation_id', '=', 'r5-p2-04-corr')
          .execute()
      );
      expect(mcpSpAudits.map((a) => a.action)).toEqual(['mcp.metadata_denied']);

      // R5-P2-05: Individual early revocation of file_share_grants (external_partner)
      const revCtx = await seedTenantWithUsers();
      const grant1Id = crypto.randomUUID();
      const grant2Id = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, revCtx.tenantId, (tx) =>
        tx
          .insertInto('file_share_grants')
          .values([
            {
              id: grant1Id,
              tenant_id: revCtx.tenantId,
              file_id: revCtx.fileId,
              scope: 'external_partner',
              granted_by: revCtx.ownerId,
              approved_by: revCtx.secAdminId,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(Date.now() + 7 * DAY_MS),
            },
            {
              id: grant2Id,
              tenant_id: revCtx.tenantId,
              file_id: revCtx.fileId,
              scope: 'external_partner',
              granted_by: revCtx.ownerId,
              approved_by: revCtx.secAdminId,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(Date.now() + 7 * DAY_MS),
            },
          ])
          .execute()
      );
      // Verify delivery ticket works BEFORE early revoke
      const ticketBefore = await withTenantTransaction(dbHandle.db, revCtx.tenantId, (tx) =>
        issueDeliveryTicket(tx, revCtx.ownerUser, {
          fileId: revCtx.fileId,
          intent: 'preview',
          shareGrantId: grant1Id,
          ticketSecret: TICKET_SECRET,
          gatewayBaseUrl: 'http://127.0.0.1:18080',
        })
      );
      if ('denied' in ticketBefore) throw new Error('expected issued delivery ticket');
      expect(ticketBefore.jti).toBeTruthy();

      // Unauthorized member without visibility gets 404 (no existence oracle)
      expect(
        (
          await revCtx.testAuthFetch(
            revCtx.memberId,
            `/v1/oltp/governance/share-grants/${grant1Id}/revoke`,
            { method: 'POST' }
          )
        ).status
      ).toBe(404);

      // Viewer without permission.manage gets 403
      await withTenantTransaction(dbHandle.db, revCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: revCtx.tenantId,
            target_type: 'file',
            target_id: revCtx.fileId,
            grantee_type: 'user',
            grantee_id: revCtx.memberId,
            role: 'viewer',
            version: '1',
            expires_at: null,
            granted_by: revCtx.ownerId,
          })
          .execute()
      );
      expect(
        (
          await revCtx.testAuthFetch(
            revCtx.memberId,
            `/v1/oltp/governance/share-grants/${grant1Id}/revoke`,
            { method: 'POST' }
          )
        ).status
      ).toBe(403);

      // Owner revokes grant1 via direct OLTP endpoint
      const revRes1 = await revCtx.testAuthFetch(
        revCtx.ownerId,
        `/v1/oltp/governance/share-grants/${grant1Id}/revoke`,
        { method: 'POST' }
      );
      expect(revRes1.status).toBe(200);
      expect(revRes1.headers.get('cache-control')).toBe('private, no-store');

      // Second revoke returns 409 SHARE_GRANT_ALREADY_REVOKED
      const revDup = await revCtx.testAuthFetch(
        revCtx.ownerId,
        `/v1/oltp/governance/share-grants/${grant1Id}/revoke`,
        { method: 'POST' }
      );
      expect(revDup.status).toBe(409);
      expect(((await revDup.json()) as { code: string }).code).toBe('SHARE_GRANT_ALREADY_REVOKED');

      // Delivery reauthorization & new ticket issue for grant1 immediately fail
      const reauthAfter = await withTenantTransaction(dbHandle.db, revCtx.tenantId, (tx) =>
        reauthorizeDelivery(tx, {
          ticketJti: ticketBefore.jti,
          tenantId: revCtx.tenantId,
          actorId: revCtx.ownerId,
          fileId: revCtx.fileId,
          fileVersion: ticketBefore.fileVersion,
          intent: 'preview',
          shareGrantId: grant1Id,
          authzEpoch: ticketBefore.authzEpoch,
        })
      );
      expect(reauthAfter.allowed).toBe(false);

      // Web BFF endpoint revokes grant2
      const revRes2 = await revCtx.webFetch(
        revCtx.ownerId,
        `/api/share-grants/${grant2Id}/revoke`,
        { method: 'POST' }
      );
      expect(revRes2.status).toBe(200);
      expect(revRes2.headers.get('cache-control')).toBe('private, no-store');

      // API-token principal and suspended actor are rejected on revokeFileShareGrantById (403 FORBIDDEN)
      await expect(
        revokeFileShareGrantById(
          dbHandle.db,
          {},
          {
            user: {
              ...revCtx.ownerUser,
              apiToken: {
                id: crypto.randomUUID(),
                tokenPrefix: 'fls_test',
                scopes: ['files:versions:read'],
                folderIds: [revCtx.folderId],
                includeSubfolders: true,
                expiresAt: new Date(Date.now() + DAY_MS).toISOString(),
              },
            },
            ipAddress: '127.0.0.1',
            correlationId: 'r5-rev-tok',
          },
          { grantId: grant1Id }
        )
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

      await withTenantTransaction(dbHandle.db, revCtx.tenantId, (tx) =>
        tx
          .updateTable('users')
          .set({ status: 'suspended' })
          .where('tenant_id', '=', revCtx.tenantId)
          .where('id', '=', revCtx.ownerId)
          .execute()
      );
      await expect(
        revokeFileShareGrantById(
          dbHandle.db,
          {},
          {
            user: revCtx.ownerUser,
            ipAddress: '127.0.0.1',
            correlationId: 'r5-rev-susp',
          },
          { grantId: grant1Id }
        )
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

      const revAudits = await withTenantTransaction(dbHandle.db, revCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('action')
          .where('tenant_id', '=', revCtx.tenantId)
          .where('action', '=', 'share_grant.revoked')
          .execute()
      );
      expect(revAudits).toHaveLength(2);

      // R5-P3-01: Direct repository calls enforce maxDays integer bounds (1..3650)
      for (const badMaxDays of [0, -1, 3651]) {
        await expect(
          previewExternalShareExpiryPolicyChange(dbHandle.db, {
            user: revCtx.sysAdminUser,
            mode: 'required',
            maxDays: badMaxDays,
          })
        ).rejects.toMatchObject({ status: 400 });
        await expect(
          updateExternalShareExpiryPolicy(dbHandle.db, {
            user: revCtx.sysAdminUser,
            expectedVersion: '1',
            mode: 'required',
            maxDays: badMaxDays,
          })
        ).rejects.toMatchObject({ status: 400 });
      }
    });

    it('Round 6 regressions: Web upload expiry-aware epoch, row/hierarchy post-lock expiry, share-grant hidden-404 auditing, and external_partner scope restriction', async () => {
      async function waitForBlockedAdvisoryLock(holderPid: number) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const waiting = await adminPool.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
               FROM pg_locks waiter
               JOIN pg_locks holder
                 ON holder.database = waiter.database
                AND holder.locktype = 'advisory'
                AND waiter.locktype = 'advisory'
                AND holder.classid = waiter.classid
                AND holder.objid = waiter.objid
                AND holder.objsubid = waiter.objsubid
              WHERE holder.pid = $1
                AND holder.granted
                AND NOT waiter.granted`,
            [holderPid]
          );
          if (Number(waiting.rows[0]?.cnt ?? '0') > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for blocked advisory lock held by pid=${holderPid}`);
      }

      async function waitForBlockedRelationLock(holderPid: number) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const waiting = await adminPool.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
               FROM pg_stat_activity
              WHERE $1 = ANY(pg_blocking_pids(pid))`,
            [holderPid]
          );
          if (Number(waiting.rows[0]?.cnt ?? '0') > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for blocked row lock held by pid=${holderPid}`);
      }

      // R6-P1-01 (a): Web upload succeeds end-to-end when caller already has an unrelated expired permission (:x1:)
      const upCtx = await seedTenantWithUsers();
      const expiredOtherFolder = await withTenantTransaction(dbHandle.db, upCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: upCtx.tenantId,
          actorId: upCtx.ownerId,
          actorEmail: upCtx.ownerUser.email,
          name: 'UnrelatedExpiredFolder',
          parentId: null,
          classification: 'internal',
        })
      );
      await withTenantTransaction(dbHandle.db, upCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: upCtx.tenantId,
              target_type: 'folder',
              target_id: expiredOtherFolder.folderId,
              grantee_type: 'user',
              grantee_id: upCtx.memberId,
              role: 'viewer',
              version: '1',
              expires_at: new Date(Date.now() - 60_000),
              granted_by: upCtx.ownerId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: upCtx.tenantId,
              target_type: 'folder',
              target_id: upCtx.folderId,
              grantee_type: 'user',
              grantee_id: upCtx.memberId,
              role: 'editor',
              version: '1',
              expires_at: null,
              granted_by: upCtx.ownerId,
            },
          ])
          .execute()
      );
      const upPayload = Buffer.from('r6-p1-01-upload-body', 'utf8');
      const upSha = crypto.createHash('sha256').update(upPayload).digest('hex');
      const initOk = await upCtx.webFetch(upCtx.memberId, '/api/files/upload-init', {
        method: 'POST',
        body: {
          folderId: upCtx.folderId,
          fileName: 'expired-unrelated-ok.txt',
          sizeBytes: upPayload.byteLength,
          mimeType: 'text/plain',
          expectedSha256: upSha,
        },
      });
      expect(initOk.status).toBe(200);
      const initOkJson = (await initOk.json()) as { versionId: string };
      const upPutHeaders = async (userId: string, sessionId: string, body: Buffer) => {
        const rawTok = crypto.randomBytes(32).toString('base64url');
        const tokHash = await sha256Hex(rawTok);
        await withTenantTransaction(dbHandle.db, upCtx.tenantId, (tx) =>
          tx
            .insertInto('sessions')
            .values({
              id: crypto.randomUUID(),
              tenant_id: upCtx.tenantId,
              user_id: userId,
              token_hash: tokHash,
              ip_address: '127.0.0.1',
              user_agent: 'vitest',
              expires_at: new Date(Date.now() + DAY_MS),
            })
            .execute()
        );
        return upCtx.app.fetch(
          new Request(`${APP_ORIGIN}/api/files/upload-put/${sessionId}`, {
            method: 'PUT',
            headers: {
              Cookie: `${LOCAL_DEV_SESSION_COOKIE}=${rawTok}`,
              Origin: APP_ORIGIN,
              'Content-Type': 'text/plain',
            },
            body,
          })
        );
      };
      const putOk = await upPutHeaders(upCtx.memberId, initOkJson.versionId, upPayload);
      expect(putOk.status).toBe(200);
      const completeOk = await upCtx.webFetch(upCtx.memberId, '/api/files/upload-complete', {
        method: 'POST',
        body: { versionId: initOkJson.versionId },
      });
      expect(completeOk.status).toBe(201);

      // R6-P1-01 (b): Expiring an active permission AFTER upload-init causes upload-put to return 409 AUTHZ_EPOCH_STALE
      const expiringOtherFolder = await withTenantTransaction(dbHandle.db, upCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: upCtx.tenantId,
          actorId: upCtx.ownerId,
          actorEmail: upCtx.ownerUser.email,
          name: 'UnrelatedExpiringFolder',
          parentId: null,
          classification: 'internal',
        })
      );
      const activeExpPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, upCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: activeExpPermId,
            tenant_id: upCtx.tenantId,
            target_type: 'folder',
            target_id: expiringOtherFolder.folderId,
            grantee_type: 'user',
            grantee_id: upCtx.memberId,
            role: 'viewer',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: upCtx.ownerId,
          })
          .execute()
      );
      const initStale = await upCtx.webFetch(upCtx.memberId, '/api/files/upload-init', {
        method: 'POST',
        body: {
          folderId: upCtx.folderId,
          fileName: 'will-stale.txt',
          sizeBytes: upPayload.byteLength,
          mimeType: 'text/plain',
          expectedSha256: upSha,
        },
      });
      expect(initStale.status).toBe(200);
      const initStaleJson = (await initStale.json()) as { versionId: string };
      await withTenantTransaction(dbHandle.db, upCtx.tenantId, (tx) =>
        tx
          .updateTable('permissions')
          .set({ expires_at: new Date(Date.now() - 5_000) })
          .where('tenant_id', '=', upCtx.tenantId)
          .where('id', '=', activeExpPermId)
          .execute()
      );
      const putStale = await upPutHeaders(upCtx.memberId, initStaleJson.versionId, upPayload);
      expect(putStale.status).toBe(409);
      expect(((await putStale.json()) as { code: string }).code).toBe('AUTHZ_EPOCH_STALE');

      // R6-P1-02 (a): Folder create rejects grant expiring while blocked on hierarchy lock
      const r6LockCtx = await seedTenantWithUsers();
      const createPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, r6LockCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: createPermId,
            tenant_id: r6LockCtx.tenantId,
            target_type: 'folder',
            target_id: r6LockCtx.folderId,
            grantee_type: 'user',
            grantee_id: r6LockCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: r6LockCtx.ownerId,
          })
          .execute()
      );
      let createWaitErr: Response | undefined;
      let createWaitPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, r6LockCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await lockTenantFolderHierarchy(tx, r6LockCtx.tenantId);
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${r6LockCtx.tenantId}
             AND id = ${createPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        createWaitPromise = r6LockCtx
          .testAuthFetch(r6LockCtx.memberId, '/v1/oltp/folders', {
            method: 'POST',
            body: { parentId: r6LockCtx.folderId, name: 'ShouldNotExist', classification: 'internal' },
          })
          .then((r) => {
            createWaitErr = r;
          });
        await waitForBlockedAdvisoryLock(holderPid);
        const waitStart = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
        expect(new Date(waitStart.rows[0]!.ts).getTime()).toBeLessThan(expTs.getTime());
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const cur = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          if (new Date(cur.rows[0]!.ts).getTime() > expTs.getTime() + 100) break;
          await new Promise((r) => setTimeout(r, 25));
        }
      });
      await createWaitPromise;
      expect(createWaitErr!.status).toBe(403);
      const badFolder = await withTenantTransaction(dbHandle.db, r6LockCtx.tenantId, (tx) =>
        tx
          .selectFrom('folders')
          .select('id')
          .where('tenant_id', '=', r6LockCtx.tenantId)
          .where('name', '=', 'ShouldNotExist')
          .execute()
      );
      expect(badFolder).toHaveLength(0);

      // R6-P1-02 (b): PATCH /api/files/:fileId rejects grant expiring while blocked on target file row lock
      const filePermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, r6LockCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: filePermId,
            tenant_id: r6LockCtx.tenantId,
            target_type: 'file',
            target_id: r6LockCtx.fileId,
            grantee_type: 'user',
            grantee_id: r6LockCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: r6LockCtx.ownerId,
          })
          .execute()
      );
      let renameRes: Response | undefined;
      let renamePromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, r6LockCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', r6LockCtx.tenantId)
          .where('id', '=', r6LockCtx.fileId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${r6LockCtx.tenantId}
             AND id = ${filePermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        renamePromise = r6LockCtx
          .webFetch(r6LockCtx.memberId, `/api/files/${r6LockCtx.fileId}`, {
            method: 'PATCH',
            body: { name: 'renamed-after-expiry.txt', expectedVersion: 1 },
          })
          .then((r) => {
            renameRes = r;
          });
        await waitForBlockedRelationLock(holderPid);
        const waitStart = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
        expect(new Date(waitStart.rows[0]!.ts).getTime()).toBeLessThan(expTs.getTime());
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const cur = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          if (new Date(cur.rows[0]!.ts).getTime() > expTs.getTime() + 100) break;
          await new Promise((r) => setTimeout(r, 25));
        }
      });
      await renamePromise;
      expect(renameRes!.status).toBe(403);
      expect(((await renameRes!.json()) as { code: string }).code).toBe('FORBIDDEN');
      const unrenamed = await withTenantTransaction(dbHandle.db, r6LockCtx.tenantId, (tx) =>
        tx
          .selectFrom('files')
          .select('name')
          .where('id', '=', r6LockCtx.fileId)
          .executeTakeFirstOrThrow()
      );
      expect(unrenamed.name).toBe('quarterly-report.txt');

      // R6-P2-01 & R6-P2-02: Hidden-404 durable denial audit + external_partner scope restriction
      const sgCtx = await seedTenantWithUsers();
      const extGrantId = crypto.randomUUID();
      const intGrantId = crypto.randomUUID();
      const compGrantId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, sgCtx.tenantId, (tx) =>
        tx
          .insertInto('file_share_grants')
          .values([
            {
              id: extGrantId,
              tenant_id: sgCtx.tenantId,
              file_id: sgCtx.fileId,
              scope: 'external_partner',
              granted_by: sgCtx.ownerId,
              approved_by: sgCtx.secAdminId,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(Date.now() + 7 * DAY_MS),
            },
            {
              id: intGrantId,
              tenant_id: sgCtx.tenantId,
              file_id: sgCtx.fileId,
              scope: 'internal_link',
              granted_by: sgCtx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(Date.now() + 7 * DAY_MS),
            },
            {
              id: compGrantId,
              tenant_id: sgCtx.tenantId,
              file_id: sgCtx.fileId,
              scope: 'company_read',
              granted_by: sgCtx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(Date.now() + 7 * DAY_MS),
            },
          ])
          .execute()
      );

      // R6-P2-01 & R7-P3-01: Distinct correlation IDs assert EXACTLY 1 complete audit row per route
      const denyOltpCorr = 'r7-sg-deny-oltp';
      const denyBffCorr = 'r7-sg-deny-bff';
      const denyOltp = await sgCtx.testAuthFetch(
        sgCtx.memberId,
        `/v1/oltp/governance/share-grants/${extGrantId}/revoke`,
        { method: 'POST', headers: { 'X-Request-Id': denyOltpCorr } }
      );
      expect(denyOltp.status).toBe(404);
      const denyBff = await sgCtx.webFetch(
        sgCtx.memberId,
        `/api/share-grants/${extGrantId}/revoke`,
        { method: 'POST', headers: { 'X-Request-Id': denyBffCorr } }
      );
      expect(denyBff.status).toBe(404);
      for (const corr of [denyOltpCorr, denyBffCorr]) {
        const rows = await withTenantTransaction(dbHandle.db, sgCtx.tenantId, (tx) =>
          tx
            .selectFrom('audit_logs')
            .select(['actor_id', 'action', 'status', 'target_type', 'target_id', 'metadata_json'])
            .where('tenant_id', '=', sgCtx.tenantId)
            .where('correlation_id', '=', corr)
            .execute()
        );
        expect(rows).toHaveLength(1);
        expect(rows[0]).toMatchObject({
          actor_id: sgCtx.memberId,
          action: 'permission.delete_denied',
          status: 'blocked',
          target_type: 'share_grant',
          target_id: extGrantId,
          metadata_json: expect.objectContaining({ reason: 'not_authorized_hidden' }),
        });
      }

      // Nonexistent grantId -> 404 and 0 permission.delete_denied audit rows
      const missingGrantId = crypto.randomUUID();
      expect(
        (
          await sgCtx.testAuthFetch(
            sgCtx.memberId,
            `/v1/oltp/governance/share-grants/${missingGrantId}/revoke`,
            { method: 'POST' }
          )
        ).status
      ).toBe(404);
      const missingAudits = await withTenantTransaction(dbHandle.db, sgCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', sgCtx.tenantId)
          .where('action', '=', 'permission.delete_denied')
          .where('target_id', '=', missingGrantId)
          .execute()
      );
      expect(missingAudits).toHaveLength(0);

      // R6-P2-02 & R7-P3-01: Full 2x2 matrix for internal_link and company_read across both routes
      for (const scopeId of [intGrantId, compGrantId]) {
        for (const fn of ['oltp', 'bff'] as const) {
          const reqPath =
            fn === 'oltp'
              ? `/v1/oltp/governance/share-grants/${scopeId}/revoke`
              : `/api/share-grants/${scopeId}/revoke`;
          const res =
            fn === 'oltp'
              ? await sgCtx.testAuthFetch(sgCtx.ownerId, reqPath, { method: 'POST' })
              : await sgCtx.webFetch(sgCtx.ownerId, reqPath, { method: 'POST' });
          expect(res.status).toBe(404);
          expect(((await res.json()) as { code: string }).code).toBe('SHARE_GRANT_NOT_FOUND');
          const row = await withTenantTransaction(dbHandle.db, sgCtx.tenantId, (tx) =>
            tx
              .selectFrom('file_share_grants')
              .select('revoked_at')
              .where('id', '=', scopeId)
              .executeTakeFirstOrThrow()
          );
          expect(row.revoked_at).toBeNull();
          const nonExtAudits = await withTenantTransaction(dbHandle.db, sgCtx.tenantId, (tx) =>
            tx
              .selectFrom('audit_logs')
              .select('id')
              .where('tenant_id', '=', sgCtx.tenantId)
              .where('target_id', '=', scopeId)
              .execute()
          );
          expect(nonExtAudits).toHaveLength(0);
        }
      }
      // Delivery ticket for internal_link grant still succeeds
      const intTicket = await withTenantTransaction(dbHandle.db, sgCtx.tenantId, (tx) =>
        issueDeliveryTicket(tx, sgCtx.ownerUser, {
          fileId: sgCtx.fileId,
          intent: 'preview',
          shareGrantId: intGrantId,
          ticketSecret: TICKET_SECRET,
          gatewayBaseUrl: 'http://127.0.0.1:18080',
        })
      );
      expect('denied' in intTicket).toBe(false);
    });

    it('Round 7 regressions: operation-linked upload replay, parent/perm/file row-lock expiry, soft-deleted share-grant audit parity, and grant-only/mixed policy epoch+sync', async () => {
      // Helpers for waiting on advisory / row locks
      async function waitForBlockedRowLock(holderPid: number) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const waiting = await adminPool.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
               FROM pg_stat_activity
              WHERE $1 = ANY(pg_blocking_pids(pid))`,
            [holderPid]
          );
          if (Number(waiting.rows[0]?.cnt ?? '0') > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for blocked row lock held by pid=${holderPid}`);
      }

      // 1. R7-P1-01 / R7-P3-01: Operation-linked Web upload init -> replay -> put -> complete
      const opCtx = await seedTenantWithUsers();
      await withTenantTransaction(dbHandle.db, opCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: opCtx.tenantId,
            target_type: 'folder',
            target_id: opCtx.folderId,
            grantee_type: 'user',
            grantee_id: opCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: null,
            granted_by: opCtx.ownerId,
          })
          .execute()
      );
      const opId = crypto.randomUUID();
      const opPayload = Buffer.from('r7-operation-linked-upload-body', 'utf8');
      const opSha = crypto.createHash('sha256').update(opPayload).digest('hex');
      const opInit1 = await opCtx.webFetch(opCtx.memberId, '/api/files/upload-init', {
        method: 'POST',
        body: {
          folderId: opCtx.folderId,
          fileName: 'r7-op-file.txt',
          sizeBytes: opPayload.byteLength,
          mimeType: 'text/plain',
          expectedSha256: opSha,
          operationId: opId,
        },
      });
      expect(opInit1.status).toBe(200);
      const opInit1Json = (await opInit1.json()) as { versionId: string; operationId: string; replayed: boolean };
      expect(opInit1Json.operationId).toBe(opId);
      expect(opInit1Json.replayed).toBe(false);

      const opReplay = await opCtx.webFetch(opCtx.memberId, '/api/files/upload-init', {
        method: 'POST',
        body: {
          folderId: opCtx.folderId,
          fileName: 'r7-op-file.txt',
          sizeBytes: opPayload.byteLength,
          mimeType: 'text/plain',
          expectedSha256: opSha,
          operationId: opId,
        },
      });
      expect(opReplay.status).toBe(200);
      const opReplayJson = (await opReplay.json()) as { versionId: string; replayed: boolean };
      expect(opReplayJson.replayed).toBe(true);
      expect(opReplayJson.versionId).toBe(opInit1Json.versionId);

      // PUT with member session
      const rawTok = crypto.randomBytes(32).toString('base64url');
      const tokHash = await sha256Hex(rawTok);
      await withTenantTransaction(dbHandle.db, opCtx.tenantId, (tx) =>
        tx
          .insertInto('sessions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: opCtx.tenantId,
            user_id: opCtx.memberId,
            token_hash: tokHash,
            ip_address: '127.0.0.1',
            user_agent: 'vitest',
            expires_at: new Date(Date.now() + DAY_MS),
          })
          .execute()
      );
      const opPut = await opCtx.app.fetch(
        new Request(`${APP_ORIGIN}/api/files/upload-put/${opInit1Json.versionId}`, {
          method: 'PUT',
          headers: {
            Cookie: `${LOCAL_DEV_SESSION_COOKIE}=${rawTok}`,
            Origin: APP_ORIGIN,
            'Content-Type': 'text/plain',
          },
          body: opPayload,
        })
      );
      expect(opPut.status).toBe(200);
      const opComplete = await opCtx.webFetch(opCtx.memberId, '/api/files/upload-complete', {
        method: 'POST',
        body: { versionId: opInit1Json.versionId, operationId: opId },
      });
      expect(opComplete.status).toBe(201);

      // 2. R7-P1-02 (a): grantOrUpdatePermission rejects caller grant expiring while blocked on permissions FOR UPDATE
      const permCtx = await seedTenantWithUsers();
      const callerPermId = crypto.randomUUID();
      const targetPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, permCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values([
            {
              id: callerPermId,
              tenant_id: permCtx.tenantId,
              target_type: 'folder',
              target_id: permCtx.folderId,
              grantee_type: 'user',
              grantee_id: permCtx.memberId,
              role: 'co_owner',
              version: '1',
              expires_at: new Date(Date.now() + 60_000),
              granted_by: permCtx.ownerId,
            },
            {
              id: targetPermId,
              tenant_id: permCtx.tenantId,
              target_type: 'folder',
              target_id: permCtx.folderId,
              grantee_type: 'user',
              grantee_id: permCtx.guestId,
              role: 'viewer',
              version: '1',
              expires_at: new Date(Date.now() + 7 * DAY_MS),
              granted_by: permCtx.ownerId,
            },
          ])
          .execute()
      );
      const memberAuthUser = {
        id: permCtx.memberId,
        tenantId: permCtx.tenantId,
        email: `member-${permCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      let grantWaitErr: unknown;
      let grantWaitPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, permCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('permissions')
          .select('id')
          .where('tenant_id', '=', permCtx.tenantId)
          .where('id', '=', targetPermId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${permCtx.tenantId}
             AND id = ${callerPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        grantWaitPromise = grantOrUpdatePermission(
          dbHandle.db,
          {},
          { user: memberAuthUser, ipAddress: '127.0.0.1', correlationId: 'r7-grant-lock' },
          {
            targetType: 'folder',
            targetId: permCtx.folderId,
            granteeType: 'user',
            granteeId: permCtx.guestId,
            role: 'editor',
            expiresAtProvided: true,
            expiresAt: new Date(Date.now() + 5 * DAY_MS),
            expectedPermissionId: targetPermId,
            expectedVersion: 1,
            idempotencyKey: crypto.randomUUID(),
          }
        )
          .then(() => undefined)
          .catch((e) => {
            grantWaitErr = e;
          });
        await waitForBlockedRowLock(holderPid);
        const waitStart = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
        expect(new Date(waitStart.rows[0]!.ts).getTime()).toBeLessThan(expTs.getTime());
        let crossed = false;
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const cur = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          if (new Date(cur.rows[0]!.ts).getTime() > expTs.getTime() + 100) {
            crossed = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 25));
        }
        expect(crossed).toBe(true);
      });
      await grantWaitPromise;
      expect(grantWaitErr).toBeDefined();
      expect(grantWaitErr).toMatchObject({ status: 403, code: 'MANAGE_PERMISSION_REQUIRED' });
      const untouchedPerm = await withTenantTransaction(dbHandle.db, permCtx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select(['role', 'version'])
          .where('id', '=', targetPermId)
          .executeTakeFirstOrThrow()
      );
      expect(untouchedPerm.role).toBe('viewer');
      expect(String(untouchedPerm.version)).toBe('1');

      // 3. R7-P1-02 (b): commitSyncUpload rejects grant expiring while blocked on target files FOR UPDATE
      const syncCtx = await seedTenantWithUsers();
      const syncFilePermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, syncCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: syncFilePermId,
            tenant_id: syncCtx.tenantId,
            target_type: 'folder',
            target_id: syncCtx.folderId,
            grantee_type: 'user',
            grantee_id: syncCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: syncCtx.ownerId,
          })
          .execute()
      );
      const syncMemberUser = {
        id: syncCtx.memberId,
        tenantId: syncCtx.tenantId,
        email: `member-${syncCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const syncBody = Buffer.from('r7-sync-new-version', 'utf8');
      const syncSha = crypto.createHash('sha256').update(syncBody).digest('hex');
      const initSyncRes = await withTenantTransaction(dbHandle.db, syncCtx.tenantId, (tx) =>
        initSyncUpload(tx, syncMemberUser, {
          folderId: syncCtx.folderId,
          relativePath: 'quarterly-report.txt',
          mimeType: 'text/plain',
          expectedFileId: syncCtx.fileId,
          expectedVersion: '1',
          expectedSha256: syncSha,
          totalSizeBytes: syncBody.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      expect(initSyncRes.status).toBe('open');
      if (initSyncRes.status !== 'open') {
        throw new Error('Expected open');
      }
      await uploadSyncChunk(dbHandle.db, syncMemberUser, objectStore, {
        sessionId: initSyncRes.sessionId,
        chunkIndex: 0,
        bytes: syncBody,
        chunkSha256: syncSha,
      });
      let syncWaitErr: unknown;
      let syncWaitPromise: Promise<void> | undefined;
      {
        const holderClient = await dbHandle.pool.connect();
        try {
          await holderClient.query('BEGIN');
          await holderClient.query("SELECT set_config('app.tenant_id', $1, true)", [syncCtx.tenantId]);
          const holderPid = (
            await holderClient.query<{ pid: number }>('SELECT pg_backend_pid()::int AS pid')
          ).rows[0]!.pid;
          await holderClient.query(
            'SELECT id FROM files WHERE tenant_id = $1 AND id = $2 FOR UPDATE',
            [syncCtx.tenantId, syncCtx.fileId]
          );
          const expSet = await holderClient.query<{ now_ts: Date; exp_ts: Date }>(
            `UPDATE permissions
                SET expires_at = clock_timestamp() + interval '500 milliseconds'
              WHERE tenant_id = $1
                AND id = $2
             RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts`,
            [syncCtx.tenantId, syncFilePermId]
          );
          const expTs = new Date(expSet.rows[0]!.exp_ts);
          expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
          syncWaitPromise = commitSyncUpload(dbHandle.db, syncMemberUser, objectStore, undefined, {
            sessionId: initSyncRes.sessionId,
          })
            .then(() => undefined)
            .catch((e) => {
              syncWaitErr = e;
            });
          await waitForBlockedRowLock(holderPid);
          const waitStart = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          expect(new Date(waitStart.rows[0]!.ts).getTime()).toBeLessThan(expTs.getTime());
          let crossed = false;
          const deadline = Date.now() + 3000;
          while (Date.now() < deadline) {
            const cur = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
            if (new Date(cur.rows[0]!.ts).getTime() > expTs.getTime() + 100) {
              crossed = true;
              break;
            }
            await new Promise((r) => setTimeout(r, 25));
          }
          expect(crossed).toBe(true);
          await holderClient.query('COMMIT');
        } catch (e) {
          await holderClient.query('ROLLBACK').catch(() => undefined);
          throw e;
        } finally {
          holderClient.release();
        }
      }
      await syncWaitPromise;
      expect(syncWaitErr).toBeDefined();
      expect((syncWaitErr as { code?: string; status?: number }).status).toBe(409);
      expect((syncWaitErr as { code?: string }).code).toBe('AUTHZ_EPOCH_STALE');
      const syncFileAfter = await withTenantTransaction(dbHandle.db, syncCtx.tenantId, (tx) =>
        tx
          .selectFrom('files')
          .select('version')
          .where('id', '=', syncCtx.fileId)
          .executeTakeFirstOrThrow()
      );
      expect(String(syncFileAfter.version)).toBe('1');

      // 4. R7-P2-01: Soft-deleted file share-grant revoke parity (non-admin -> 404 with 0 hidden denial audits; admin -> 200)
      const delCtx = await seedTenantWithUsers();
      const delGrantId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, delCtx.tenantId, async (tx) => {
        await tx
          .insertInto('file_share_grants')
          .values({
            id: delGrantId,
            tenant_id: delCtx.tenantId,
            file_id: delCtx.fileId,
            scope: 'external_partner',
            granted_by: delCtx.ownerId,
            approved_by: delCtx.secAdminId,
            operation_id: crypto.randomUUID(),
            expires_at: new Date(Date.now() + 7 * DAY_MS),
          })
          .execute();
        await tx
          .updateTable('files')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', delCtx.tenantId)
          .where('id', '=', delCtx.fileId)
          .execute();
      });
      const delDenyCorr = 'r7-del-sg';
      const delMemberRes = await delCtx.testAuthFetch(
        delCtx.memberId,
        `/v1/oltp/governance/share-grants/${delGrantId}/revoke`,
        { method: 'POST', headers: { 'X-Request-Id': delDenyCorr } }
      );
      expect(delMemberRes.status).toBe(404);
      expect(((await delMemberRes.json()) as { code: string }).code).toBe('SHARE_GRANT_NOT_FOUND');
      const delAudits = await withTenantTransaction(dbHandle.db, delCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', delCtx.tenantId)
          .where('correlation_id', '=', delDenyCorr)
          .where('action', '=', 'permission.delete_denied')
          .execute()
      );
      expect(delAudits).toHaveLength(0);
      const delOwnerRes = await delCtx.testAuthFetch(
        delCtx.ownerId,
        `/v1/oltp/governance/share-grants/${delGrantId}/revoke`,
        { method: 'POST' }
      );
      expect(delOwnerRes.status).toBe(404);
      const delAdminRes = await delCtx.testAuthFetch(
        delCtx.sysAdminId,
        `/v1/oltp/governance/share-grants/${delGrantId}/revoke`,
        { method: 'POST' }
      );
      expect(delAdminRes.status).toBe(200);
      const delGrantAfter = await withTenantTransaction(dbHandle.db, delCtx.tenantId, (tx) =>
        tx
          .selectFrom('file_share_grants')
          .select('revoked_at')
          .where('id', '=', delGrantId)
          .executeTakeFirstOrThrow()
      );
      expect(delGrantAfter.revoked_at).not.toBeNull();

      // 5. R7-P2-02: Grant-only & mixed policy updates advance tenant authz_epoch once and emit share_grant.update
      const polCtx = await seedTenantWithUsers();
      const grantOnlyId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, polCtx.tenantId, (tx) =>
        tx
          .insertInto('file_share_grants')
          .values({
            id: grantOnlyId,
            tenant_id: polCtx.tenantId,
            file_id: polCtx.fileId,
            scope: 'external_partner',
            granted_by: polCtx.ownerId,
            approved_by: polCtx.secAdminId,
            operation_id: crypto.randomUUID(),
            expires_at: new Date(Date.now() + 60 * DAY_MS),
          })
          .execute()
      );
      const beforeEpochs = await withTenantTransaction(dbHandle.db, polCtx.tenantId, async (tx) => {
        const tenant = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', polCtx.tenantId)
          .executeTakeFirstOrThrow();
        const guest = await tx
          .selectFrom('users')
          .select('permission_epoch')
          .where('id', '=', polCtx.guestId)
          .executeTakeFirstOrThrow();
        const policy = await tx
          .selectFrom('tenant_policies')
          .select('version')
          .where('tenant_id', '=', polCtx.tenantId)
          .executeTakeFirstOrThrow();
        return {
          tenantEpoch: BigInt(tenant.authz_epoch),
          guestEpoch: BigInt(guest.permission_epoch),
          policyVersion: Number(policy.version),
        };
      });
      const grantOnlyPreview = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: polCtx.sysAdminUser,
        mode: 'optional',
        maxDays: 30,
      });
      expect(grantOnlyPreview.affectedExceedingPermissionsCount).toBe(0);
      expect(grantOnlyPreview.affectedExceedingShareGrantsCount).toBe(1);
      await updateExternalShareExpiryPolicy(dbHandle.db, {
        user: polCtx.sysAdminUser,
        mode: 'optional',
        maxDays: 30,
        expectedVersion: String(beforeEpochs.policyVersion),
        expectedImpactDigest: grantOnlyPreview.impactDigest,
        reason: 'grant-only clamp',
        correlationId: 'r7-grant-only',
      });
      const afterGrantOnly = await withTenantTransaction(dbHandle.db, polCtx.tenantId, async (tx) => {
        const tenant = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', polCtx.tenantId)
          .executeTakeFirstOrThrow();
        const guest = await tx
          .selectFrom('users')
          .select('permission_epoch')
          .where('id', '=', polCtx.guestId)
          .executeTakeFirstOrThrow();
        const syncRows = await tx
          .selectFrom('sync_changes')
          .select(['entity_type', 'entity_id', 'action', 'payload_json'])
          .where('tenant_id', '=', polCtx.tenantId)
          .where('action', '=', 'share_grant.update')
          .execute();
        const policy = await tx
          .selectFrom('tenant_policies')
          .select('version')
          .where('tenant_id', '=', polCtx.tenantId)
          .executeTakeFirstOrThrow();
        return {
          tenantEpoch: BigInt(tenant.authz_epoch),
          guestEpoch: BigInt(guest.permission_epoch),
          syncRows,
          policyVersion: Number(policy.version),
        };
      });
      expect(afterGrantOnly.tenantEpoch).toBe(beforeEpochs.tenantEpoch + 1n);
      expect(afterGrantOnly.guestEpoch).toBe(beforeEpochs.guestEpoch);
      expect(afterGrantOnly.syncRows).toHaveLength(1);
      expect(afterGrantOnly.syncRows[0]).toMatchObject({
        entity_type: 'file',
        entity_id: polCtx.fileId,
        action: 'share_grant.update',
        payload_json: expect.objectContaining({
          grantId: grantOnlyId,
          fileId: polCtx.fileId,
          scope: 'external_partner',
          reason: 'policy_update',
        }),
      });

      // Mixed: 1 external permission + 1 external_partner grant clamped together -> tenant epoch increments ONCE
      const mixedPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, polCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: mixedPermId,
            tenant_id: polCtx.tenantId,
            target_type: 'file',
            target_id: polCtx.fileId,
            grantee_type: 'user',
            grantee_id: polCtx.guestId,
            role: 'viewer',
            version: '1',
            expires_at: new Date(Date.now() + 25 * DAY_MS),
            granted_by: polCtx.ownerId,
          })
          .execute()
      );
      const mixedPreview = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: polCtx.sysAdminUser,
        mode: 'optional',
        maxDays: 10,
      });
      expect(mixedPreview.affectedExceedingPermissionsCount).toBe(1);
      expect(mixedPreview.affectedExceedingShareGrantsCount).toBe(1);
      await updateExternalShareExpiryPolicy(dbHandle.db, {
        user: polCtx.sysAdminUser,
        mode: 'optional',
        maxDays: 10,
        expectedVersion: String(afterGrantOnly.policyVersion),
        expectedImpactDigest: mixedPreview.impactDigest,
        reason: 'mixed clamp',
        correlationId: 'r7-mixed',
      });
      const afterMixed = await withTenantTransaction(dbHandle.db, polCtx.tenantId, async (tx) => {
        const tenant = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', polCtx.tenantId)
          .executeTakeFirstOrThrow();
        const guest = await tx
          .selectFrom('users')
          .select('permission_epoch')
          .where('id', '=', polCtx.guestId)
          .executeTakeFirstOrThrow();
        const permSync = await tx
          .selectFrom('sync_changes')
          .select('action')
          .where('tenant_id', '=', polCtx.tenantId)
          .where('entity_id', '=', mixedPermId)
          .where('action', '=', 'permission.grant')
          .execute();
        const grantSync = await tx
          .selectFrom('sync_changes')
          .select('action')
          .where('tenant_id', '=', polCtx.tenantId)
          .where('action', '=', 'share_grant.update')
          .execute();
        return {
          tenantEpoch: BigInt(tenant.authz_epoch),
          guestEpoch: BigInt(guest.permission_epoch),
          permSync,
          grantSync,
        };
      });
      expect(afterMixed.tenantEpoch).toBe(afterGrantOnly.tenantEpoch + 1n);
      expect(afterMixed.guestEpoch).toBe(afterGrantOnly.guestEpoch + 1n);
      expect(afterMixed.permSync).toHaveLength(1);
      expect(afterMixed.grantSync).toHaveLength(2);

      // 6. R7-P1-02 (c): POST /api/folders rejects grant expiring while blocked on parent folder row lock (`folders FOR UPDATE`)
      const r7ParentCtx = await seedTenantWithUsers();
      const parentPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, r7ParentCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: parentPermId,
            tenant_id: r7ParentCtx.tenantId,
            target_type: 'folder',
            target_id: r7ParentCtx.folderId,
            grantee_type: 'user',
            grantee_id: r7ParentCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: r7ParentCtx.ownerId,
          })
          .execute()
      );
      let parentLockRes: Response | undefined;
      let parentLockPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, r7ParentCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        // Lock ONLY the parent folder row (not the hierarchy advisory lock)
        await tx
          .selectFrom('folders')
          .select('id')
          .where('tenant_id', '=', r7ParentCtx.tenantId)
          .where('id', '=', r7ParentCtx.folderId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${r7ParentCtx.tenantId}
             AND id = ${parentPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        parentLockPromise = r7ParentCtx
          .webFetch(r7ParentCtx.memberId, '/api/folders', {
            method: 'POST',
            body: {
              parentId: r7ParentCtx.folderId,
              name: 'BlockedByParentRowLock',
              classification: 'internal',
            },
          })
          .then((r) => {
            parentLockRes = r;
          });
        await waitForBlockedRowLock(holderPid);
        const waitStart = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
        expect(new Date(waitStart.rows[0]!.ts).getTime()).toBeLessThan(expTs.getTime());
        let crossed = false;
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const cur = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          if (new Date(cur.rows[0]!.ts).getTime() > expTs.getTime() + 100) {
            crossed = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 25));
        }
        expect(crossed).toBe(true);
      });
      await parentLockPromise;
      expect(parentLockRes!.status).toBe(403);
      expect(((await parentLockRes!.json()) as { code: string }).code).toBe('FORBIDDEN');
      const blockedChild = await withTenantTransaction(dbHandle.db, r7ParentCtx.tenantId, (tx) =>
        tx
          .selectFrom('folders')
          .select('id')
          .where('tenant_id', '=', r7ParentCtx.tenantId)
          .where('name', '=', 'BlockedByParentRowLock')
          .execute()
      );
      expect(blockedChild).toHaveLength(0);
    });

    it('Round 8 regressions: bulk purge post-lock clock, folder move row-lock expiry, initSyncUpload post-lock authz, conflict-branch freshness, and app-vs-DB clock skew', async () => {
      async function waitForBlockedAdvisory(holderPid: number) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const waiting = await adminPool.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
               FROM pg_locks waiter
               JOIN pg_locks holder
                 ON holder.database = waiter.database
                AND holder.locktype = 'advisory'
                AND waiter.locktype = 'advisory'
                AND holder.classid = waiter.classid
                AND holder.objid = waiter.objid
                AND holder.objsubid = waiter.objsubid
              WHERE holder.pid = $1
                AND holder.granted
                AND NOT waiter.granted`,
            [holderPid]
          );
          if (Number(waiting.rows[0]?.cnt ?? '0') > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for blocked advisory lock held by pid=${holderPid}`);
      }

      async function waitForBlockedRow(holderPid: number) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const waiting = await adminPool.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
               FROM pg_stat_activity
              WHERE $1 = ANY(pg_blocking_pids(pid))`,
            [holderPid]
          );
          if (Number(waiting.rows[0]?.cnt ?? '0') > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for blocked row lock held by pid=${holderPid}`);
      }

      async function waitUntilPast(expTs: Date) {
        const waitStart = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
        expect(new Date(waitStart.rows[0]!.ts).getTime()).toBeLessThan(expTs.getTime());
        let crossed = false;
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const cur = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          if (new Date(cur.rows[0]!.ts).getTime() > expTs.getTime() + 100) {
            crossed = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 25));
        }
        expect(crossed).toBe(true);
      }

      // 1. R8-P1-01: executeBulkOrFolderPurge uses fresh post-lock DB clock inside purgeTrashedFileInTx
      const bpCtx = await seedTenantWithUsers();
      const bpPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, bpCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: bpPermId,
            tenant_id: bpCtx.tenantId,
            target_type: 'folder',
            target_id: bpCtx.folderId,
            grantee_type: 'user',
            grantee_id: bpCtx.memberId,
            role: 'owner',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: bpCtx.ownerId,
          })
          .execute();
        await tx
          .updateTable('files')
          .set({ deleted_at: new Date(Date.now() - DAY_MS) })
          .where('tenant_id', '=', bpCtx.tenantId)
          .where('id', '=', bpCtx.fileId)
          .execute();
      });
      const bpMemberUser = {
        id: bpCtx.memberId,
        tenantId: bpCtx.tenantId,
        email: `member-${bpCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      let bpRes: Awaited<ReturnType<typeof executeBulkOrFolderPurge>> | undefined;
      let bpPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, bpCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        // Hold ONLY the trashed file row lock so executeBulkOrFolderPurge captures batch `now` BEFORE waiting.
        await tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', bpCtx.tenantId)
          .where('id', '=', bpCtx.fileId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${bpCtx.tenantId}
             AND id = ${bpPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        bpPromise = executeBulkOrFolderPurge(dbHandle.db, bpMemberUser, {
          operationId: crypto.randomUUID(),
          jobKind: 'bulk_purge',
          fileIds: [bpCtx.fileId],
        }).then((r) => {
          bpRes = r;
        });
        await waitForBlockedRow(holderPid);
        await waitUntilPast(expTs);
      });
      await bpPromise;
      expect(bpRes!.purgedCount).toBe(0);
      expect(bpRes!.skippedCount).toBe(1);
      expect(bpRes!.resultSummary.skippedReasons).toEqual([
        { id: bpCtx.fileId, code: 'FILE_NOT_FOUND' },
      ]);
      const bpFileAfter = await withTenantTransaction(dbHandle.db, bpCtx.tenantId, (tx) =>
        tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', bpCtx.tenantId)
          .where('id', '=', bpCtx.fileId)
          .executeTakeFirst()
      );
      expect(bpFileAfter).toBeDefined();

      // 2. R8-P1-02: POST /api/folders/:folderId/move rejects grant expiring while blocked on destination folder row lock
      const mvCtx = await seedTenantWithUsers();
      const srcFolder = await withTenantTransaction(dbHandle.db, mvCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: mvCtx.tenantId,
          actorId: mvCtx.ownerId,
          actorEmail: mvCtx.ownerUser.email,
          name: 'MoveSourceR8',
          parentId: mvCtx.folderId,
          classification: 'internal',
        })
      );
      const dstFolder = await withTenantTransaction(dbHandle.db, mvCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: mvCtx.tenantId,
          actorId: mvCtx.ownerId,
          actorEmail: mvCtx.ownerUser.email,
          name: 'MoveDestR8',
          parentId: null,
          classification: 'internal',
        })
      );
      const dstPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, mvCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: mvCtx.tenantId,
              target_type: 'folder',
              target_id: srcFolder.folderId,
              grantee_type: 'user',
              grantee_id: mvCtx.memberId,
              role: 'editor',
              version: '1',
              expires_at: null,
              granted_by: mvCtx.ownerId,
            },
            {
              id: dstPermId,
              tenant_id: mvCtx.tenantId,
              target_type: 'folder',
              target_id: dstFolder.folderId,
              grantee_type: 'user',
              grantee_id: mvCtx.memberId,
              role: 'editor',
              version: '1',
              expires_at: new Date(Date.now() + 60_000),
              granted_by: mvCtx.ownerId,
            },
          ])
          .execute()
      );
      let mvRes: Response | undefined;
      let mvPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, mvCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        // Lock ONLY destination folder row (NOT hierarchy lock).
        await tx
          .selectFrom('folders')
          .select('id')
          .where('tenant_id', '=', mvCtx.tenantId)
          .where('id', '=', dstFolder.folderId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${mvCtx.tenantId}
             AND id = ${dstPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        mvPromise = mvCtx
          .webFetch(mvCtx.memberId, `/api/folders/${srcFolder.folderId}/move`, {
            method: 'POST',
            body: { targetParentId: dstFolder.folderId, expectedVersion: 1 },
          })
          .then((r) => {
            mvRes = r;
          });
        await waitForBlockedRow(holderPid);
        await waitUntilPast(expTs);
      });
      await mvPromise;
      expect(mvRes!.status).toBe(403);
      const srcAfterMv = await withTenantTransaction(dbHandle.db, mvCtx.tenantId, (tx) =>
        tx
          .selectFrom('folders')
          .select('parent_id')
          .where('id', '=', srcFolder.folderId)
          .executeTakeFirstOrThrow()
      );
      expect(srcAfterMv.parent_id).toBe(mvCtx.folderId);

      // 3. R8-P1-03: initSyncUpload refreshes authz after hierarchy lock and creates neither subfolder nor session
      const isCtx = await seedTenantWithUsers();
      const isPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, isCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: isPermId,
            tenant_id: isCtx.tenantId,
            target_type: 'folder',
            target_id: isCtx.folderId,
            grantee_type: 'user',
            grantee_id: isCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: isCtx.ownerId,
          })
          .execute()
      );
      const isMemberUser = {
        id: isCtx.memberId,
        tenantId: isCtx.tenantId,
        email: `member-${isCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      let isErr: unknown;
      let isPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, isCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await lockTenantFolderHierarchy(tx, isCtx.tenantId);
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${isCtx.tenantId}
             AND id = ${isPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        isPromise = withTenantTransaction(dbHandle.db, isCtx.tenantId, (innerTx) =>
          initSyncUpload(innerTx, isMemberUser, {
            folderId: isCtx.folderId,
            relativePath: 'r8-sub/doc.txt',
            mimeType: 'text/plain',
            expectedSha256: crypto.createHash('sha256').update('abc').digest('hex'),
            totalSizeBytes: 3,
            chunkSizeBytes: 4096,
            chunkCount: 1,
          })
        )
          .then(() => undefined)
          .catch((e) => {
            isErr = e;
          });
        await waitForBlockedAdvisory(holderPid);
        await waitUntilPast(expTs);
      });
      await isPromise;
      expect(isErr).toMatchObject({ status: 403, code: 'FORBIDDEN' });
      const createdSubs = await withTenantTransaction(dbHandle.db, isCtx.tenantId, (tx) =>
        tx
          .selectFrom('folders')
          .select('id')
          .where('tenant_id', '=', isCtx.tenantId)
          .where('name', '=', 'r8-sub')
          .execute()
      );
      expect(createdSubs).toHaveLength(0);
      const createdSessions = await withTenantTransaction(dbHandle.db, isCtx.tenantId, (tx) =>
        tx
          .selectFrom('sync_upload_sessions')
          .select('id')
          .where('tenant_id', '=', isCtx.tenantId)
          .execute()
      );
      expect(createdSessions).toHaveLength(0);

      // 4. R8-P2-01: commitSyncUpload moved/renamed conflict branch enforces final epoch/expiry checks
      const cfCtx = await seedTenantWithUsers();
      const cfPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, cfCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: cfPermId,
            tenant_id: cfCtx.tenantId,
            target_type: 'folder',
            target_id: cfCtx.folderId,
            grantee_type: 'user',
            grantee_id: cfCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: cfCtx.ownerId,
          })
          .execute()
      );
      const cfMemberUser = {
        id: cfCtx.memberId,
        tenantId: cfCtx.tenantId,
        email: `member-${cfCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const cfBody = Buffer.from('r8-conflict-body', 'utf8');
      const cfSha = crypto.createHash('sha256').update(cfBody).digest('hex');
      const cfInit = await withTenantTransaction(dbHandle.db, cfCtx.tenantId, (tx) =>
        initSyncUpload(tx, cfMemberUser, {
          folderId: cfCtx.folderId,
          relativePath: 'quarterly-report.txt',
          mimeType: 'text/plain',
          expectedFileId: cfCtx.fileId,
          expectedVersion: '1',
          expectedSha256: cfSha,
          totalSizeBytes: cfBody.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      );
      expect(cfInit.status).toBe('open');
      if (cfInit.status !== 'open') throw new Error('Expected open');
      await uploadSyncChunk(dbHandle.db, cfMemberUser, objectStore, {
        sessionId: cfInit.sessionId,
        chunkIndex: 0,
        bytes: cfBody,
        chunkSha256: cfSha,
      });
      // Rename target file so commitSyncUpload hits the moved/renamed conflict branch after row lock.
      let cfErr: unknown;
      let cfPromise: Promise<void> | undefined;
      {
        const holderClient = await dbHandle.pool.connect();
        try {
          await holderClient.query('BEGIN');
          await holderClient.query("SELECT set_config('app.tenant_id', $1, true)", [cfCtx.tenantId]);
          const holderPid = (
            await holderClient.query<{ pid: number }>('SELECT pg_backend_pid()::int AS pid')
          ).rows[0]!.pid;
          await holderClient.query(
            `UPDATE files SET name = 'renamed-target-r8.txt' WHERE tenant_id = $1 AND id = $2`,
            [cfCtx.tenantId, cfCtx.fileId]
          );
          const expSet = await holderClient.query<{ now_ts: Date; exp_ts: Date }>(
            `UPDATE permissions
                SET expires_at = clock_timestamp() + interval '500 milliseconds'
              WHERE tenant_id = $1
                AND id = $2
             RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts`,
            [cfCtx.tenantId, cfPermId]
          );
          const expTs = new Date(expSet.rows[0]!.exp_ts);
          expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
          cfPromise = commitSyncUpload(dbHandle.db, cfMemberUser, objectStore, undefined, {
            sessionId: cfInit.sessionId,
          })
            .then(() => undefined)
            .catch((e) => {
              cfErr = e;
            });
          await waitForBlockedRow(holderPid);
          await waitUntilPast(expTs);
          await holderClient.query('COMMIT');
        } catch (e) {
          await holderClient.query('ROLLBACK').catch(() => undefined);
          throw e;
        } finally {
          holderClient.release();
        }
      }
      await cfPromise;
      expect(cfErr).toMatchObject({ status: 409, code: 'AUTHZ_EPOCH_STALE' });
      const cfSessionAfter = await withTenantTransaction(dbHandle.db, cfCtx.tenantId, (tx) =>
        tx
          .selectFrom('sync_upload_sessions')
          .select('status')
          .where('id', '=', cfInit.sessionId)
          .executeTakeFirstOrThrow()
      );
      expect(cfSessionAfter.status).toBe('open');

      // 5. R8-P2-02: Skewed app clock (+1h ahead of PG) must not prematurely expire DB-clock sessions/operations
      const skCtx = await seedTenantWithUsers();
      await withTenantTransaction(dbHandle.db, skCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: skCtx.tenantId,
            target_type: 'folder',
            target_id: skCtx.folderId,
            grantee_type: 'user',
            grantee_id: skCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: null,
            granted_by: skCtx.ownerId,
          })
          .execute()
      );
      const skOpId = crypto.randomUUID();
      const skBody = Buffer.from('r8-skew-body', 'utf8');
      const skSha = crypto.createHash('sha256').update(skBody).digest('hex');
      const skInit = await skCtx.webFetch(skCtx.memberId, '/api/files/upload-init', {
        method: 'POST',
        body: {
          folderId: skCtx.folderId,
          fileName: 'r8-skew.txt',
          sizeBytes: skBody.byteLength,
          mimeType: 'text/plain',
          expectedSha256: skSha,
          operationId: skOpId,
        },
      });
      expect(skInit.status).toBe(200);
      const skInitJson = (await skInit.json()) as { versionId: string };
      const skMemberUser = {
        id: skCtx.memberId,
        tenantId: skCtx.tenantId,
        email: `member-${skCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const skRawTok = crypto.randomBytes(32).toString('base64url');
      const skTokHash = await sha256Hex(skRawTok);
      await withTenantTransaction(dbHandle.db, skCtx.tenantId, (tx) =>
        tx
          .insertInto('sessions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: skCtx.tenantId,
            user_id: skCtx.memberId,
            token_hash: skTokHash,
            ip_address: '127.0.0.1',
            user_agent: 'vitest',
            expires_at: new Date(Date.now() + DAY_MS),
          })
          .execute()
      );
      const withSkewedAppClock = async <T>(offsetMs: number, fn: () => Promise<T>): Promise<T> => {
        const RealDate = globalThis.Date;
        const SkewedDate = class extends RealDate {
          constructor(...args: unknown[]) {
            if (args.length === 0) {
              super(RealDate.now() + offsetMs);
            } else {
              // @ts-expect-error forwarding native Date constructor overloads
              super(...args);
            }
          }
          static override now(): number {
            return RealDate.now() + offsetMs;
          }
        } as DateConstructor;
        globalThis.Date = SkewedDate;
        try {
          return await fn();
        } finally {
          globalThis.Date = RealDate;
        }
      };

      await withSkewedAppClock(60 * 60 * 1000, async () => {
        const opRes = await getUploadOperation(dbHandle.db, skMemberUser, skOpId);
        expect(opRes.operation.status).toBe('pending');
        expect(opRes.uploadUrl).not.toBeNull();

        const cleanedSessions = await withTenantTransaction(dbHandle.db, skCtx.tenantId, (tx) =>
          cleanupExpiredSyncUploadSessions(tx, skCtx.tenantId)
        );
        expect(cleanedSessions).toHaveLength(0);

        const cleanedOps = await withTenantTransaction(dbHandle.db, skCtx.tenantId, (tx) =>
          cleanupExpiredUploadOperations(tx, skCtx.tenantId)
        );
        expect(cleanedOps.expiredCount).toBe(0);
        expect(cleanedOps.deletedCount).toBe(0);

        const skPut = await skCtx.app.fetch(
          new Request(`${APP_ORIGIN}/api/files/upload-put/${skInitJson.versionId}`, {
            method: 'PUT',
            headers: {
              Cookie: `${LOCAL_DEV_SESSION_COOKIE}=${skRawTok}`,
              Origin: APP_ORIGIN,
              'Content-Type': 'text/plain',
            },
            body: skBody,
          })
        );
        expect(skPut.status).toBe(200);

        const skComplete = await skCtx.webFetch(skCtx.memberId, '/api/files/upload-complete', {
          method: 'POST',
          body: { versionId: skInitJson.versionId, operationId: skOpId },
        });
        expect(skComplete.status).toBe(201);
      });
    });

    it('Round 9 regressions: empty folder_purge row lock, delivery DB clock, previewTrashRestore clock parity, upload final-folder lock, Draflow post-lock requester check, completed replay refresh, and targeted recovery DB clock', async () => {
      async function waitForBlockedRow(holderPid: number) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const waiting = await adminPool.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
               FROM pg_stat_activity
              WHERE $1 = ANY(pg_blocking_pids(pid))`,
            [holderPid]
          );
          if (Number(waiting.rows[0]?.cnt ?? '0') > 0) return;
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for blocked row lock held by pid=${holderPid}`);
      }

      async function waitUntilPast(expTs: Date) {
        const waitStart = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
        expect(new Date(waitStart.rows[0]!.ts).getTime()).toBeLessThan(expTs.getTime());
        let crossed = false;
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const cur = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          if (new Date(cur.rows[0]!.ts).getTime() > expTs.getTime() + 100) {
            crossed = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 25));
        }
        expect(crossed).toBe(true);
      }

      async function withSkewedClock<T>(offsetMs: number, fn: () => Promise<T>): Promise<T> {
        const RealDate = globalThis.Date;
        const SkewedDate = class extends RealDate {
          constructor(...args: unknown[]) {
            if (args.length === 0) {
              super(RealDate.now() + offsetMs);
            } else {
              // @ts-expect-error forwarding native Date constructor overloads
              super(...args);
            }
          }
          static override now(): number {
            return RealDate.now() + offsetMs;
          }
        } as DateConstructor;
        globalThis.Date = SkewedDate;
        try {
          return await fn();
        } finally {
          globalThis.Date = RealDate;
        }
      }

      // 1. R9-P1-01: Empty trashed folder folder_purge waiting on folders FOR UPDATE across permission expiry
      const fpCtx = await seedTenantWithUsers();
      const emptyFolder = await withTenantTransaction(dbHandle.db, fpCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: fpCtx.tenantId,
          actorId: fpCtx.ownerId,
          actorEmail: fpCtx.ownerUser.email,
          name: 'EmptyTrashedR9',
          parentId: null,
          classification: 'internal',
        })
      );
      const fpPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, fpCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: fpPermId,
            tenant_id: fpCtx.tenantId,
            target_type: 'folder',
            target_id: emptyFolder.folderId,
            grantee_type: 'user',
            grantee_id: fpCtx.memberId,
            role: 'co_owner',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: fpCtx.ownerId,
          })
          .execute();
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date(Date.now() - DAY_MS) })
          .where('tenant_id', '=', fpCtx.tenantId)
          .where('id', '=', emptyFolder.folderId)
          .execute();
      });
      const fpMemberUser = {
        id: fpCtx.memberId,
        tenantId: fpCtx.tenantId,
        email: `member-${fpCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      let fpErr: unknown;
      let fpPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, fpCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('folders')
          .select('id')
          .where('tenant_id', '=', fpCtx.tenantId)
          .where('id', '=', emptyFolder.folderId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${fpCtx.tenantId}
             AND id = ${fpPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        fpPromise = executeBulkOrFolderPurge(dbHandle.db, fpMemberUser, {
          operationId: crypto.randomUUID(),
          jobKind: 'folder_purge',
          targetFolderId: emptyFolder.folderId,
        })
          .then(() => undefined)
          .catch((e) => {
            fpErr = e;
          });
        await waitForBlockedRow(holderPid);
        await waitUntilPast(expTs);
      });
      await fpPromise;
      expect(fpErr).toMatchObject({ status: 404, code: 'FOLDER_NOT_FOUND' });
      const stillFolder = await withTenantTransaction(dbHandle.db, fpCtx.tenantId, (tx) =>
        tx
          .selectFrom('folders')
          .select('id')
          .where('id', '=', emptyFolder.folderId)
          .executeTakeFirst()
      );
      expect(stillFolder).toBeDefined();
      const stillPerm = await withTenantTransaction(dbHandle.db, fpCtx.tenantId, (tx) =>
        tx.selectFrom('permissions').select('id').where('id', '=', fpPermId).executeTakeFirst()
      );
      expect(stillPerm).toBeDefined();

      // 2. R9-P1-02: delivery-repository issueDeliveryTicket & reauthorizeDelivery obey DB clock under +/-1h skew
      const dlCtx = await seedTenantWithUsers();
      const expGrantId = crypto.randomUUID();
      const validGrantId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, dlCtx.tenantId, (tx) =>
        tx
          .insertInto('file_share_grants')
          .values([
            {
              id: expGrantId,
              tenant_id: dlCtx.tenantId,
              file_id: dlCtx.fileId,
              scope: 'external_partner',
              granted_by: dlCtx.ownerId,
              approved_by: dlCtx.secAdminId,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(Date.now() - 60_000),
            },
            {
              id: validGrantId,
              tenant_id: dlCtx.tenantId,
              file_id: dlCtx.fileId,
              scope: 'external_partner',
              granted_by: dlCtx.ownerId,
              approved_by: dlCtx.secAdminId,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(Date.now() + 10 * 60_000),
            },
          ])
          .execute()
      );
      const validEpoch = await withTenantTransaction(dbHandle.db, dlCtx.tenantId, (tx) =>
        resolveAuthzEpoch(tx, dlCtx.tenantId, dlCtx.ownerId)
      );
      // Negative skew (-1h): expired grant in PG must still be rejected by both ticket and reauthz
      await withSkewedClock(-60 * 60 * 1000, async () => {
        const tDenied = await withTenantTransaction(dbHandle.db, dlCtx.tenantId, (tx) =>
          issueDeliveryTicket(tx, dlCtx.ownerUser, {
            fileId: dlCtx.fileId,
            intent: 'preview',
            shareGrantId: expGrantId,
            ticketSecret: TICKET_SECRET,
            gatewayBaseUrl: 'http://127.0.0.1:18080',
          })
        );
        expect(tDenied).toMatchObject({ denied: true, code: 'SHARE_GRANT_REVOKED' });
        const rDenied = await withTenantTransaction(dbHandle.db, dlCtx.tenantId, (tx) =>
          reauthorizeDelivery(tx, {
            ticketJti: crypto.randomUUID(),
            tenantId: dlCtx.tenantId,
            actorId: dlCtx.ownerId,
            fileId: dlCtx.fileId,
            fileVersion: '1',
            authzEpoch: validEpoch,
            intent: 'preview',
            shareGrantId: expGrantId,
          })
        );
        expect(rDenied).toMatchObject({ allowed: false, code: 'SHARE_GRANT_REVOKED' });
      });
      // Positive skew (+1h): valid grant in PG (+10m) must still be allowed by both ticket and reauthz
      await withSkewedClock(60 * 60 * 1000, async () => {
        const tOk = await withTenantTransaction(dbHandle.db, dlCtx.tenantId, (tx) =>
          issueDeliveryTicket(tx, dlCtx.ownerUser, {
            fileId: dlCtx.fileId,
            intent: 'preview',
            shareGrantId: validGrantId,
            ticketSecret: TICKET_SECRET,
            gatewayBaseUrl: 'http://127.0.0.1:18080',
          })
        );
        expect('denied' in tOk).toBe(false);
        const rOk = await withTenantTransaction(dbHandle.db, dlCtx.tenantId, (tx) =>
          reauthorizeDelivery(tx, {
            ticketJti: crypto.randomUUID(),
            tenantId: dlCtx.tenantId,
            actorId: dlCtx.ownerId,
            fileId: dlCtx.fileId,
            fileVersion: '1',
            authzEpoch: validEpoch,
            intent: 'preview',
            shareGrantId: validGrantId,
          })
        );
        expect(rOk.allowed).toBe(true);
      });

      // 3. R9-P2-01: previewTrashRestore (file & folder) rejects PG-expired grants even when app clock is -1h behind
      const pvCtx = await seedTenantWithUsers();
      const pvFolder = await withTenantTransaction(dbHandle.db, pvCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: pvCtx.tenantId,
          actorId: pvCtx.ownerId,
          actorEmail: pvCtx.ownerUser.email,
          name: 'PreviewTrashedR9',
          parentId: null,
          classification: 'internal',
        })
      );
      await withTenantTransaction(dbHandle.db, pvCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: pvCtx.tenantId,
              target_type: 'file',
              target_id: pvCtx.fileId,
              grantee_type: 'user',
              grantee_id: pvCtx.memberId,
              role: 'editor',
              version: '1',
              expires_at: new Date(Date.now() - 60_000),
              granted_by: pvCtx.ownerId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: pvCtx.tenantId,
              target_type: 'folder',
              target_id: pvFolder.folderId,
              grantee_type: 'user',
              grantee_id: pvCtx.memberId,
              role: 'editor',
              version: '1',
              expires_at: new Date(Date.now() - 60_000),
              granted_by: pvCtx.ownerId,
            },
          ])
          .execute();
        await tx
          .updateTable('files')
          .set({ deleted_at: new Date(Date.now() - DAY_MS) })
          .where('id', '=', pvCtx.fileId)
          .execute();
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date(Date.now() - DAY_MS) })
          .where('id', '=', pvFolder.folderId)
          .execute();
      });
      const pvMemberUser = {
        id: pvCtx.memberId,
        tenantId: pvCtx.tenantId,
        email: `member-${pvCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      await withSkewedClock(-60 * 60 * 1000, async () => {
        await expect(
          previewTrashRestore(dbHandle.db, pvMemberUser, {
            targetType: 'file',
            targetId: pvCtx.fileId,
          })
        ).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });
        await expect(
          previewTrashRestore(dbHandle.db, pvMemberUser, {
            targetType: 'folder',
            targetId: pvFolder.folderId,
          })
        ).rejects.toMatchObject({ status: 404, code: 'FOLDER_NOT_FOUND' });
      });

      // 4. R9-P2-02: initSyncUpload & POST /api/files/upload-init lock target folder BEFORE final authz check + FK insert
      for (const mode of ['sync', 'web'] as const) {
        const ulCtx = await seedTenantWithUsers();
        const ulPermId = crypto.randomUUID();
        await withTenantTransaction(dbHandle.db, ulCtx.tenantId, (tx) =>
          tx
            .insertInto('permissions')
            .values({
              id: ulPermId,
              tenant_id: ulCtx.tenantId,
              target_type: 'folder',
              target_id: ulCtx.folderId,
              grantee_type: 'user',
              grantee_id: ulCtx.memberId,
              role: 'editor',
              version: '1',
              expires_at: new Date(Date.now() + 60_000),
              granted_by: ulCtx.ownerId,
            })
            .execute()
        );
        const ulMemberUser = {
          id: ulCtx.memberId,
          tenantId: ulCtx.tenantId,
          email: `member-${ulCtx.tenantId.slice(0, 8)}@example.test`,
          role: 'member' as const,
          userType: 'member' as const,
          status: 'active' as const,
        };
        let syncErr: unknown;
        let webRes: Response | undefined;
        let pending: Promise<void> | undefined;
        await withTenantTransaction(dbHandle.db, ulCtx.tenantId, async (tx) => {
          const holderPid = (
            await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
          ).rows[0]!.pid;
          await tx
            .selectFrom('folders')
            .select('id')
            .where('tenant_id', '=', ulCtx.tenantId)
            .where('id', '=', ulCtx.folderId)
            .forUpdate()
            .executeTakeFirstOrThrow();
          const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
            UPDATE permissions
               SET expires_at = clock_timestamp() + interval '500 milliseconds'
             WHERE tenant_id = ${ulCtx.tenantId}
               AND id = ${ulPermId}
            RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
          `.execute(tx);
          const expTs = new Date(expSet.rows[0]!.exp_ts);
          expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
          pending =
            mode === 'sync'
              ? withTenantTransaction(dbHandle.db, ulCtx.tenantId, (innerTx) =>
                  initSyncUpload(innerTx, ulMemberUser, {
                    folderId: ulCtx.folderId,
                    relativePath: 'r9-direct.txt',
                    mimeType: 'text/plain',
                    expectedSha256: crypto.createHash('sha256').update('abc').digest('hex'),
                    totalSizeBytes: 3,
                    chunkSizeBytes: 4096,
                    chunkCount: 1,
                  })
                )
                  .then(() => undefined)
                  .catch((e) => {
                    syncErr = e;
                  })
              : ulCtx
                  .webFetch(ulCtx.memberId, '/api/files/upload-init', {
                    method: 'POST',
                    body: {
                      folderId: ulCtx.folderId,
                      fileName: 'r9-web-direct.txt',
                      sizeBytes: 3,
                      mimeType: 'text/plain',
                      expectedSha256: crypto.createHash('sha256').update('abc').digest('hex'),
                    },
                  })
                  .then((r) => {
                    webRes = r;
                  });
          await waitForBlockedRow(holderPid);
          await waitUntilPast(expTs);
        });
        await pending;
        if (mode === 'sync') {
          expect(syncErr).toMatchObject({ status: 403, code: 'FORBIDDEN' });
        } else {
          expect([403, 404]).toContain(webRes!.status);
        }
        const sessions = await withTenantTransaction(dbHandle.db, ulCtx.tenantId, (tx) =>
          tx
            .selectFrom('sync_upload_sessions')
            .select('id')
            .where('tenant_id', '=', ulCtx.tenantId)
            .execute()
        );
        expect(sessions).toHaveLength(0);
      }

      // 5. R9-P2-03: triggerGovernanceEvent revalidates requester after file lock before persisting approval op
      const dgCtx = await seedTenantWithUsers();
      const dgPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, dgCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: dgPermId,
            tenant_id: dgCtx.tenantId,
            target_type: 'file',
            target_id: dgCtx.fileId,
            grantee_type: 'user',
            grantee_id: dgCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: dgCtx.ownerId,
          })
          .execute();
        await publishGovernanceRule(tx, dgCtx.secAdminUser, {
          rule: {
            schema: RULE_SCHEMA,
            schemaVersion: 1,
            id: 'r9-share-rule',
            revision: 1,
            semanticsVersion: SEMANTICS_STRICT_1,
            title: 'R9 Share Rule',
            inputSchema: {
              id: 'r9-in',
              revision: 1,
              fields: { classification: { type: 'string', required: true, nullable: false } },
            },
            when: { field: 'classification', op: 'eq', value: 'internal' },
          },
        });
        await publishGovernanceWorkflow(tx, dgCtx.secAdminUser, {
          definitionId: 'r9-share-wf',
          revision: 1,
          name: 'R9 Share Workflow',
          triggerEvent: 'file.share_requested',
          pinnedRuleId: 'r9-share-rule',
          pinnedRuleRevision: 1,
          approvalPolicyId: 'pol-r9-share',
          approvalPolicyRevision: 1,
        });
      });
      const dgMemberUser = {
        id: dgCtx.memberId,
        tenantId: dgCtx.tenantId,
        email: `member-${dgCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      let dgRes: Awaited<ReturnType<typeof triggerGovernanceEvent>> | undefined;
      let dgPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, dgCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', dgCtx.tenantId)
          .where('id', '=', dgCtx.fileId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${dgCtx.tenantId}
             AND id = ${dgPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        dgPromise = withTenantTransaction(dbHandle.db, dgCtx.tenantId, (innerTx) =>
          triggerGovernanceEvent(innerTx, dgMemberUser, {
            idempotencyKey: `r9-dg-${crypto.randomUUID()}`,
            triggerEvent: 'file.share_requested',
            targetFileId: dgCtx.fileId,
            purpose: 'share_allow',
            definitionId: 'r9-share-wf',
            definitionRevision: 1,
            actionPayload: { scope: 'external_partner', expiresInHours: 24 },
          })
        ).then((r) => {
          dgRes = r;
        });
        await waitForBlockedRow(holderPid);
        await waitUntilPast(expTs);
      });
      await dgPromise;
      expect(dgRes).toMatchObject({ denied: true, status: 403 });
      const dgOps = await withTenantTransaction(dbHandle.db, dgCtx.tenantId, (tx) =>
        tx
          .selectFrom('governance_operations')
          .select('id')
          .where('tenant_id', '=', dgCtx.tenantId)
          .execute()
      );
      expect(dgOps).toHaveLength(0);

      // 6. R9-P2-04: completed upload-complete replay waiting on upload_operations FOR UPDATE rejects expired caller
      const rpCtx = await seedTenantWithUsers();
      const rpPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, rpCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: rpPermId,
            tenant_id: rpCtx.tenantId,
            target_type: 'folder',
            target_id: rpCtx.folderId,
            grantee_type: 'user',
            grantee_id: rpCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: rpCtx.ownerId,
          })
          .execute()
      );
      const rpOpId = crypto.randomUUID();
      const rpBody = Buffer.from('r9-replay-body', 'utf8');
      const rpSha = crypto.createHash('sha256').update(rpBody).digest('hex');
      const rpInit = await rpCtx.webFetch(rpCtx.memberId, '/api/files/upload-init', {
        method: 'POST',
        body: {
          folderId: rpCtx.folderId,
          fileName: 'r9-replay.txt',
          sizeBytes: rpBody.byteLength,
          mimeType: 'text/plain',
          expectedSha256: rpSha,
          operationId: rpOpId,
        },
      });
      expect(rpInit.status).toBe(200);
      const rpInitJson = (await rpInit.json()) as { versionId: string };
      const rpTok = crypto.randomBytes(32).toString('base64url');
      const rpTokHash = await sha256Hex(rpTok);
      await withTenantTransaction(dbHandle.db, rpCtx.tenantId, (tx) =>
        tx
          .insertInto('sessions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: rpCtx.tenantId,
            user_id: rpCtx.memberId,
            token_hash: rpTokHash,
            ip_address: '127.0.0.1',
            user_agent: 'vitest',
            expires_at: new Date(Date.now() + DAY_MS),
          })
          .execute()
      );
      const rpPut = await rpCtx.app.fetch(
        new Request(`${APP_ORIGIN}/api/files/upload-put/${rpInitJson.versionId}`, {
          method: 'PUT',
          headers: {
            Cookie: `${LOCAL_DEV_SESSION_COOKIE}=${rpTok}`,
            Origin: APP_ORIGIN,
            'Content-Type': 'text/plain',
          },
          body: rpBody,
        })
      );
      expect(rpPut.status).toBe(200);
      const rpComplete1 = await rpCtx.webFetch(rpCtx.memberId, '/api/files/upload-complete', {
        method: 'POST',
        body: { versionId: rpInitJson.versionId, operationId: rpOpId },
      });
      expect(rpComplete1.status).toBe(201);

      let rpReplayRes: Response | undefined;
      let rpReplayPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, rpCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('upload_operations')
          .select('id')
          .where('tenant_id', '=', rpCtx.tenantId)
          .where('operation_id', '=', rpOpId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ now_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${rpCtx.tenantId}
             AND id = ${rpPermId}
          RETURNING clock_timestamp() AS now_ts, expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(new Date(expSet.rows[0]!.now_ts).getTime()).toBeLessThan(expTs.getTime());
        rpReplayPromise = rpCtx
          .webFetch(rpCtx.memberId, '/api/files/upload-complete', {
            method: 'POST',
            body: { versionId: rpInitJson.versionId, operationId: rpOpId },
          })
          .then((r) => {
            rpReplayRes = r;
          });
        await waitForBlockedRow(holderPid);
        await waitUntilPast(expTs);
      });
      await rpReplayPromise;
      expect(rpReplayRes!.status).toBe(403);

      // 7. R9-P2-05: UPLOAD_SESSION_EXPIRED targeted recovery uses DB clock even when app clock is -1h behind
      const rcCtx = await seedTenantWithUsers();
      await withTenantTransaction(dbHandle.db, rcCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: rcCtx.tenantId,
            target_type: 'folder',
            target_id: rcCtx.folderId,
            grantee_type: 'user',
            grantee_id: rcCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: null,
            granted_by: rcCtx.ownerId,
          })
          .execute()
      );
      const rcOpId = crypto.randomUUID();
      const rcBody = Buffer.from('r9-recovery-body', 'utf8');
      const rcSha = crypto.createHash('sha256').update(rcBody).digest('hex');
      const rcInit = await rcCtx.webFetch(rcCtx.memberId, '/api/files/upload-init', {
        method: 'POST',
        body: {
          folderId: rcCtx.folderId,
          fileName: 'r9-recovery.txt',
          sizeBytes: rcBody.byteLength,
          mimeType: 'text/plain',
          expectedSha256: rcSha,
          operationId: rcOpId,
        },
      });
      expect(rcInit.status).toBe(200);
      const rcInitJson = (await rcInit.json()) as { versionId: string };
      // R10-P3-02: seed 505 earlier-expiring upload_operations rows so cleanupExpiredUploadOperations
      // (ORDER BY expires_at ASC LIMIT 500) saturates before reaching rcOpId; thus rcOpId can only
      // transition to 'expired' via the targeted recovery path under negative app-clock skew.
      const fillerOpIds: string[] = [];
      await withTenantTransaction(dbHandle.db, rcCtx.tenantId, async (tx) => {
        const baseMs = Date.now() - 10 * 60_000;
        const retentionUntil = new Date(Date.now() + 7 * 24 * 60 * 60_000);
        const fillerRows = Array.from({ length: 505 }, (_, i) => {
          const opId = `r10-fill-${i}-${crypto.randomUUID()}`;
          fillerOpIds.push(opId);
          return {
            id: crypto.randomUUID(),
            tenant_id: rcCtx.tenantId,
            actor_id: rcCtx.memberId,
            operation_id: opId,
            request_fingerprint: crypto
              .createHash('sha256')
              .update(`filler-${i}`)
              .digest('hex'),
            folder_id: rcCtx.folderId,
            target_file_id: null,
            file_name: `filler-${i}.txt`,
            mime_type: 'text/plain',
            size_bytes: '1',
            requested_classification: null,
            conflict_policy: 'fail' as const,
            expected_base_version_id: null,
            expected_sha256: null,
            session_id: null,
            status: 'pending' as const,
            retryable: false,
            failure_code: null,
            file_id: null,
            version_id: null,
            version_num: null,
            sha256: null,
            committed_size_bytes: null,
            classification: null,
            completed_at: null,
            expires_at: new Date(baseMs + i * 100),
            retention_until: retentionUntil,
          };
        });
        await tx.insertInto('upload_operations').values(fillerRows).execute();
        await tx
          .updateTable('sync_upload_sessions')
          .set({ expires_at: new Date(Date.now() - 60_000) })
          .where('id', '=', rcInitJson.versionId)
          .execute();
        await tx
          .updateTable('upload_operations')
          .set({ expires_at: new Date(Date.now() - 60_000) })
          .where('tenant_id', '=', rcCtx.tenantId)
          .where('operation_id', '=', rcOpId)
          .execute();
      });
      await withSkewedClock(-60 * 60 * 1000, async () => {
        const rcRes = await rcCtx.webFetch(rcCtx.memberId, '/api/files/upload-complete', {
          method: 'POST',
          body: { versionId: rcInitJson.versionId, operationId: rcOpId },
        });
        expect(rcRes.status).toBe(409);
        expect(((await rcRes.json()) as { code: string }).code).toBe('UPLOAD_SESSION_EXPIRED');
      });
      const rcFillerStats = await withTenantTransaction(dbHandle.db, rcCtx.tenantId, (tx) =>
        sql<{ expired_cnt: string; pending_cnt: string }>`
          SELECT COUNT(*) FILTER (WHERE status = 'expired')::text AS expired_cnt,
                 COUNT(*) FILTER (WHERE status = 'pending')::text AS pending_cnt
            FROM upload_operations
           WHERE tenant_id = ${rcCtx.tenantId}
             AND operation_id LIKE 'r10-fill-%'
        `.execute(tx)
      );
      expect(rcFillerStats.rows[0]?.expired_cnt).toBe('500');
      expect(rcFillerStats.rows[0]?.pending_cnt).toBe('5');
      const rcOpAfter = await withTenantTransaction(dbHandle.db, rcCtx.tenantId, (tx) =>
        tx
          .selectFrom('upload_operations')
          .select('status')
          .where('tenant_id', '=', rcCtx.tenantId)
          .where('operation_id', '=', rcOpId)
          .executeTakeFirstOrThrow()
      );
      expect(rcOpAfter.status).toBe('expired');
    });

    it('Round 10 regressions: Draflow approval decision DB clock (+1h/-1h), restore reactivation detection (PATCH/POST vs active update), and consistent preview reference clock', async () => {
      async function withSkewedClock<T>(offsetMs: number, fn: () => Promise<T>): Promise<T> {
        const RealDate = globalThis.Date;
        const SkewedDate = class extends RealDate {
          constructor(...args: unknown[]) {
            if (args.length === 0) {
              super(RealDate.now() + offsetMs);
            } else {
              // @ts-expect-error forwarding native Date constructor overloads
              super(...args);
            }
          }
          static override now(): number {
            return RealDate.now() + offsetMs;
          }
        } as DateConstructor;
        globalThis.Date = SkewedDate;
        try {
          return await fn();
        } finally {
          globalThis.Date = RealDate;
        }
      }

      // 1. R10-P2-01: short-TTL (600s) Draflow approval decision under +1h and -1h app clock skew
      const d10Ctx = await seedTenantWithUsers();
      const d10MemberUser = {
        id: d10Ctx.memberId,
        tenantId: d10Ctx.tenantId,
        email: `member-${d10Ctx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      await withTenantTransaction(dbHandle.db, d10Ctx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: d10Ctx.tenantId,
            target_type: 'file',
            target_id: d10Ctx.fileId,
            grantee_type: 'user',
            grantee_id: d10Ctx.memberId,
            role: 'editor',
            version: '1',
            expires_at: null,
            granted_by: d10Ctx.ownerId,
          })
          .execute();
        await publishGovernanceRule(tx, d10Ctx.secAdminUser, {
          rule: {
            schema: RULE_SCHEMA,
            schemaVersion: 1,
            id: 'r10-share-rule',
            revision: 1,
            semanticsVersion: SEMANTICS_STRICT_1,
            title: 'R10 Share Rule',
            inputSchema: {
              id: 'r10-in',
              revision: 1,
              fields: { classification: { type: 'string', required: true, nullable: false } },
            },
            when: { field: 'classification', op: 'eq', value: 'internal' },
          },
        });
        await publishGovernanceWorkflow(tx, d10Ctx.secAdminUser, {
          definitionId: 'r10-share-wf',
          revision: 1,
          name: 'R10 Share Workflow',
          triggerEvent: 'file.share_requested',
          pinnedRuleId: 'r10-share-rule',
          pinnedRuleRevision: 1,
          approvalPolicyId: 'pol-r10-share',
          approvalPolicyRevision: 1,
        });
      });

      // (a) +1h app clock skew: trigger (600s TTL) + decide immediately MUST succeed (not premature APPROVAL_EXPIRED)
      await withSkewedClock(60 * 60 * 1000, async () => {
        const trig = await withTenantTransaction(dbHandle.db, d10Ctx.tenantId, (tx) =>
          triggerGovernanceEvent(tx, d10MemberUser, {
            idempotencyKey: `r10-dra-plus-${crypto.randomUUID()}`,
            triggerEvent: 'file.share_requested',
            targetFileId: d10Ctx.fileId,
            purpose: 'share_allow',
            definitionId: 'r10-share-wf',
            definitionRevision: 1,
            approvalTtlSeconds: 600,
            actionPayload: { scope: 'external_partner', expiresInHours: 24 },
          })
        );
        if (!('approval' in trig) || !trig.approval) {
          throw new Error('expected approval for R10 +1h skew test');
        }
        const decided = await withTenantTransaction(dbHandle.db, d10Ctx.tenantId, (tx) =>
          decideGovernanceApproval(tx, d10Ctx.secAdminUser, {
            requestId: trig.approval!.id,
            decision: 'approved',
          })
        );
        expect('expired' in decided && decided.expired).toBe(false);
        if ('operation' in decided) {
          expect(decided.operation.status).toBe('committed');
        } else {
          throw new Error('expected GovernanceOperationBundle for +1h approval');
        }
      });

      // (b) -1h app clock skew: DB-expired approval MUST return expired=true / APPROVAL_EXPIRED even though app clock is -1h behind
      const trigNeg = await withTenantTransaction(dbHandle.db, d10Ctx.tenantId, (tx) =>
        triggerGovernanceEvent(tx, d10MemberUser, {
          idempotencyKey: `r10-dra-minus-${crypto.randomUUID()}`,
          triggerEvent: 'file.share_requested',
          targetFileId: d10Ctx.fileId,
          purpose: 'share_allow',
          definitionId: 'r10-share-wf',
          definitionRevision: 1,
          approvalTtlSeconds: 600,
          actionPayload: { scope: 'external_partner', expiresInHours: 24 },
        })
      );
      if (!('approval' in trigNeg) || !trigNeg.approval) {
        throw new Error('expected approval for R10 -1h skew test');
      }
      await withTenantTransaction(dbHandle.db, d10Ctx.tenantId, async (tx) => {
        await sql`
          UPDATE governance_approval_requests
             SET expires_at = clock_timestamp() - interval '10 seconds'
           WHERE tenant_id = ${d10Ctx.tenantId}
             AND id = ${trigNeg.approval!.id}
        `.execute(tx);
      });
      await withSkewedClock(-60 * 60 * 1000, async () => {
        const decidedNeg = await withTenantTransaction(dbHandle.db, d10Ctx.tenantId, (tx) =>
          decideGovernanceApproval(tx, d10Ctx.secAdminUser, {
            requestId: trigNeg.approval!.id,
            decision: 'approved',
          })
        );
        expect('expired' in decidedNeg && decidedNeg.expired).toBe(true);
        if ('operation' in decidedNeg) {
          expect(decidedNeg.operation.status).toBe('expired');
          expect(decidedNeg.operation.failureCode).toBe('APPROVAL_EXPIRED');
        } else {
          throw new Error('expected expired GovernanceOperationBundle for -1h approval');
        }
      });

      // (c) Deterministic post-lock requester suspension test (kills draflow-governance-repository.ts:1963 !liveRequester)
      const preSuspendOpCnt = await withTenantTransaction(dbHandle.db, d10Ctx.tenantId, (tx) =>
        tx
          .selectFrom('governance_operations')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', d10Ctx.tenantId)
          .executeTakeFirstOrThrow()
      );
      let suspendRes: unknown;
      let suspendPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, d10Ctx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', d10Ctx.tenantId)
          .where('id', '=', d10Ctx.fileId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        suspendPromise = withTenantTransaction(dbHandle.db, d10Ctx.tenantId, (innerTx) =>
          triggerGovernanceEvent(innerTx, d10MemberUser, {
            idempotencyKey: `r10-dra-suspend-${crypto.randomUUID()}`,
            triggerEvent: 'file.share_requested',
            targetFileId: d10Ctx.fileId,
            purpose: 'share_allow',
            definitionId: 'r10-share-wf',
            definitionRevision: 1,
            actionPayload: { scope: 'external_partner', expiresInHours: 24 },
          })
        ).then(
          (r) => {
            suspendRes = r;
          },
          (err) => {
            if (err instanceof TypeError) {
              suspendRes = { threwTypeError: err.message };
              return;
            }
            throw err;
          }
        );
        let blocked = false;
        for (let i = 0; i < 60; i++) {
          const waitRes = await sql<{ pid: number }>`
            SELECT pid FROM pg_stat_activity WHERE ${holderPid} = ANY(pg_blocking_pids(pid))
          `.execute(dbHandle.db);
          if (waitRes.rows.length > 0) {
            blocked = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 25));
        }
        expect(blocked).toBe(true);
        await tx
          .updateTable('users')
          .set({ status: 'suspended' })
          .where('tenant_id', '=', d10Ctx.tenantId)
          .where('id', '=', d10Ctx.memberId)
          .execute();
      });
      await suspendPromise;
      expect(suspendRes).toMatchObject({
        denied: true,
        status: 403,
        code: 'FORBIDDEN',
      });
      const postSuspendOpCnt = await withTenantTransaction(dbHandle.db, d10Ctx.tenantId, (tx) =>
        tx
          .selectFrom('governance_operations')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', d10Ctx.tenantId)
          .executeTakeFirstOrThrow()
      );
      expect(postSuspendOpCnt.cnt).toBe(preSuspendOpCnt.cnt);

      // 2. R10-P2-02: restore expandsSharingScope detects reactivated permissions (PATCH & POST update)
      //    and does NOT flag unrelated updates to continuously active permissions.
      // (a) Positive (PATCH renewal of expired folder permission)
      const r10PosCtx = await seedTenantWithUsers();
      const posPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, r10PosCtx.tenantId, async (tx) => {
        await sql`
          UPDATE permissions
             SET created_at = clock_timestamp() - interval '2 hours',
                 updated_at = clock_timestamp() - interval '2 hours'
           WHERE tenant_id = ${r10PosCtx.tenantId}
        `.execute(tx);
        await sql`
          INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, version, expires_at, granted_by, created_at, updated_at)
          VALUES (${posPermId}, ${r10PosCtx.tenantId}, 'folder', ${r10PosCtx.folderId}, 'user', ${r10PosCtx.memberId}, 'viewer', 1, clock_timestamp() - interval '10 minutes', ${r10PosCtx.ownerId}, clock_timestamp() - interval '1 hour', clock_timestamp() - interval '10 minutes')
        `.execute(tx);
        await sql`
          UPDATE files
             SET deleted_at = clock_timestamp() - interval '5 minutes'
           WHERE tenant_id = ${r10PosCtx.tenantId}
             AND id = ${r10PosCtx.fileId}
        `.execute(tx);
      });
      const futureRenewIso = new Date(Date.now() + 2 * 24 * 60 * 60_000).toISOString();
      const patchRenewRes = await r10PosCtx.webFetch(
        r10PosCtx.ownerId,
        `/api/permissions/${posPermId}`,
        {
          method: 'PATCH',
          body: { expiresAt: futureRenewIso, expectedVersion: 1 },
        }
      );
      expect(patchRenewRes.status).toBe(200);
      const posPermRow = await withTenantTransaction(dbHandle.db, r10PosCtx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select(['reactivated_at', 'version'])
          .where('tenant_id', '=', r10PosCtx.tenantId)
          .where('id', '=', posPermId)
          .executeTakeFirstOrThrow()
      );
      expect(posPermRow.reactivated_at).not.toBeNull();
      const posPreview = await previewTrashRestore(dbHandle.db, r10PosCtx.ownerUser, {
        targetType: 'file',
        targetId: r10PosCtx.fileId,
      });
      expect(posPreview.expandsSharingScope).toBe(true);
      const posRestore = await restoreFromTrash(dbHandle.db, r10PosCtx.ownerUser, {
        targetType: 'file',
        targetId: r10PosCtx.fileId,
        actorIp: '127.0.0.1',
      });
      expect(posRestore.expandsSharingScope).toBe(true);
      const posAudit = await withTenantTransaction(dbHandle.db, r10PosCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['metadata_json'])
          .where('tenant_id', '=', r10PosCtx.tenantId)
          .where('action', '=', 'trash.restore')
          .where('target_id', '=', r10PosCtx.fileId)
          .orderBy('created_at', 'desc')
          .executeTakeFirst()
      );
      expect(posAudit).toBeDefined();
      expect((posAudit?.metadata_json as { expandsSharingScope?: boolean } | undefined)?.expandsSharingScope).toBe(true);

      // (b) Positive (POST /api/permissions update of expired folder permission)
      const r10PostCtx = await seedTenantWithUsers();
      const postPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, r10PostCtx.tenantId, async (tx) => {
        await sql`
          UPDATE permissions
             SET created_at = clock_timestamp() - interval '2 hours',
                 updated_at = clock_timestamp() - interval '2 hours'
           WHERE tenant_id = ${r10PostCtx.tenantId}
        `.execute(tx);
        await sql`
          INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, version, expires_at, granted_by, created_at, updated_at)
          VALUES (${postPermId}, ${r10PostCtx.tenantId}, 'folder', ${r10PostCtx.folderId}, 'user', ${r10PostCtx.memberId}, 'viewer', 1, clock_timestamp() - interval '10 minutes', ${r10PostCtx.ownerId}, clock_timestamp() - interval '1 hour', clock_timestamp() - interval '10 minutes')
        `.execute(tx);
        await sql`
          UPDATE files
             SET deleted_at = clock_timestamp() - interval '5 minutes'
           WHERE tenant_id = ${r10PostCtx.tenantId}
             AND id = ${r10PostCtx.fileId}
        `.execute(tx);
      });
      const prePostPerm = await withTenantTransaction(dbHandle.db, r10PostCtx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select(['id', 'created_at', 'version'])
          .where('tenant_id', '=', r10PostCtx.tenantId)
          .where('id', '=', postPermId)
          .executeTakeFirstOrThrow()
      );
      const postRenewRes = await r10PostCtx.webFetch(r10PostCtx.ownerId, '/api/permissions', {
        method: 'POST',
        body: {
          targetType: 'folder',
          targetId: r10PostCtx.folderId,
          granteeType: 'user',
          granteeId: r10PostCtx.memberId,
          role: 'viewer',
          expiresAt: futureRenewIso,
          expectedPermissionId: postPermId,
          expectedVersion: 1,
        },
      });
      expect(postRenewRes.status).toBe(200);
      const postPermRow = await withTenantTransaction(dbHandle.db, r10PostCtx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select(['id', 'created_at', 'reactivated_at', 'version'])
          .where('tenant_id', '=', r10PostCtx.tenantId)
          .where('id', '=', postPermId)
          .executeTakeFirstOrThrow()
      );
      expect(postPermRow.id).toBe(prePostPerm.id);
      expect(new Date(postPermRow.created_at).getTime()).toBe(
        new Date(prePostPerm.created_at).getTime()
      );
      expect(postPermRow.reactivated_at).not.toBeNull();
      expect(Number(postPermRow.version)).toBe(2);
      const postPreview = await previewTrashRestore(dbHandle.db, r10PostCtx.ownerUser, {
        targetType: 'file',
        targetId: r10PostCtx.fileId,
      });
      expect(postPreview.expandsSharingScope).toBe(true);
      const postRestore = await restoreFromTrash(dbHandle.db, r10PostCtx.ownerUser, {
        targetType: 'file',
        targetId: r10PostCtx.fileId,
        actorIp: '127.0.0.1',
      });
      expect(postRestore.expandsSharingScope).toBe(true);
      const postAudit = await withTenantTransaction(dbHandle.db, r10PostCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['metadata_json'])
          .where('tenant_id', '=', r10PostCtx.tenantId)
          .where('action', '=', 'trash.restore')
          .where('target_id', '=', r10PostCtx.fileId)
          .orderBy('created_at', 'desc')
          .executeTakeFirst()
      );
      expect(postAudit).toBeDefined();
      expect((postAudit?.metadata_json as { expandsSharingScope?: boolean } | undefined)?.expandsSharingScope).toBe(true);

      // (c) Negative (continuously active folder permission extended after trash -> expandsSharingScope: false)
      const r10NegCtx = await seedTenantWithUsers();
      const negPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, r10NegCtx.tenantId, async (tx) => {
        await sql`
          UPDATE permissions
             SET created_at = clock_timestamp() - interval '2 hours',
                 updated_at = clock_timestamp() - interval '2 hours'
           WHERE tenant_id = ${r10NegCtx.tenantId}
        `.execute(tx);
        await sql`
          INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, version, expires_at, granted_by, created_at, updated_at)
          VALUES (${negPermId}, ${r10NegCtx.tenantId}, 'folder', ${r10NegCtx.folderId}, 'user', ${r10NegCtx.memberId}, 'viewer', 1, clock_timestamp() + interval '1 day', ${r10NegCtx.ownerId}, clock_timestamp() - interval '1 hour', clock_timestamp() - interval '1 hour')
        `.execute(tx);
        await sql`
          UPDATE files
             SET deleted_at = clock_timestamp() - interval '5 minutes'
           WHERE tenant_id = ${r10NegCtx.tenantId}
             AND id = ${r10NegCtx.fileId}
        `.execute(tx);
      });
      const patchExtendRes = await r10NegCtx.webFetch(
        r10NegCtx.ownerId,
        `/api/permissions/${negPermId}`,
        {
          method: 'PATCH',
          body: {
            expiresAt: new Date(Date.now() + 5 * 24 * 60 * 60_000).toISOString(),
            expectedVersion: 1,
          },
        }
      );
      expect(patchExtendRes.status).toBe(200);
      const negPermRow = await withTenantTransaction(dbHandle.db, r10NegCtx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select('reactivated_at')
          .where('tenant_id', '=', r10NegCtx.tenantId)
          .where('id', '=', negPermId)
          .executeTakeFirstOrThrow()
      );
      expect(negPermRow.reactivated_at).toBeNull();
      const negPreview = await previewTrashRestore(dbHandle.db, r10NegCtx.ownerUser, {
        targetType: 'file',
        targetId: r10NegCtx.fileId,
      });
      expect(negPreview.expandsSharingScope).toBe(false);
      const negRestore = await restoreFromTrash(dbHandle.db, r10NegCtx.ownerUser, {
        targetType: 'file',
        targetId: r10NegCtx.fileId,
        actorIp: '127.0.0.1',
      });
      expect(negRestore.expandsSharingScope).toBe(false);

      // 3. R10-P3-01: previewTrashRestore applies one consistent reference timestamp to permission count,
      //    share-link count, and expandsSharingScope.
      const r10ClockCtx = await seedTenantWithUsers();
      const dbNowRes = await withTenantTransaction(dbHandle.db, r10ClockCtx.tenantId, (tx) =>
        sql<{ now_ts: Date }>`SELECT clock_timestamp() AS now_ts`.execute(tx)
      );
      const tAnchor = new Date(new Date(dbNowRes.rows[0]!.now_ts).getTime() + 60_000);
      const tBeforeTrash = new Date(tAnchor.getTime() - 120_000);
      const tCreatedAfterTrash = new Date(tAnchor.getTime() - 30_000);
      const tBeforeExpiry = new Date(tAnchor.getTime() - 10_000);
      const tAfterExpiry = new Date(tAnchor.getTime() + 10_000);
      await withTenantTransaction(dbHandle.db, r10ClockCtx.tenantId, async (tx) => {
        await sql`
          UPDATE permissions
             SET created_at = ${new Date(tBeforeTrash.getTime() - 60_000)},
                 updated_at = ${new Date(tBeforeTrash.getTime() - 60_000)}
           WHERE tenant_id = ${r10ClockCtx.tenantId}
        `.execute(tx);
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: r10ClockCtx.tenantId,
            target_type: 'folder',
            target_id: r10ClockCtx.folderId,
            grantee_type: 'user',
            grantee_id: r10ClockCtx.memberId,
            role: 'viewer',
            version: '1',
            expires_at: tAnchor,
            granted_by: r10ClockCtx.ownerId,
            created_at: tCreatedAfterTrash,
            updated_at: tCreatedAfterTrash,
          })
          .execute();
        await tx
          .insertInto('file_share_grants')
          .values({
            id: crypto.randomUUID(),
            tenant_id: r10ClockCtx.tenantId,
            file_id: r10ClockCtx.fileId,
            scope: 'external_partner',
            granted_by: r10ClockCtx.ownerId,
            approved_by: null,
            operation_id: crypto.randomUUID(),
            expires_at: tAnchor,
            revoked_at: null,
          })
          .execute();
        await tx
          .updateTable('files')
          .set({ deleted_at: tBeforeTrash })
          .where('tenant_id', '=', r10ClockCtx.tenantId)
          .where('id', '=', r10ClockCtx.fileId)
          .execute();
      });
      const pvBefore = await previewTrashRestore(
        dbHandle.db,
        r10ClockCtx.ownerUser,
        { targetType: 'file', targetId: r10ClockCtx.fileId },
        { now: tBeforeExpiry }
      );
      const pvAfter = await previewTrashRestore(
        dbHandle.db,
        r10ClockCtx.ownerUser,
        { targetType: 'file', targetId: r10ClockCtx.fileId },
        { now: tAfterExpiry }
      );
      expect(pvBefore.targetScope).not.toBeNull();
      expect(pvAfter.targetScope).not.toBeNull();
      expect(pvBefore.targetScope!.activeShareLinkCount).toBe(1);
      expect(pvAfter.targetScope!.activeShareLinkCount).toBe(0);
      expect(pvBefore.targetScope!.inheritedAndDirectPermissionCount).toBe(
        pvAfter.targetScope!.inheritedAndDirectPermissionCount + 1
      );
      expect(pvBefore.expandsSharingScope).toBe(true);
      expect(pvAfter.expandsSharingScope).toBe(false);
    });

    it('Round 11 regressions: early permission revocation on trashed file/folder/ancestor-deleted file and Draflow delayed-lock business-commit timestamp ordering', async () => {
      // 1. R11-P2-01 (a): Trashed file — concealed 404 for unauthorized callers, VERSION_CONFLICT,
      //    co_owner cannot revoke owner (403), last permanent owner lockout (409), owner revokes
      //    guest permission (200) with epoch/sync/audit/outbox, and restored file stays revoked.
      const tfCtx = await seedTenantWithUsers();
      const tfCoOwnerId = crypto.randomUUID();
      const tfEditorId = crypto.randomUUID();
      const tfOutsiderId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tfCtx.tenantId, async (tx) => {
        await tx
          .insertInto('users')
          .values([
            {
              id: tfCoOwnerId,
              tenant_id: tfCtx.tenantId,
              email: `coowner-${tfCtx.tenantId.slice(0, 8)}@example.test`,
              display_name: 'CoOwner',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: tfEditorId,
              tenant_id: tfCtx.tenantId,
              email: `editor-${tfCtx.tenantId.slice(0, 8)}@example.test`,
              display_name: 'Editor',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: tfOutsiderId,
              tenant_id: tfCtx.tenantId,
              email: `outsider-${tfCtx.tenantId.slice(0, 8)}@example.test`,
              display_name: 'Outsider',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
          ])
          .execute();
      });
      const guestFilePermId = crypto.randomUUID();
      const coOwnerFilePermId = crypto.randomUUID();
      const editorFilePermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tfCtx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: guestFilePermId,
              tenant_id: tfCtx.tenantId,
              target_type: 'file',
              target_id: tfCtx.fileId,
              grantee_type: 'user',
              grantee_id: tfCtx.guestId,
              role: 'viewer',
              version: '1',
              expires_at: new Date(Date.now() + 30 * DAY_MS),
              granted_by: tfCtx.ownerId,
            },
            {
              id: coOwnerFilePermId,
              tenant_id: tfCtx.tenantId,
              target_type: 'file',
              target_id: tfCtx.fileId,
              grantee_type: 'user',
              grantee_id: tfCoOwnerId,
              role: 'co_owner',
              version: '1',
              expires_at: null,
              granted_by: tfCtx.ownerId,
            },
            {
              id: editorFilePermId,
              tenant_id: tfCtx.tenantId,
              target_type: 'file',
              target_id: tfCtx.fileId,
              grantee_type: 'user',
              grantee_id: tfEditorId,
              role: 'editor',
              version: '1',
              expires_at: null,
              granted_by: tfCtx.ownerId,
            },
          ])
          .execute();
      });
      const ownerFolderPerm = await withTenantTransaction(dbHandle.db, tfCtx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select(['id', 'version'])
          .where('tenant_id', '=', tfCtx.tenantId)
          .where('target_type', '=', 'folder')
          .where('target_id', '=', tfCtx.folderId)
          .where('grantee_id', '=', tfCtx.ownerId)
          .where('role', '=', 'owner')
          .executeTakeFirstOrThrow()
      );
      const guestEpochBefore = await withTenantTransaction(dbHandle.db, tfCtx.tenantId, (tx) =>
        tx
          .selectFrom('users')
          .select('permission_epoch')
          .where('tenant_id', '=', tfCtx.tenantId)
          .where('id', '=', tfCtx.guestId)
          .executeTakeFirstOrThrow()
      );

      // Trash the file
      await withTenantTransaction(dbHandle.db, tfCtx.tenantId, (tx) =>
        tx
          .updateTable('files')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', tfCtx.tenantId)
          .where('id', '=', tfCtx.fileId)
          .execute()
      );

      // Unauthorized callers (editor, outsider, guest) get concealed 404 NOT_FOUND
      // R12-P2-01: each concealed denial MUST emit exactly one blocked permission.delete_denied audit.
      const tfDenyCases = [
        { actorId: tfEditorId, corr: 'r12-tf-ed' },
        { actorId: tfOutsiderId, corr: 'r12-tf-out' },
        { actorId: tfCtx.guestId, corr: 'r12-tf-gst' },
      ];
      for (const tc of tfDenyCases) {
        const deniedRes = await tfCtx.webFetch(
          tc.actorId,
          `/api/permissions/${guestFilePermId}?expectedVersion=1`,
          { method: 'DELETE', headers: { 'X-Request-Id': tc.corr } }
        );
        expect(deniedRes.status).toBe(404);
        const denyAudits = await withTenantTransaction(dbHandle.db, tfCtx.tenantId, (tx) =>
          tx
            .selectFrom('audit_logs')
            .select(['action', 'status', 'target_id', 'metadata_json'])
            .where('tenant_id', '=', tfCtx.tenantId)
            .where('correlation_id', '=', tc.corr)
            .execute()
        );
        expect(denyAudits).toHaveLength(1);
        expect(denyAudits[0]).toMatchObject({
          action: 'permission.delete_denied',
          status: 'blocked',
          target_id: guestFilePermId,
        });
        const tIds = (denyAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds ?? [];
        expect(tIds).toContain(guestFilePermId);
        expect(tIds).toContain(tfCtx.fileId);
      }
      // Missing permission ID and pending-upload file MUST produce 0 permission.delete_denied audits.
      const missRes = await tfCtx.webFetch(
        tfOutsiderId,
        `/api/permissions/${crypto.randomUUID()}?expectedVersion=1`,
        { method: 'DELETE', headers: { 'X-Request-Id': 'r12-miss' } }
      );
      expect(missRes.status).toBe(404);
      const pendingFileId = crypto.randomUUID();
      const pendingPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tfCtx.tenantId, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: pendingFileId,
            tenant_id: tfCtx.tenantId,
            folder_id: tfCtx.folderId,
            name: 'pending-r12.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '10',
            classification: 'internal',
            upload_state: 'pending',
            version: '1',
            created_by: tfCtx.ownerId,
            updated_by: tfCtx.ownerId,
          })
          .execute();
        await tx
          .insertInto('permissions')
          .values({
            id: pendingPermId,
            tenant_id: tfCtx.tenantId,
            target_type: 'file',
            target_id: pendingFileId,
            grantee_type: 'user',
            grantee_id: tfCtx.guestId,
            role: 'viewer',
            version: '1',
            expires_at: new Date(Date.now() + 30 * DAY_MS),
            granted_by: tfCtx.ownerId,
          })
          .execute();
      });
      const pendRes = await tfCtx.webFetch(
        tfOutsiderId,
        `/api/permissions/${pendingPermId}?expectedVersion=1`,
        { method: 'DELETE', headers: { 'X-Request-Id': 'r12-pend' } }
      );
      expect(pendRes.status).toBe(404);
      const noAudits = await withTenantTransaction(dbHandle.db, tfCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('id')
          .where('tenant_id', '=', tfCtx.tenantId)
          .where('correlation_id', 'in', ['r12-miss', 'r12-pend'])
          .execute()
      );
      expect(noAudits).toHaveLength(0);
      // Stale expectedVersion -> 409 VERSION_CONFLICT
      const staleRes = await tfCtx.webFetch(
        tfCtx.ownerId,
        `/api/permissions/${guestFilePermId}?expectedVersion=99`,
        { method: 'DELETE' }
      );
      expect(staleRes.status).toBe(409);
      expect(((await staleRes.json()) as { code: string }).code).toBe('VERSION_CONFLICT');
      // co_owner cannot revoke owner permission on trashed target -> 403 FORBIDDEN
      const coOwnerRevokeOwner = await tfCtx.webFetch(
        tfCoOwnerId,
        `/api/permissions/${ownerFolderPerm.id}?expectedVersion=${ownerFolderPerm.version}`,
        { method: 'DELETE' }
      );
      expect(coOwnerRevokeOwner.status).toBe(403);
      // Sole permanent owner cannot revoke self even while trashed -> 409 LAST_OWNER_LOCKOUT
      const selfOwnerLockout = await tfCtx.webFetch(
        tfCtx.ownerId,
        `/api/permissions/${ownerFolderPerm.id}?expectedVersion=${ownerFolderPerm.version}`,
        { method: 'DELETE' }
      );
      expect(selfOwnerLockout.status).toBe(409);
      expect(((await selfOwnerLockout.json()) as { code: string }).code).toBe('LAST_OWNER_LOCKOUT');

      // Owner revokes guest permission while file is in trash -> 200
      const okRevokeFile = await tfCtx.webFetch(
        tfCtx.ownerId,
        `/api/permissions/${guestFilePermId}?expectedVersion=1`,
        { method: 'DELETE' }
      );
      expect(okRevokeFile.status).toBe(200);

      await withTenantTransaction(dbHandle.db, tfCtx.tenantId, async (tx) => {
        const guestEpochAfter = await tx
          .selectFrom('users')
          .select('permission_epoch')
          .where('tenant_id', '=', tfCtx.tenantId)
          .where('id', '=', tfCtx.guestId)
          .executeTakeFirstOrThrow();
        expect(BigInt(guestEpochAfter.permission_epoch)).toBeGreaterThan(
          BigInt(guestEpochBefore.permission_epoch)
        );
        const syncRow = await tx
          .selectFrom('sync_changes')
          .select(['action'])
          .where('tenant_id', '=', tfCtx.tenantId)
          .where('entity_type', '=', 'permission')
          .where('entity_id', '=', guestFilePermId)
          .executeTakeFirstOrThrow();
        expect(syncRow.action).toBe('permission.revoke');
        const auditRow = await tx
          .selectFrom('audit_logs')
          .select(['status', 'metadata_json'])
          .where('tenant_id', '=', tfCtx.tenantId)
          .where('action', '=', 'permission.revoked')
          .where('target_id', '=', tfCtx.fileId)
          .executeTakeFirst();
        expect(auditRow).toBeDefined();
        expect(auditRow?.status).toBe('allowed');
        expect((auditRow?.metadata_json as { targetTrashed?: boolean } | undefined)?.targetTrashed).toBe(true);
        const outboxRow = await tx
          .selectFrom('outbox_events')
          .select('id')
          .where('tenant_id', '=', tfCtx.tenantId)
          .where('event_type', '=', 'permission.revoked')
          .executeTakeFirst();
        expect(outboxRow).toBeDefined();
      });

      // Restore the file -> guest STILL has no access!
      await restoreFromTrash(dbHandle.db, tfCtx.ownerUser, {
        targetType: 'file',
        targetId: tfCtx.fileId,
        actorIp: '127.0.0.1',
      });
      const guestAfterRestore = await tfCtx.webFetch(tfCtx.guestId, `/api/files/${tfCtx.fileId}`);
      expect(guestAfterRestore.status).toBe(404);

      // 1. R11-P2-01 (b): Trashed folder — sysAdmin and folder co_owner can revoke non-owner perms
      const tf2Ctx = await seedTenantWithUsers();
      const tf2CoOwnerId = crypto.randomUUID();
      const tf2GuestPerm1 = crypto.randomUUID();
      const tf2GuestPerm2 = crypto.randomUUID();
      const tf2Folder = await withTenantTransaction(dbHandle.db, tf2Ctx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: tf2Ctx.tenantId,
          actorId: tf2Ctx.ownerId,
          actorEmail: tf2Ctx.ownerUser.email,
          name: 'TrashedPermRevoke',
          parentId: null,
          classification: 'internal',
        })
      );
      await withTenantTransaction(dbHandle.db, tf2Ctx.tenantId, async (tx) => {
        await tx
          .insertInto('users')
          .values({
            id: tf2CoOwnerId,
            tenant_id: tf2Ctx.tenantId,
            email: `co2-${tf2Ctx.tenantId.slice(0, 8)}@example.test`,
            display_name: 'CoOwner2',
            role: 'member',
            user_type: 'member',
            status: 'active',
          })
          .execute();
        await tx
          .insertInto('permissions')
          .values([
            {
              id: tf2GuestPerm1,
              tenant_id: tf2Ctx.tenantId,
              target_type: 'folder',
              target_id: tf2Folder.folderId,
              grantee_type: 'user',
              grantee_id: tf2Ctx.guestId,
              role: 'viewer',
              version: '1',
              expires_at: new Date(Date.now() + 30 * DAY_MS),
              granted_by: tf2Ctx.ownerId,
            },
            {
              id: tf2GuestPerm2,
              tenant_id: tf2Ctx.tenantId,
              target_type: 'folder',
              target_id: tf2Folder.folderId,
              grantee_type: 'user',
              grantee_id: tf2Ctx.memberId,
              role: 'viewer',
              version: '1',
              expires_at: new Date(Date.now() + 30 * DAY_MS),
              granted_by: tf2Ctx.ownerId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tf2Ctx.tenantId,
              target_type: 'folder',
              target_id: tf2Folder.folderId,
              grantee_type: 'user',
              grantee_id: tf2CoOwnerId,
              role: 'co_owner',
              version: '1',
              expires_at: null,
              granted_by: tf2Ctx.ownerId,
            },
          ])
          .execute();
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', tf2Ctx.tenantId)
          .where('id', '=', tf2Folder.folderId)
          .execute();
      });
      expect(
        (
          await tf2Ctx.webFetch(
            tf2Ctx.guestId,
            `/api/permissions/${tf2GuestPerm1}?expectedVersion=1`,
            { method: 'DELETE', headers: { 'X-Request-Id': 'r12-fld-gst' } }
          )
        ).status
      ).toBe(404);
      const fldDenyAudits = await withTenantTransaction(dbHandle.db, tf2Ctx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'target_id', 'metadata_json'])
          .where('tenant_id', '=', tf2Ctx.tenantId)
          .where('correlation_id', '=', 'r12-fld-gst')
          .execute()
      );
      expect(fldDenyAudits).toHaveLength(1);
      expect(fldDenyAudits[0]).toMatchObject({
        action: 'permission.delete_denied',
        status: 'blocked',
        target_id: tf2GuestPerm1,
      });
      expect(
        (fldDenyAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds ?? []
      ).toEqual(expect.arrayContaining([tf2GuestPerm1, tf2Folder.folderId]));
      expect(
        (
          await tf2Ctx.webFetch(
            tf2Ctx.sysAdminUser.id,
            `/api/permissions/${tf2GuestPerm1}?expectedVersion=1`,
            { method: 'DELETE' }
          )
        ).status
      ).toBe(200);
      expect(
        (
          await tf2Ctx.webFetch(
            tf2CoOwnerId,
            `/api/permissions/${tf2GuestPerm2}?expectedVersion=1`,
            { method: 'DELETE' }
          )
        ).status
      ).toBe(200);
      await restoreFromTrash(dbHandle.db, tf2Ctx.ownerUser, {
        targetType: 'folder',
        targetId: tf2Folder.folderId,
        actorIp: '127.0.0.1',
      });
      expect(
        (await tf2Ctx.webFetch(tf2Ctx.guestId, `/api/folders/${tf2Folder.folderId}/items`)).status
      ).toBe(404);
      expect(
        (await tf2Ctx.webFetch(tf2Ctx.memberId, `/api/folders/${tf2Folder.folderId}/items`)).status
      ).toBe(404);

      // 1. R11-P2-01 (c): Ancestor-deleted file — owner revokes file perm while parent folder is trashed
      const ancCtx = await seedTenantWithUsers();
      const childFolder = await withTenantTransaction(dbHandle.db, ancCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: ancCtx.tenantId,
          actorId: ancCtx.ownerId,
          actorEmail: ancCtx.ownerUser.email,
          name: 'ChildUnderTrashedParent',
          parentId: ancCtx.folderId,
          classification: 'internal',
        })
      );
      const ancFileId = crypto.randomUUID();
      const ancPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, ancCtx.tenantId, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: ancFileId,
            tenant_id: ancCtx.tenantId,
            folder_id: childFolder.folderId,
            name: 'anc-file.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '10',
            classification: 'internal',
            upload_state: 'active',
            version: '1',
            created_by: ancCtx.ownerId,
            updated_by: ancCtx.ownerId,
          })
          .execute();
        await tx
          .insertInto('permissions')
          .values({
            id: ancPermId,
            tenant_id: ancCtx.tenantId,
            target_type: 'file',
            target_id: ancFileId,
            grantee_type: 'user',
            grantee_id: ancCtx.guestId,
            role: 'viewer',
            version: '1',
            expires_at: new Date(Date.now() + 30 * DAY_MS),
            granted_by: ancCtx.ownerId,
          })
          .execute();
        // Trash the ancestor parent folder (leaving childFolder and ancFileId.deleted_at NULL)
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', ancCtx.tenantId)
          .where('id', '=', ancCtx.folderId)
          .execute();
      });
      const ancDenyRes = await ancCtx.webFetch(
        ancCtx.guestId,
        `/api/permissions/${ancPermId}?expectedVersion=1`,
        { method: 'DELETE', headers: { 'X-Request-Id': 'r12-anc-gst' } }
      );
      expect(ancDenyRes.status).toBe(404);
      const ancDenyAudits = await withTenantTransaction(dbHandle.db, ancCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'target_id', 'metadata_json'])
          .where('tenant_id', '=', ancCtx.tenantId)
          .where('correlation_id', '=', 'r12-anc-gst')
          .execute()
      );
      expect(ancDenyAudits).toHaveLength(1);
      expect(ancDenyAudits[0]).toMatchObject({
        action: 'permission.delete_denied',
        status: 'blocked',
        target_id: ancPermId,
      });
      expect(
        (ancDenyAudits[0]!.metadata_json as { targetIds?: string[] }).targetIds ?? []
      ).toEqual(expect.arrayContaining([ancPermId, ancFileId]));
      const ancRevokeRes = await ancCtx.webFetch(
        ancCtx.ownerId,
        `/api/permissions/${ancPermId}?expectedVersion=1`,
        { method: 'DELETE' }
      );
      expect(ancRevokeRes.status).toBe(200);
      await restoreFromTrash(dbHandle.db, ancCtx.ownerUser, {
        targetType: 'folder',
        targetId: ancCtx.folderId,
        actorIp: '127.0.0.1',
      });
      expect((await ancCtx.webFetch(ancCtx.guestId, `/api/files/${ancFileId}`)).status).toBe(404);

      // 2. R11-P3-01: Draflow delayed-lock business-commit timestamps cannot precede share grant creation
      const dr11Ctx = await seedTenantWithUsers();
      const dr11MemberUser = {
        id: dr11Ctx.memberId,
        tenantId: dr11Ctx.tenantId,
        email: `member-${dr11Ctx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      await withTenantTransaction(dbHandle.db, dr11Ctx.tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: dr11Ctx.tenantId,
            target_type: 'file',
            target_id: dr11Ctx.fileId,
            grantee_type: 'user',
            grantee_id: dr11Ctx.memberId,
            role: 'editor',
            version: '1',
            expires_at: null,
            granted_by: dr11Ctx.ownerId,
          })
          .execute();
        await publishGovernanceRule(tx, dr11Ctx.secAdminUser, {
          rule: {
            schema: RULE_SCHEMA,
            schemaVersion: 1,
            id: 'r11-share-rule',
            revision: 1,
            semanticsVersion: SEMANTICS_STRICT_1,
            title: 'R11 Share Rule',
            inputSchema: {
              id: 'r11-in',
              revision: 1,
              fields: { classification: { type: 'string', required: true, nullable: false } },
            },
            when: { field: 'classification', op: 'eq', value: 'internal' },
          },
        });
        await publishGovernanceWorkflow(tx, dr11Ctx.secAdminUser, {
          definitionId: 'r11-share-wf',
          revision: 1,
          name: 'R11 Share Workflow',
          triggerEvent: 'file.share_requested',
          pinnedRuleId: 'r11-share-rule',
          pinnedRuleRevision: 1,
          approvalPolicyId: 'pol-r11-share',
          approvalPolicyRevision: 1,
        });
      });
      const dr11Trig = await withTenantTransaction(dbHandle.db, dr11Ctx.tenantId, (tx) =>
        triggerGovernanceEvent(tx, dr11MemberUser, {
          idempotencyKey: `r11-dra-${crypto.randomUUID()}`,
          triggerEvent: 'file.share_requested',
          targetFileId: dr11Ctx.fileId,
          purpose: 'share_allow',
          definitionId: 'r11-share-wf',
          definitionRevision: 1,
          approvalTtlSeconds: 600,
          actionPayload: { scope: 'external_partner', expiresInHours: 24 },
        })
      );
      if (!('approval' in dr11Trig) || !dr11Trig.approval) {
        throw new Error('expected approval for R11 Draflow timestamp test');
      }
      let dr11Decided: Awaited<ReturnType<typeof decideGovernanceApproval>> | undefined;
      let dr11DecidePromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, dr11Ctx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', dr11Ctx.tenantId)
          .where('id', '=', dr11Ctx.fileId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        dr11DecidePromise = withTenantTransaction(dbHandle.db, dr11Ctx.tenantId, (innerTx) =>
          decideGovernanceApproval(innerTx, dr11Ctx.secAdminUser, {
            requestId: dr11Trig.approval!.id,
            decision: 'approved',
          })
        ).then((r) => {
          dr11Decided = r;
        });
        let blocked = false;
        for (let i = 0; i < 60; i++) {
          const waitRes = await sql<{ pid: number }>`
            SELECT pid FROM pg_stat_activity WHERE ${holderPid} = ANY(pg_blocking_pids(pid))
          `.execute(dbHandle.db);
          if (waitRes.rows.length > 0) {
            blocked = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 25));
        }
        expect(blocked).toBe(true);
        await new Promise((r) => setTimeout(r, 80));
      });
      await dr11DecidePromise;
      if (!dr11Decided || !('operation' in dr11Decided) || !dr11Decided.approval) {
        throw new Error('expected committed GovernanceOperationBundle for R11 Draflow test');
      }
      const dr11Bundle = dr11Decided;
      expect(dr11Bundle.operation.status).toBe('committed');
      const dr11Grant = await withTenantTransaction(dbHandle.db, dr11Ctx.tenantId, (tx) =>
        tx
          .selectFrom('file_share_grants')
          .select('created_at')
          .where('tenant_id', '=', dr11Ctx.tenantId)
          .where('operation_id', '=', dr11Bundle.operation.id)
          .executeTakeFirstOrThrow()
      );
      const dr11Timeline = await withTenantTransaction(dbHandle.db, dr11Ctx.tenantId, (tx) =>
        tx
          .selectFrom('timeline_entries')
          .select(['event_type', 'occurred_at'])
          .where('tenant_id', '=', dr11Ctx.tenantId)
          .where('item_id', '=', dr11Ctx.fileId)
          .where('event_type', 'in', ['governance.approval_decided', 'governance.operation_committed'])
          .execute()
      );
      const approvalTl = dr11Timeline.find((r) => r.event_type === 'governance.approval_decided');
      const commitTl = dr11Timeline.find((r) => r.event_type === 'governance.operation_committed');
      expect(approvalTl?.occurred_at).toBeTruthy();
      expect(commitTl?.occurred_at).toBeTruthy();
      const committedMs = new Date(dr11Bundle.operation.committedAt!).getTime();
      const grantCreatedMs = new Date(dr11Grant.created_at).getTime();
      const approvalDecidedMs = new Date(dr11Bundle.approval!.decidedAt!).getTime();
      const commitTlMs = new Date(commitTl!.occurred_at!).getTime();
      const approvalTlMs = new Date(approvalTl!.occurred_at!).getTime();
      expect(committedMs).toBeGreaterThanOrEqual(grantCreatedMs);
      expect(committedMs).toBeGreaterThanOrEqual(approvalDecidedMs);
      expect(commitTlMs).toBeGreaterThanOrEqual(grantCreatedMs);
      expect(commitTlMs).toBeGreaterThanOrEqual(approvalTlMs);
    });

    it('Round 12 regressions: delayed-lock DB clock for notes/timeline, OLTP folder idempotency replay expiry, and bulk policy backfill deleted-ancestor owner continuity', async () => {
      async function waitForBlocked(holderPid: number) {
        let blocked = false;
        for (let i = 0; i < 80; i++) {
          const r = await adminPool.query<{ pid: number }>(
            'SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))',
            [holderPid]
          );
          if (r.rows.length > 0) {
            blocked = true;
            break;
          }
          await new Promise((res) => setTimeout(res, 25));
        }
        expect(blocked).toBe(true);
      }

      async function waitPast(expTs: Date) {
        for (let i = 0; i < 80; i++) {
          const r = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          if (new Date(r.rows[0]!.ts).getTime() > expTs.getTime()) {
            return;
          }
          await new Promise((res) => setTimeout(res, 25));
        }
        throw new Error('Timed out waiting for PG clock_timestamp to pass expiry');
      }

      // 1. R12-P1-01 (a): Native note saveFilesNote & softDeleteFilesNote waiting on files FOR UPDATE
      const ntCtx = await seedTenantWithUsers();
      const ntEditorUser = {
        id: ntCtx.memberId,
        tenantId: ntCtx.tenantId,
        email: `member-${ntCtx.tenantId.slice(0, 8)}@example.test`,
        status: 'active' as const,
      };
      const createdNote = await withTenantTransaction(dbHandle.db, ntCtx.tenantId, (tx) =>
        createFilesNote(tx, ntCtx.ownerUser, {
          folderId: ntCtx.folderId,
          name: 'LockedNote.nobita.json',
        })
      );
      if ('denied' in createdNote) {
        throw new Error('expected created note snapshot');
      }
      const noteFileId = createdNote.file.id;
      const notePermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, ntCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: notePermId,
            tenant_id: ntCtx.tenantId,
            target_type: 'file',
            target_id: noteFileId,
            grantee_type: 'user',
            grantee_id: ntCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: ntCtx.ownerId,
          })
          .execute()
      );
      // saveFilesNote across lock wait expiry
      let saveOut: Awaited<ReturnType<typeof saveFilesNote>> | undefined;
      let savePromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, ntCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', ntCtx.tenantId)
          .where('id', '=', noteFileId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${ntCtx.tenantId}
             AND id = ${notePermId}
          RETURNING expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        savePromise = withTenantTransaction(dbHandle.db, ntCtx.tenantId, (innerTx) =>
          saveFilesNote(innerTx, ntEditorUser, {
            fileId: noteFileId,
            doc: {
              ...createdNote.note.doc,
              content: [{ type: 'paragraph', content: [{ type: 'text', text: 'after-expiry' }] }],
            },
            expectedVersion: 1,
          })
        ).then((r) => {
          saveOut = r;
        });
        await waitForBlocked(holderPid);
        await waitPast(expTs);
      });
      await savePromise;
      expect(saveOut).toBeDefined();
      expect('denied' in (saveOut as object)).toBe(true);
      const noteVerAfterSave = await withTenantTransaction(dbHandle.db, ntCtx.tenantId, (tx) =>
        tx
          .selectFrom('note_documents')
          .select('current_version_num')
          .where('tenant_id', '=', ntCtx.tenantId)
          .where('file_id', '=', noteFileId)
          .executeTakeFirstOrThrow()
      );
      expect(noteVerAfterSave.current_version_num).toBe(1);

      // softDeleteFilesNote across lock wait expiry
      let delOut: Awaited<ReturnType<typeof softDeleteFilesNote>> | undefined;
      let delPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, ntCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', ntCtx.tenantId)
          .where('id', '=', noteFileId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSet = await sql<{ exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '500 milliseconds'
           WHERE tenant_id = ${ntCtx.tenantId}
             AND id = ${notePermId}
          RETURNING expires_at AS exp_ts
        `.execute(tx);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        delPromise = withTenantTransaction(dbHandle.db, ntCtx.tenantId, (innerTx) =>
          softDeleteFilesNote(innerTx, ntEditorUser, {
            fileId: noteFileId,
            expectedVersion: 1,
          })
        ).then((r) => {
          delOut = r;
        });
        await waitForBlocked(holderPid);
        await waitPast(expTs);
      });
      await delPromise;
      expect(delOut).toBeDefined();
      expect('denied' in (delOut as object)).toBe(true);
      const noteFileAfterDel = await withTenantTransaction(dbHandle.db, ntCtx.tenantId, (tx) =>
        tx
          .selectFrom('files')
          .select('deleted_at')
          .where('tenant_id', '=', ntCtx.tenantId)
          .where('id', '=', noteFileId)
          .executeTakeFirstOrThrow()
      );
      expect(noteFileAfterDel.deleted_at).toBeNull();

      // 1. R12-P1-01 (b): Timeline submit, edit, delete waiting on timeline_scopes FOR UPDATE
      const tlCtx = await seedTenantWithUsers();
      const tlMemberUser = {
        id: tlCtx.memberId,
        tenantId: tlCtx.tenantId,
        email: `member-${tlCtx.tenantId.slice(0, 8)}@example.test`,
        role: 'member' as const,
        userType: 'member' as const,
        status: 'active' as const,
      };
      const tlPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tlCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: tlPermId,
            tenant_id: tlCtx.tenantId,
            target_type: 'file',
            target_id: tlCtx.fileId,
            grantee_type: 'user',
            grantee_id: tlCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: tlCtx.ownerId,
          })
          .execute()
      );
      const seededComment = await withTenantTransaction(dbHandle.db, tlCtx.tenantId, (tx) =>
        submitTimelineComment(tx, tlMemberUser, {
          itemType: 'file',
          itemId: tlCtx.fileId,
          submissionId: `tl-seed-${crypto.randomUUID()}`,
          audience: 'participants',
          bodyText: 'initial comment',
        })
      );
      if (seededComment.status !== 'committed') {
        throw new Error('expected committed seed timeline comment');
      }
      const tlEntryId = seededComment.receipt.entryId;

      async function expectRejectedAcrossScopeLock(run: (innerTx: Parameters<Parameters<typeof withTenantTransaction>[2]>[0]) => Promise<unknown>) {
        let caughtErr: unknown;
        let p: Promise<void> | undefined;
        await withTenantTransaction(dbHandle.db, tlCtx.tenantId, async (tx) => {
          const holderPid = (
            await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
          ).rows[0]!.pid;
          await tx
            .selectFrom('timeline_scopes')
            .select('item_id')
            .where('tenant_id', '=', tlCtx.tenantId)
            .where('item_type', '=', 'file')
            .where('item_id', '=', tlCtx.fileId)
            .forUpdate()
            .executeTakeFirstOrThrow();
          const expSet = await sql<{ exp_ts: Date }>`
            UPDATE permissions
               SET expires_at = clock_timestamp() + interval '500 milliseconds'
             WHERE tenant_id = ${tlCtx.tenantId}
               AND id = ${tlPermId}
            RETURNING expires_at AS exp_ts
          `.execute(tx);
          const expTs = new Date(expSet.rows[0]!.exp_ts);
          p = withTenantTransaction(dbHandle.db, tlCtx.tenantId, run).then(
            () => undefined,
            (err) => {
              caughtErr = err;
            }
          );
          await waitForBlocked(holderPid);
          await waitPast(expTs);
        });
        await p;
        expect(caughtErr).toBeDefined();
        expect([403, 404]).toContain((caughtErr as { status?: number }).status);
      }

      await expectRejectedAcrossScopeLock((innerTx) =>
        submitTimelineComment(innerTx, tlMemberUser, {
          itemType: 'file',
          itemId: tlCtx.fileId,
          submissionId: `tl-exp-${crypto.randomUUID()}`,
          audience: 'participants',
          bodyText: 'should not commit',
        })
      );
      await expectRejectedAcrossScopeLock((innerTx) =>
        editTimelineComment(innerTx, tlMemberUser, {
          entryId: tlEntryId,
          bodyText: 'should not edit',
          expectedVersion: 1,
        })
      );
      await expectRejectedAcrossScopeLock((innerTx) =>
        deleteTimelineComment(innerTx, tlMemberUser, {
          entryId: tlEntryId,
          expectedVersion: 1,
        })
      );
      const tlAfter = await withTenantTransaction(dbHandle.db, tlCtx.tenantId, (tx) =>
        tx
          .selectFrom('timeline_entries')
          .select(['body_text', 'content_state', 'projection_version'])
          .where('tenant_id', '=', tlCtx.tenantId)
          .where('id', '=', tlEntryId)
          .executeTakeFirstOrThrow()
      );
      expect(tlAfter).toEqual({
        body_text: 'initial comment',
        content_state: 'visible',
        projection_version: 1,
      });

      // 2. R12-P2-02: OLTP folder create/move idempotency replay rejects after permission expiry
      const rpCtx = await seedTenantWithUsers();
      const rpDst = await withTenantTransaction(dbHandle.db, rpCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: rpCtx.tenantId,
          actorId: rpCtx.ownerId,
          actorEmail: rpCtx.ownerUser.email,
          name: 'ReplayDestR12',
          parentId: null,
          classification: 'internal',
        })
      );
      const rpPerm1 = crypto.randomUUID();
      const rpPerm2 = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, rpCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values([
            {
              id: rpPerm1,
              tenant_id: rpCtx.tenantId,
              target_type: 'folder',
              target_id: rpCtx.folderId,
              grantee_type: 'user',
              grantee_id: rpCtx.memberId,
              role: 'editor',
              version: '1',
              expires_at: new Date(Date.now() + 60_000),
              granted_by: rpCtx.ownerId,
            },
            {
              id: rpPerm2,
              tenant_id: rpCtx.tenantId,
              target_type: 'folder',
              target_id: rpDst.folderId,
              grantee_type: 'user',
              grantee_id: rpCtx.memberId,
              role: 'editor',
              version: '1',
              expires_at: new Date(Date.now() + 60_000),
              granted_by: rpCtx.ownerId,
            },
          ])
          .execute()
      );
      const createKey = `r12-mkdir-${crypto.randomUUID()}`;
      const createBody = { parentId: rpCtx.folderId, name: 'ReplayChildR12', classification: 'internal' };
      const firstCreate = await rpCtx.testAuthFetch(rpCtx.memberId, '/v1/oltp/folders', {
        method: 'POST',
        headers: { 'Idempotency-Key': createKey },
        body: createBody,
      });
      expect(firstCreate.status).toBe(201);
      const createdJson = (await firstCreate.json()) as { folderId: string };

      const moveKey = `r12-mv-${crypto.randomUUID()}`;
      const moveBody = { targetParentId: rpDst.folderId, expectedVersion: 1 };
      const firstMove = await rpCtx.testAuthFetch(
        rpCtx.memberId,
        `/v1/oltp/folders/${createdJson.folderId}/move`,
        {
          method: 'POST',
          headers: { 'Idempotency-Key': moveKey },
          body: moveBody,
        }
      );
      expect(firstMove.status).toBe(200);

      // Expire both permissions -> retries MUST return 403 without folder metadata + blocked audits
      await withTenantTransaction(dbHandle.db, rpCtx.tenantId, (tx) =>
        sql`
          UPDATE permissions
             SET expires_at = clock_timestamp() - interval '10 seconds'
           WHERE tenant_id = ${rpCtx.tenantId}
             AND id IN (${rpPerm1}, ${rpPerm2})
        `.execute(tx)
      );
      const replayCreateDenied = await rpCtx.testAuthFetch(rpCtx.memberId, '/v1/oltp/folders', {
        method: 'POST',
        headers: { 'Idempotency-Key': createKey },
        body: createBody,
      });
      expect(replayCreateDenied.status).toBe(403);
      expect(await replayCreateDenied.json()).not.toHaveProperty('folderId');

      const replayMoveDenied = await rpCtx.testAuthFetch(
        rpCtx.memberId,
        `/v1/oltp/folders/${createdJson.folderId}/move`,
        {
          method: 'POST',
          headers: { 'Idempotency-Key': moveKey },
          body: moveBody,
        }
      );
      expect(replayMoveDenied.status).toBe(403);
      expect(await replayMoveDenied.json()).not.toHaveProperty('folderId');

      const replayAudits = await withTenantTransaction(dbHandle.db, rpCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'status'])
          .where('tenant_id', '=', rpCtx.tenantId)
          .where('action', 'in', ['folder.create.denied', 'folder.move.denied'])
          .where('status', '=', 'blocked')
          .execute()
      );
      expect(replayAudits.map((a) => a.action).sort()).toEqual([
        'folder.create.denied',
        'folder.move.denied',
      ]);

      // 3. R12-P2-03: Bulk policy backfill deleted-ancestor owner continuity matches individual revocation
      const bfCtx = await seedTenantWithUsers();
      const bfGroupId = crypto.randomUUID();
      const bfChild = await withTenantTransaction(dbHandle.db, bfCtx.tenantId, (tx) =>
        createFolder(tx, {
          tenantId: bfCtx.tenantId,
          actorId: bfCtx.ownerId,
          actorEmail: bfCtx.ownerUser.email,
          name: 'NestedBackfillR12',
          parentId: bfCtx.folderId,
          classification: 'internal',
        })
      );
      const bfFileId = crypto.randomUUID();
      const bfChildOwnerPermId = crypto.randomUUID();
      const bfFileOwnerPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, bfCtx.tenantId, async (tx) => {
        // Start in 'disabled' mode so non-expiring external owner grants can be seeded cleanly
        await tx
          .updateTable('tenant_policies')
          .set({ external_share_expiry_mode: 'disabled', external_share_max_expiry_days: null })
          .where('tenant_id', '=', bfCtx.tenantId)
          .execute();
        await tx
          .insertInto('groups')
          .values({ id: bfGroupId, tenant_id: bfCtx.tenantId, name: 'ext-owner-group-r12' })
          .execute();
        await tx
          .insertInto('group_members')
          .values({ tenant_id: bfCtx.tenantId, group_id: bfGroupId, user_id: bfCtx.guestId })
          .execute();
        await tx
          .insertInto('files')
          .values({
            id: bfFileId,
            tenant_id: bfCtx.tenantId,
            folder_id: bfChild.folderId,
            name: 'bf-file.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '10',
            classification: 'internal',
            upload_state: 'active',
            version: '1',
            created_by: bfCtx.ownerId,
            updated_by: bfCtx.ownerId,
          })
          .execute();
        await tx
          .insertInto('permissions')
          .values([
            {
              id: bfChildOwnerPermId,
              tenant_id: bfCtx.tenantId,
              target_type: 'folder',
              target_id: bfChild.folderId,
              grantee_type: 'group',
              grantee_id: bfGroupId,
              role: 'owner',
              version: '1',
              expires_at: null,
              granted_by: bfCtx.ownerId,
            },
            {
              id: bfFileOwnerPermId,
              tenant_id: bfCtx.tenantId,
              target_type: 'file',
              target_id: bfFileId,
              grantee_type: 'group',
              grantee_id: bfGroupId,
              role: 'owner',
              version: '1',
              expires_at: null,
              granted_by: bfCtx.ownerId,
            },
          ])
          .execute();
        // Trash the root folder (which holds the permanent internal owner permission)
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', bfCtx.tenantId)
          .where('id', '=', bfCtx.folderId)
          .execute();
      });
      const bfPolicyBefore = await getExternalShareExpiryPolicy(dbHandle.db, {
        user: bfCtx.sysAdminUser,
      });
      const bfPreview = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: bfCtx.sysAdminUser,
        mode: 'required',
        maxDays: 30,
      });
      expect(bfPreview.totalAffectedCount).toBe(2);
      const backfillTargetTs = new Date(Date.now() + 7 * DAY_MS);
      const bfApplied = await updateExternalShareExpiryPolicy(dbHandle.db, {
        user: bfCtx.sysAdminUser,
        expectedVersion: bfPolicyBefore.version,
        expectedImpactDigest: bfPreview.impactDigest,
        mode: 'required',
        maxDays: 30,
        backfillExpiresAt: backfillTargetTs,
      });
      expect(bfApplied.mode).toBe('required');
      expect(bfApplied.updatedPermissionRows).toBe(2);
      const bfAfterRows = await withTenantTransaction(dbHandle.db, bfCtx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select(['id', 'expires_at'])
          .where('tenant_id', '=', bfCtx.tenantId)
          .where('id', 'in', [bfChildOwnerPermId, bfFileOwnerPermId])
          .execute()
      );
      expect(bfAfterRows).toHaveLength(2);
      expect(bfAfterRows.map((r) => r.id).sort()).toEqual(
        [bfChildOwnerPermId, bfFileOwnerPermId].sort()
      );
      for (const r of bfAfterRows) {
        expect(r.expires_at).not.toBeNull();
        expect(new Date(r.expires_at!).getTime()).toBe(backfillTargetTs.getTime());
      }

      // Negative control: trashed folder whose ONLY permanent owner is the external group -> 409 LAST_OWNER_LOCKOUT
      const bfNegCtx = await seedTenantWithUsers();
      const bfNegGroupId = crypto.randomUUID();
      const bfNegFolderId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, bfNegCtx.tenantId, async (tx) => {
        await tx
          .updateTable('tenant_policies')
          .set({ external_share_expiry_mode: 'disabled', external_share_max_expiry_days: null })
          .where('tenant_id', '=', bfNegCtx.tenantId)
          .execute();
        await tx
          .insertInto('groups')
          .values({ id: bfNegGroupId, tenant_id: bfNegCtx.tenantId, name: 'ext-sole-owner-r12' })
          .execute();
        await tx
          .insertInto('group_members')
          .values({ tenant_id: bfNegCtx.tenantId, group_id: bfNegGroupId, user_id: bfNegCtx.guestId })
          .execute();
        await tx
          .insertInto('folders')
          .values({
            id: bfNegFolderId,
            tenant_id: bfNegCtx.tenantId,
            parent_id: null,
            name: 'SoleExtOwnerTrashed',
            depth: 0,
            classification: 'internal',
            version: '1',
            deleted_at: new Date(),
            created_by: bfNegCtx.ownerId,
          })
          .execute();
        await tx
          .insertInto('folder_closures')
          .values({
            tenant_id: bfNegCtx.tenantId,
            ancestor_id: bfNegFolderId,
            descendant_id: bfNegFolderId,
            depth: 0,
          })
          .execute();
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: bfNegCtx.tenantId,
            target_type: 'folder',
            target_id: bfNegFolderId,
            grantee_type: 'group',
            grantee_id: bfNegGroupId,
            role: 'owner',
            version: '1',
            expires_at: null,
            granted_by: bfNegCtx.ownerId,
          })
          .execute();
      });
      const bfNegBefore = await getExternalShareExpiryPolicy(dbHandle.db, {
        user: bfNegCtx.sysAdminUser,
      });
      const bfNegPreview = await previewExternalShareExpiryPolicyChange(dbHandle.db, {
        user: bfNegCtx.sysAdminUser,
        mode: 'required',
        maxDays: 30,
      });
      await expect(
        updateExternalShareExpiryPolicy(dbHandle.db, {
          user: bfNegCtx.sysAdminUser,
          expectedVersion: bfNegBefore.version,
          expectedImpactDigest: bfNegPreview.impactDigest,
          mode: 'required',
          maxDays: 30,
          backfillExpiresAt: new Date(Date.now() + 7 * DAY_MS),
        })
      ).rejects.toMatchObject({ code: 'LAST_OWNER_LOCKOUT', status: 409 });
    });

    it('Round 13 regressions: createFilesNote and registerNoteAttachment FK lock waits enforce expiry, and softDeleteFilesNote uses DB clock for reactivation detection under +1h skew', async () => {
      async function waitForBlocked(holderPid: number) {
        let blocked = false;
        for (let i = 0; i < 80; i++) {
          const r = await adminPool.query<{ pid: number }>(
            'SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))',
            [holderPid]
          );
          if (r.rows.length > 0) {
            blocked = true;
            break;
          }
          await new Promise((res) => setTimeout(res, 25));
        }
        expect(blocked).toBe(true);
      }

      async function waitPast(expTs: Date) {
        for (let i = 0; i < 80; i++) {
          const r = await adminPool.query<{ ts: Date }>('SELECT clock_timestamp() AS ts');
          if (new Date(r.rows[0]!.ts).getTime() > expTs.getTime()) {
            return;
          }
          await new Promise((res) => setTimeout(res, 25));
        }
        throw new Error('Timed out waiting for PG clock_timestamp to pass expiry');
      }

      async function withSkewedClock<T>(offsetMs: number, fn: () => Promise<T>): Promise<T> {
        const RealDate = globalThis.Date;
        const SkewedDate = class extends RealDate {
          constructor(...args: unknown[]) {
            if (args.length === 0) {
              super(RealDate.now() + offsetMs);
            } else {
              // @ts-expect-error forwarding native Date constructor overloads
              super(...args);
            }
          }
          static override now(): number {
            return RealDate.now() + offsetMs;
          }
        } as DateConstructor;
        globalThis.Date = SkewedDate;
        try {
          return await fn();
        } finally {
          globalThis.Date = RealDate;
        }
      }

      // 1. R13-P1-01 (a): createFilesNote waiting on parent folders FOR UPDATE across expiry
      const cnCtx = await seedTenantWithUsers();
      const cnMemberUser = {
        id: cnCtx.memberId,
        tenantId: cnCtx.tenantId,
        email: `member-${cnCtx.tenantId.slice(0, 8)}@example.test`,
        status: 'active' as const,
      };
      const cnPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, cnCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: cnPermId,
            tenant_id: cnCtx.tenantId,
            target_type: 'folder',
            target_id: cnCtx.folderId,
            grantee_type: 'user',
            grantee_id: cnCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: cnCtx.ownerId,
          })
          .execute()
      );
      let cnOut: Awaited<ReturnType<typeof createFilesNote>> | undefined;
      let cnPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, cnCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('folders')
          .select('id')
          .where('tenant_id', '=', cnCtx.tenantId)
          .where('id', '=', cnCtx.folderId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        const expSetPromise = async () =>
          sql<{ blocked_ts: Date; exp_ts: Date }>`
            UPDATE permissions
               SET expires_at = clock_timestamp() + interval '300 milliseconds'
             WHERE tenant_id = ${cnCtx.tenantId}
               AND id = ${cnPermId}
            RETURNING clock_timestamp() AS blocked_ts, expires_at AS exp_ts
          `.execute(tx);
        cnPromise = withTenantTransaction(dbHandle.db, cnCtx.tenantId, (innerTx) =>
          createFilesNote(innerTx, cnMemberUser, {
            folderId: cnCtx.folderId,
            name: 'DelayedCreate.nobita.json',
          })
        ).then((r) => {
          cnOut = r;
        });
        await waitForBlocked(holderPid);
        const expSet = await expSetPromise();
        const blockedTs = new Date(expSet.rows[0]!.blocked_ts);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(blockedTs.getTime()).toBeLessThan(expTs.getTime());
        await waitPast(expTs);
      });
      await cnPromise;
      expect(cnOut).toBeDefined();
      expect('denied' in (cnOut as object)).toBe(true);
      const cnNotesCount = await withTenantTransaction(dbHandle.db, cnCtx.tenantId, (tx) =>
        tx
          .selectFrom('note_documents')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', cnCtx.tenantId)
          .executeTakeFirstOrThrow()
      );
      expect(cnNotesCount.cnt).toBe('0');

      // 2. R13-P1-01 (b): POST /v1/oltp/notes/:fileId/attachments waiting on files FOR UPDATE across expiry
      const attCtx = await seedTenantWithUsers();
      const putKeys: string[] = [];
      const attApp = createOltpApp({
        db: dbHandle.db,
        allowTestHeaderAuth: true,
        noteAttachmentStore: {
          async putObject(key: string) {
            putKeys.push(key);
          },
          async getObject() {
            return null;
          },
          async deleteObject() {
            return undefined;
          },
        },
        dataPlane: {
          gatewayBaseUrl: 'http://127.0.0.1:18080',
          ticketSecret: TICKET_SECRET,
          internalToken: crypto.randomBytes(24).toString('hex'),
        },
      });
      const attNote = await withTenantTransaction(dbHandle.db, attCtx.tenantId, (tx) =>
        createFilesNote(tx, attCtx.ownerUser, {
          folderId: attCtx.folderId,
          name: 'DelayedAtt.nobita.json',
        })
      );
      if ('denied' in attNote) {
        throw new Error('expected note for attachment test');
      }
      const attFileId = attNote.file.id;
      const attPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, attCtx.tenantId, (tx) =>
        tx
          .insertInto('permissions')
          .values({
            id: attPermId,
            tenant_id: attCtx.tenantId,
            target_type: 'file',
            target_id: attFileId,
            grantee_type: 'user',
            grantee_id: attCtx.memberId,
            role: 'editor',
            version: '1',
            expires_at: new Date(Date.now() + 60_000),
            granted_by: attCtx.ownerId,
          })
          .execute()
      );
      const minimalPng = Buffer.from(
        'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
        'base64'
      );
      let attRes: Response | undefined;
      let attPromise: Promise<void> | undefined;
      await withTenantTransaction(dbHandle.db, attCtx.tenantId, async (tx) => {
        const holderPid = (
          await sql<{ pid: number }>`SELECT pg_backend_pid()::int AS pid`.execute(tx)
        ).rows[0]!.pid;
        await tx
          .selectFrom('files')
          .select('id')
          .where('tenant_id', '=', attCtx.tenantId)
          .where('id', '=', attFileId)
          .forUpdate()
          .executeTakeFirstOrThrow();
        attPromise = Promise.resolve(
          attApp.fetch(
            new Request(`http://127.0.0.1/v1/oltp/notes/${attFileId}/attachments`, {
              method: 'POST',
              headers: {
                'X-Oltp-Tenant-Id': attCtx.tenantId,
                'X-Oltp-User-Id': attCtx.memberId,
                'Content-Type': 'image/png',
                'X-File-Name': 'delayed.png',
                'Idempotency-Key': `att-${crypto.randomUUID()}`,
              },
              body: minimalPng,
            })
          )
        ).then((r) => {
          attRes = r;
        });
        await waitForBlocked(holderPid);
        const expSet = await sql<{ blocked_ts: Date; exp_ts: Date }>`
          UPDATE permissions
             SET expires_at = clock_timestamp() + interval '300 milliseconds'
           WHERE tenant_id = ${attCtx.tenantId}
             AND id = ${attPermId}
          RETURNING clock_timestamp() AS blocked_ts, expires_at AS exp_ts
        `.execute(tx);
        const blockedTs = new Date(expSet.rows[0]!.blocked_ts);
        const expTs = new Date(expSet.rows[0]!.exp_ts);
        expect(blockedTs.getTime()).toBeLessThan(expTs.getTime());
        await waitPast(expTs);
      });
      await attPromise;
      expect(attRes?.status).toBe(403);
      expect(putKeys).toHaveLength(0);
      const attRowsCount = await withTenantTransaction(dbHandle.db, attCtx.tenantId, (tx) =>
        tx
          .selectFrom('note_attachments')
          .select(sql<string>`count(*)::text`.as('cnt'))
          .where('tenant_id', '=', attCtx.tenantId)
          .where('file_id', '=', attFileId)
          .executeTakeFirstOrThrow()
      );
      expect(attRowsCount.cnt).toBe('0');

      // 3. R13-P2-01: softDeleteFilesNote under +1h app clock skew uses DB clock, so subsequent
      //    renewal of an expired inherited permission is detected as expandsSharingScope: true.
      const sdCtx = await seedTenantWithUsers();
      const sdNote = await withTenantTransaction(dbHandle.db, sdCtx.tenantId, async (tx) => {
        await sql`
          UPDATE permissions
             SET created_at = clock_timestamp() - interval '2 hours',
                 updated_at = clock_timestamp() - interval '2 hours'
           WHERE tenant_id = ${sdCtx.tenantId}
        `.execute(tx);
        const created = await createFilesNote(tx, sdCtx.ownerUser, {
          folderId: sdCtx.folderId,
          name: 'SkewedDelete.nobita.json',
        });
        if ('denied' in created) {
          throw new Error('expected created note for R13 skew test');
        }
        return created;
      });
      const sdPermId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, sdCtx.tenantId, async (tx) => {
        await sql`
          INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, version, expires_at, granted_by, created_at, updated_at)
          VALUES (${sdPermId}, ${sdCtx.tenantId}, 'folder', ${sdCtx.folderId}, 'user', ${sdCtx.memberId}, 'viewer', 1, clock_timestamp() - interval '10 minutes', ${sdCtx.ownerId}, clock_timestamp() - interval '1 hour', clock_timestamp() - interval '10 minutes')
        `.execute(tx);
      });
      await withSkewedClock(60 * 60 * 1000, async () => {
        const deleted = await withTenantTransaction(dbHandle.db, sdCtx.tenantId, (tx) =>
          softDeleteFilesNote(tx, sdCtx.ownerUser, {
            fileId: sdNote.file.id,
            expectedVersion: 1,
          })
        );
        expect('ok' in deleted && deleted.ok).toBe(true);
      });
      const renewRes = await sdCtx.webFetch(sdCtx.ownerId, `/api/permissions/${sdPermId}`, {
        method: 'PATCH',
        body: {
          expiresAt: new Date(Date.now() + 2 * DAY_MS).toISOString(),
          expectedVersion: 1,
        },
      });
      expect(renewRes.status).toBe(200);
      const sdPreview = await previewTrashRestore(dbHandle.db, sdCtx.ownerUser, {
        targetType: 'file',
        targetId: sdNote.file.id,
      });
      expect(sdPreview.expandsSharingScope).toBe(true);
      const sdRestore = await restoreFromTrash(dbHandle.db, sdCtx.ownerUser, {
        targetType: 'file',
        targetId: sdNote.file.id,
        actorIp: '127.0.0.1',
      });
      expect(sdRestore.expandsSharingScope).toBe(true);
      const sdAudit = await withTenantTransaction(dbHandle.db, sdCtx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['metadata_json'])
          .where('tenant_id', '=', sdCtx.tenantId)
          .where('action', '=', 'trash.restore')
          .where('target_id', '=', sdNote.file.id)
          .orderBy('created_at', 'desc')
          .executeTakeFirst()
      );
      expect(sdAudit).toBeDefined();
      expect(
        (sdAudit?.metadata_json as { expandsSharingScope?: boolean } | undefined)
          ?.expandsSharingScope
      ).toBe(true);
    });

    it('Issue #46 PR 2/2: GET /api/admin/external-share-grants lists active finite & non-expiring external_partner grants with pagination, RBAC, finalCheck, and revocation removal', async () => {
      const ctx = await seedTenantWithUsers();
      const baseNow = new Date(Date.now());
      const finiteGrantId = crypto.randomUUID();
      const nullGrantId = crypto.randomUUID();
      const expiredGrantId = crypto.randomUUID();
      const revokedGrantId = crypto.randomUUID();
      const internalGrantId = crypto.randomUUID();

      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .insertInto('file_share_grants')
          .values([
            {
              id: nullGrantId,
              tenant_id: ctx.tenantId,
              file_id: ctx.fileId,
              scope: 'external_partner',
              granted_by: ctx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: null,
              revoked_at: null,
              created_at: new Date(baseNow.getTime() - 2_000),
            },
            {
              id: finiteGrantId,
              tenant_id: ctx.tenantId,
              file_id: ctx.fileId,
              scope: 'external_partner',
              granted_by: ctx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(baseNow.getTime() + 2 * DAY_MS),
              revoked_at: null,
              created_at: new Date(baseNow.getTime() - 1_000),
            },
            {
              id: expiredGrantId,
              tenant_id: ctx.tenantId,
              file_id: ctx.fileId,
              scope: 'external_partner',
              granted_by: ctx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(baseNow.getTime() - 60_000),
              revoked_at: null,
              created_at: new Date(baseNow.getTime() - 3_000),
            },
            {
              id: revokedGrantId,
              tenant_id: ctx.tenantId,
              file_id: ctx.fileId,
              scope: 'external_partner',
              granted_by: ctx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: new Date(baseNow.getTime() + 2 * DAY_MS),
              revoked_at: new Date(baseNow.getTime() - 30_000),
              created_at: new Date(baseNow.getTime() - 4_000),
            },
            {
              id: internalGrantId,
              tenant_id: ctx.tenantId,
              file_id: ctx.fileId,
              scope: 'internal_link',
              granted_by: ctx.ownerId,
              approved_by: null,
              operation_id: crypto.randomUUID(),
              expires_at: null,
              revoked_at: null,
              created_at: new Date(baseNow.getTime() - 5_000),
            },
          ])
          .execute();
      });

      // sys_admin & sec_admin can list with cursor pagination; finite & non-expiring both included
      const page1Res = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants?limit=1');
      expect(page1Res.status).toBe(200);
      const page1 = (await page1Res.json()) as {
        totalCount: number;
        items: Array<{ id: string; expiresAt: string | null; scope: string; fileId: string }>;
        hasMore: boolean;
        nextCursor: string | null;
      };
      expect(page1.totalCount).toBe(2);
      expect(page1.hasMore).toBe(true);
      expect(page1.nextCursor).toBeTruthy();
      expect(page1.items.map((i) => i.id)).toEqual([finiteGrantId]);
      expect(page1.items[0]?.expiresAt).toBeTruthy();
      expect(page1.items[0]?.scope).toBe('external_partner');

      const page2Res = await ctx.webFetch(
        ctx.sysAdminId,
        `/api/admin/external-share-grants?limit=1&cursor=${encodeURIComponent(page1.nextCursor!)}`
      );
      expect(page2Res.status).toBe(200);
      const page2 = (await page2Res.json()) as typeof page1;
      expect(page2.totalCount).toBe(2);
      expect(page2.hasMore).toBe(false);
      expect(page2.nextCursor).toBeNull();
      expect(page2.items.map((i) => i.id)).toEqual([nullGrantId]);
      expect(page2.items[0]?.expiresAt).toBeNull();

      // P2-07: cursor MUST be bound to actor, tenant, accessEpoch, and TTL
      const crossActorCursorRes = await ctx.webFetch(
        ctx.secAdminId,
        `/api/admin/external-share-grants?limit=1&cursor=${encodeURIComponent(page1.nextCursor!)}`
      );
      expect(crossActorCursorRes.status).toBe(400);

      const currentEpoch = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        resolveAuthzEpoch(tx, ctx.tenantId, ctx.sysAdminId)
      );
      const encodeUnsignedCursor = (overrides: Record<string, unknown>) =>
        Buffer.from(
          JSON.stringify({
            op: 'admin_external_share_grants',
            tenantId: ctx.tenantId,
            actorId: ctx.sysAdminId,
            accessEpoch: currentEpoch,
            order: 'created_at_desc_id_desc',
            createdAt: '2026-01-15T00:00:00.000000Z',
            id: finiteGrantId,
            expiresAtMs: Date.now() + 60_000,
            ...overrides,
          }),
          'utf8'
        ).toString('base64url');
      const encodeForgedCursor = (overrides: Record<string, unknown>) => {
        const payloadB64 = encodeUnsignedCursor(overrides);
        return `${payloadB64}.${signOpaqueCursorPayload(payloadB64)}`;
      };

      // R3-P2-05: unsigned cursor, tampered signature, and modified payload with original signature MUST return 400
      expect(
        (
          await ctx.webFetch(
            ctx.sysAdminId,
            `/api/admin/external-share-grants?limit=1&cursor=${encodeURIComponent(encodeUnsignedCursor({}))}`
          )
        ).status
      ).toBe(400);
      const [validPayloadB64, validSig] = page1.nextCursor!.split('.');
      const flippedSig = `${validSig!.startsWith('0') ? '1' : '0'}${validSig!.slice(1)}`;
      expect(
        (
          await ctx.webFetch(
            ctx.sysAdminId,
            `/api/admin/external-share-grants?limit=1&cursor=${encodeURIComponent(`${validPayloadB64}.${flippedSig}`)}`
          )
        ).status
      ).toBe(400);
      const extendedPayloadB64 = Buffer.from(
        JSON.stringify({
          ...(JSON.parse(
            Buffer.from(validPayloadB64!, 'base64url').toString('utf8')
          ) as Record<string, unknown>),
          expiresAtMs: Date.now() + 999_999_999,
        }),
        'utf8'
      ).toString('base64url');
      expect(
        (
          await ctx.webFetch(
            ctx.sysAdminId,
            `/api/admin/external-share-grants?limit=1&cursor=${encodeURIComponent(`${extendedPayloadB64}.${validSig}`)}`
          )
        ).status
      ).toBe(400);

      expect(
        (
          await ctx.webFetch(
            ctx.sysAdminId,
            `/api/admin/external-share-grants?limit=1&cursor=${encodeURIComponent(encodeForgedCursor({ tenantId: 'other-tenant' }))}`
          )
        ).status
      ).toBe(400);
      expect(
        (
          await ctx.webFetch(
            ctx.sysAdminId,
            `/api/admin/external-share-grants?limit=1&cursor=${encodeURIComponent(encodeForgedCursor({ expiresAtMs: Date.now() - 1000 }))}`
          )
        ).status
      ).toBe(400);

      // P2-09: invalid calendar date cursor and empty limit/cursor rejected with 400 (never 500 or ignored)
      expect(
        (
          await ctx.webFetch(
            ctx.sysAdminId,
            `/api/admin/external-share-grants?limit=1&cursor=${encodeURIComponent(encodeForgedCursor({ createdAt: '2026-02-30T00:00:00.000000Z' }))}`
          )
        ).status
      ).toBe(400);
      expect((await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants?limit=')).status).toBe(400);
      expect((await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants?cursor=')).status).toBe(400);

      // Validation: invalid limit / cursor / unknown query param
      expect((await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants?limit=0')).status).toBe(400);
      expect((await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants?limit=201')).status).toBe(400);
      expect((await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants?limit=abc')).status).toBe(400);
      expect((await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants?cursor=bad!')).status).toBe(400);
      expect((await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants?extra=1')).status).toBe(422);

      // RBAC: member, guest, and API tokens are forbidden
      expect((await ctx.webFetch(ctx.memberId, '/api/admin/external-share-grants')).status).toBe(403);
      expect((await ctx.webFetch(ctx.guestId, '/api/admin/external-share-grants')).status).toBe(403);
      const tokenCreated = await createApiToken(
        dbHandle.db,
        ctx.ownerUser,
        {
          name: 'grant-list-denied',
          purpose: 'issue46-pr2-test',
          scopes: ['files:metadata:read'],
          folderIds: [ctx.folderId],
          includeSubfolders: true,
          expiresInDays: 7,
        },
        {}
      );
      const tokRes = await ctx.app.request('/api/admin/external-share-grants', {
        headers: { Authorization: `Bearer ${tokenCreated.token}` },
      });
      expect(tokRes.status).toBe(403);
      await expect(
        listActiveExternalPartnerShareGrants(dbHandle.db, {
          user: {
            ...ctx.ownerUser,
            apiToken: {
              id: tokenCreated.apiToken.id,
              tokenPrefix: tokenCreated.apiToken.tokenPrefix,
              scopes: ['files:metadata:read'],
              folderIds: [ctx.folderId],
              includeSubfolders: true,
              expiresAt: tokenCreated.apiToken.expiresAt,
            },
          },
        })
      ).rejects.toMatchObject({ code: 'FORBIDDEN', status: 403 });

      // Denial audit recorded for member attempt
      const denialAudit = await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'target_type'])
          .where('tenant_id', '=', ctx.tenantId)
          .where('actor_id', '=', ctx.memberId)
          .where('action', '=', 'governance.read_denied')
          .where('target_type', '=', 'share_grant')
          .orderBy('created_at', 'desc')
          .executeTakeFirst()
      );
      expect(denialAudit).toBeDefined();
      expect(denialAudit?.status).toBe('blocked');

      // Mid-read access epoch change -> 409 STALE_ACCESS_EPOCH
      await expect(
        listActiveExternalPartnerShareGrants(dbHandle.db, {
          user: ctx.sysAdminUser,
          onAfterInventoryRead: async () => {
            await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
              sql`UPDATE tenants SET authz_epoch = authz_epoch + 1 WHERE id = ${ctx.tenantId}`.execute(tx)
            );
          },
        })
      ).rejects.toMatchObject({ code: 'STALE_ACCESS_EPOCH', status: 409 });

      // P2-07: cursor issued before the epoch bump MUST be rejected with 409 STALE_ACCESS_EPOCH
      const staleEpochCursorRes = await ctx.webFetch(
        ctx.sysAdminId,
        `/api/admin/external-share-grants?limit=1&cursor=${encodeURIComponent(page1.nextCursor!)}`
      );
      expect(staleEpochCursorRes.status).toBe(409);
      expect(((await staleEpochCursorRes.json()) as { code: string }).code).toBe(
        'STALE_ACCESS_EPOCH'
      );

      // Mid-read demotion -> 403 FORBIDDEN
      await expect(
        listActiveExternalPartnerShareGrants(dbHandle.db, {
          user: ctx.secAdminUser,
          onAfterInventoryRead: async () => {
            await withTenantTransaction(dbHandle.db, ctx.tenantId, (tx) =>
              tx
                .updateTable('users')
                .set({ role: 'member' })
                .where('tenant_id', '=', ctx.tenantId)
                .where('id', '=', ctx.secAdminId)
                .execute()
            );
          },
        })
      ).rejects.toMatchObject({ code: 'FORBIDDEN', status: 403 });

      // Early revocation of finite-expiry grant removes it from list immediately
      const revokeRes = await ctx.webFetch(
        ctx.sysAdminId,
        `/api/share-grants/${finiteGrantId}/revoke`,
        { method: 'POST' }
      );
      expect(revokeRes.status).toBe(200);
      const afterRevokeRes = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants');
      expect(afterRevokeRes.status).toBe(200);
      const afterRevoke = (await afterRevokeRes.json()) as typeof page1;
      expect(afterRevoke.totalCount).toBe(1);
      expect(afterRevoke.items.map((i) => i.id)).toEqual([nullGrantId]);

      // P2-08: email-valued display_name (e.g. from OIDC/SCIM) MUST NOT leak raw email in grantedByName
      const emailDisplayUserId = crypto.randomUUID();
      const emailGrantId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, ctx.tenantId, async (tx) => {
        await tx
          .insertInto('users')
          .values({
            id: emailDisplayUserId,
            tenant_id: ctx.tenantId,
            email: `oidc-raw@${ctx.tenantId}.test`,
            display_name: `oidc-raw@${ctx.tenantId}.test`,
            role: 'member',
            user_type: 'member',
            status: 'active',
          })
          .execute();
        await tx
          .insertInto('file_share_grants')
          .values({
            id: emailGrantId,
            tenant_id: ctx.tenantId,
            file_id: ctx.fileId,
            scope: 'external_partner',
            granted_by: emailDisplayUserId,
            approved_by: null,
            operation_id: crypto.randomUUID(),
            expires_at: new Date(Date.now() + DAY_MS),
            revoked_at: null,
          })
          .execute();
      });
      const emailCheckRes = await ctx.webFetch(ctx.sysAdminId, '/api/admin/external-share-grants');
      expect(emailCheckRes.status).toBe(200);
      const emailCheck = (await emailCheckRes.json()) as {
        items: Array<{ id: string; grantedByName: string }>;
      };
      const emailItem = emailCheck.items.find((i) => i.id === emailGrantId);
      expect(emailItem).toBeDefined();
      expect(emailItem!.grantedByName).not.toContain('@');
      expect(emailItem!.grantedByName).toBe(`メンバー (${emailDisplayUserId.slice(0, 8)})`);
    });
  }
);
