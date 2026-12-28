import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import {
  computeKeysetPrincipalHash,
  decodeKeysetCursor,
  encodeKeysetCursor,
  listAndSearchAuthorizedFiles,
  StaleCursorError,
  type OltpAuthUser,
} from '../../src/repositories/authorization-repository.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import { createFsSyncObjectStore, type SyncObjectStore } from '../../src/repositories/sync-object-store.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_req_contracts';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const APP_ORIGIN = 'http://127.0.0.1:3000';

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function testHeaders(tenantId: string, userId: string) {
  return {
    'Content-Type': 'application/json',
    'X-Oltp-Tenant-Id': tenantId,
    'X-Oltp-User-Id': userId,
  };
}

describe.skipIf(!ADMIN_URL)(
  'Issue #49 (C-05d): strict request fields, query params, and mixed field-write refusal audit',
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
      appDbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD), {
        max: 5,
      });
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-req-contracts-'));
      objectStore = createFsSyncObjectStore(tmpDir);
    });

    afterAll(async () => {
      await appDbHandle?.close();
      await adminPool?.end();
      if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it('rejects unknown body fields and query params with zero state/version/audit change and no leaked values', async () => {
      const tenantId = `tenant-c05d-${crypto.randomUUID().slice(0, 8)}`;
      const sysAdminId = `u-sys-${crypto.randomUUID().slice(0, 8)}`;
      const secAdminId = `u-sec-${crypto.randomUUID().slice(0, 8)}`;
      const viewerUploaderId = `u-vu-${crypto.randomUUID().slice(0, 8)}`;
      const memberId = `u-mem-${crypto.randomUUID().slice(0, 8)}`;
      const dlpRuleId = crypto.randomUUID();
      const secretVal = `SECRET_VAL_${crypto.randomUUID()}`;

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'C-05d Tenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('tenant_policies')
          .values({
            tenant_id: tenantId,
            advanced_roles_enabled: false,
            enforce_company_only_links: false,
            require_watermark_confidential: true,
            max_link_expiration_days: 30,
            trash_retention_days: 30,
          })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: sysAdminId,
              tenant_id: tenantId,
              email: 'sys@example.test',
              display_name: 'Sys Admin',
              role: 'sys_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: secAdminId,
              tenant_id: tenantId,
              email: 'sec@example.test',
              display_name: 'Sec Admin',
              role: 'sec_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: viewerUploaderId,
              tenant_id: tenantId,
              email: 'vu@example.test',
              display_name: 'Viewer Uploader',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: memberId,
              tenant_id: tenantId,
              email: 'member@example.test',
              display_name: 'Member',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
          ])
          .execute();
        await tx
          .insertInto('dlp_rules')
          .values({
            id: dlpRuleId,
            tenant_id: tenantId,
            name: 'Original Rule',
            pattern: 'secret_[0-9]+',
            action: 'alert',
            severity: 'medium',
            enabled: true,
            system_managed: false,
            owner_id: secAdminId,
            diagnostic_hint: 'match-hint',
          })
          .execute();
      });

      const app = createOltpApp({
        db: appDbHandle.db,
        allowTestHeaderAuth: true,
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        syncObjectStore: objectStore,
        oidc: {
          defaultTenantId: tenantId,
          appOrigin: APP_ORIGIN,
          stateCookieKey: crypto.randomBytes(32).toString('hex'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
      });

      // Obtain real Web session cookies via dev-login (exempt auth endpoint).
      const loginCookie = async (userId: string): Promise<string> => {
        const res = await app.fetch(
          new Request(`${APP_ORIGIN}/auth/dev-login`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Origin: APP_ORIGIN,
            },
            body: JSON.stringify({ userId }),
          })
        );
        expect(res.status).toBe(200);
        const setCookie = res.headers.get('set-cookie');
        expect(setCookie).toBeTruthy();
        return setCookie!.split(';')[0]!;
      };

      const sysCookie = await loginCookie(sysAdminId);
      const vuCookie = await loginCookie(viewerUploaderId);
      const memberCookie = await loginCookie(memberId);

      const webHeaders = (cookie: string) => ({
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        Cookie: cookie,
      });

      // Create a root folder + file fixture.
      const createdFolder = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        createFolder(tx, {
          tenantId,
          actorId: sysAdminId,
          actorEmail: 'sys@example.test',
          name: 'Contracts',
          parentId: null,
          classification: 'internal',
        })
      );
      const folderId = createdFolder.folderId;
      const fileId = crypto.randomUUID();
      const memberFileId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: folderId,
              grantee_type: 'user',
              grantee_id: viewerUploaderId,
              role: 'viewer_uploader',
              granted_by: sysAdminId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: folderId,
              grantee_type: 'user',
              grantee_id: memberId,
              role: 'editor',
              granted_by: sysAdminId,
            },
          ])
          .execute();
        await tx
          .insertInto('files')
          .values([
            {
              id: fileId,
              tenant_id: tenantId,
              folder_id: folderId,
              name: 'policy.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '10',
              classification: 'internal',
              upload_state: 'active',
              created_by: sysAdminId,
              updated_by: sysAdminId,
            },
            {
              id: memberFileId,
              tenant_id: tenantId,
              folder_id: folderId,
              name: 'member-tagged.txt',
              extension: 'txt',
              mime_type: 'text/plain',
              size_bytes: '20',
              classification: 'internal',
              upload_state: 'active',
              created_by: memberId,
              updated_by: memberId,
            },
          ])
          .execute();
        await tx
          .insertInto('file_tags')
          .values({
            tenant_id: tenantId,
            file_id: memberFileId,
            tag: 'Quarterly',
            applied_by: memberId,
          })
          .execute();
      });

      const auditBefore = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('status', '=', 'allowed').execute()
      );

      // 1. Unknown body fields on /api/* and /v1/oltp/* reject entire request, no DB/version/audit change, no value echo.
      const unknownBodyCases: Array<{ req: Request; expectedStatus: number; expectedField: string }> = [
        {
          req: new Request(`${APP_ORIGIN}/api/files/upload-init`, {
            method: 'POST',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({
              folderId,
              fileName: 'doc.txt',
              sizeBytes: 5,
              bogus: secretVal,
              expectedVersion: 1,
            }),
          }),
          expectedStatus: 422,
          expectedField: 'bogus',
        },
        {
          req: new Request(`${APP_ORIGIN}/api/permissions`, {
            method: 'POST',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({
              targetType: 'folder',
              targetId: folderId,
              granteeType: 'user',
              granteeId: memberId,
              role: 'viewer',
              expiresAt: secretVal,
            }),
          }),
          expectedStatus: 422,
          expectedField: 'expiresAt',
        },
        {
          req: new Request(`${APP_ORIGIN}/api/files/${fileId}`, {
            method: 'PATCH',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({ name: 'hacked.txt', bogus: secretVal }),
          }),
          expectedStatus: 422,
          expectedField: 'bogus',
        },
        {
          req: new Request(`${APP_ORIGIN}/api/folders/${folderId}`, {
            method: 'PATCH',
            headers: webHeaders(sysCookie),
            body: JSON.stringify({ name: 'Hacked', bogus: secretVal }),
          }),
          expectedStatus: 422,
          expectedField: 'bogus',
        },
        {
          req: new Request(`${APP_ORIGIN}/v1/oltp/folders`, {
            method: 'POST',
            headers: testHeaders(tenantId, sysAdminId),
            body: JSON.stringify({ name: 'ShouldNotExist', extra: secretVal }),
          }),
          expectedStatus: 422,
          expectedField: 'extra',
        },
        {
          req: new Request(`${APP_ORIGIN}/v1/oltp/sync/uploads/init`, {
            method: 'POST',
            headers: testHeaders(tenantId, sysAdminId),
            body: JSON.stringify({
              folderId,
              relativePath: 'a.txt',
              expectedSha256: 'a'.repeat(64),
              totalSizeBytes: 1,
              chunkSizeBytes: 1024,
              chunkCount: 1,
              bogus: secretVal,
            }),
          }),
          expectedStatus: 422,
          expectedField: 'bogus',
        },
        {
          req: new Request(`${APP_ORIGIN}/v1/oltp/governance/tenant-policy`, {
            method: 'PATCH',
            headers: testHeaders(tenantId, sysAdminId),
            body: JSON.stringify({ advancedRolesEnabled: true, unknownOpt: secretVal }),
          }),
          expectedStatus: 422,
          expectedField: 'unknownOpt',
        },
        {
          req: new Request(`${APP_ORIGIN}/v1/oltp/governance/dlp-rules/${dlpRuleId}`, {
            method: 'PATCH',
            headers: testHeaders(tenantId, secAdminId),
            body: JSON.stringify({ name: 'Renamed', unknownOpt: secretVal }),
          }),
          expectedStatus: 422,
          expectedField: 'unknownOpt',
        },
      ];

      for (const tc of unknownBodyCases) {
        const res = await app.fetch(tc.req);
        expect(res.status, `status for ${tc.req.url}`).toBe(tc.expectedStatus);
        const text = await res.text();
        expect(text, `field name for ${tc.req.url}`).toContain(tc.expectedField);
        expect(text, `value redaction for ${tc.req.url}`).not.toContain(secretVal);
      }

      // 2. Unknown query params rejected cleanly without leaking values.
      const unknownQueryCases = [
        { url: `${APP_ORIGIN}/api/search?classifiction=${secretVal}`, headers: webHeaders(sysCookie), param: 'classifiction' },
        { url: `${APP_ORIGIN}/v1/oltp/files/search?bogus=${secretVal}`, headers: testHeaders(tenantId, sysAdminId), param: 'bogus' },
        { url: `${APP_ORIGIN}/api/folders/roots?sort=${secretVal}`, headers: webHeaders(sysCookie), param: 'sort' },
        { url: `${APP_ORIGIN}/api/sync/delta?since=${secretVal}`, headers: webHeaders(sysCookie), param: 'since' },
        { url: `${APP_ORIGIN}/v1/oltp/sync/delta?since=${secretVal}`, headers: testHeaders(tenantId, sysAdminId), param: 'since' },
        { url: `${APP_ORIGIN}/api/permissions?target=${secretVal}`, headers: webHeaders(sysCookie), param: 'target' },
      ];
      for (const qc of unknownQueryCases) {
        const res = await app.fetch(new Request(qc.url, { headers: qc.headers }));
        expect(res.status, `query status for ${qc.url}`).toBe(422);
        const text = await res.text();
        expect(text).toContain(qc.param);
        expect(text).not.toContain(secretVal);
      }

      // DELETE /api/files/:fileId with typo query param must NOT delete file.
      const badDelRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${fileId}?expectedVer=${secretVal}`, {
          method: 'DELETE',
          headers: webHeaders(sysCookie),
        })
      );
      expect(badDelRes.status).toBe(422);
      const badDelText = await badDelRes.text();
      expect(badDelText).toContain('expectedVer');
      expect(badDelText).not.toContain(secretVal);

      // Confirm zero data/version/success-audit changes from all unknown-field/param attempts.
      const shouldNotExistFolders = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('folders')
          .select('id')
          .where('name', '=', 'ShouldNotExist')
          .execute()
      );
      expect(shouldNotExistFolders).toHaveLength(0);

      const folderAfterUnknown = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('folders')
          .select(['name', 'classification', 'is_pinned', 'version'])
          .where('id', '=', folderId)
          .executeTakeFirstOrThrow()
      );
      expect(folderAfterUnknown.name).toBe('Contracts');
      expect(folderAfterUnknown.classification).toBe('internal');
      expect(folderAfterUnknown.is_pinned).toBe(false);
      expect(String(folderAfterUnknown.version)).toBe('1');

      const fileAfterUnknown = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('files')
          .select(['name', 'version', 'deleted_at'])
          .where('id', '=', fileId)
          .executeTakeFirstOrThrow()
      );
      expect(fileAfterUnknown.name).toBe('policy.txt');
      expect(String(fileAfterUnknown.version)).toBe('1');
      expect(fileAfterUnknown.deleted_at).toBeNull();

      const sessionsCount = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx.selectFrom('sync_upload_sessions').select('id').execute()
      );
      expect(sessionsCount).toHaveLength(0);

      const permsCount = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select(['id', 'role'])
          .where('grantee_id', '=', memberId)
          .execute()
      );
      // Only the pre-existing fixture `editor` grant exists (rejected `expiresAt` POST added zero rows).
      expect(permsCount).toHaveLength(1);
      expect(permsCount[0]?.role).toBe('editor');

      const auditAfterUnknown = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('status', '=', 'allowed').execute()
      );
      expect(auditAfterUnknown).toHaveLength(auditBefore.length);

      // 3. Unauthorized & mixed field writes reject whole request AND persist `blocked` audit without values.
      const mixedCorrFolder = `corr-folder-${crypto.randomUUID().slice(0, 8)}`;
      const mixedFolderRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/folders/${folderId}`, {
          method: 'PATCH',
          headers: { ...webHeaders(vuCookie), 'X-Request-Id': mixedCorrFolder },
          body: JSON.stringify({ name: 'ShouldNotRename', classification: 'confidential', isPinned: true }),
        })
      );
      expect(mixedFolderRes.status).toBe(403);
      expect(await mixedFolderRes.text()).not.toContain('ShouldNotRename');

      const mixedFileRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${fileId}`, {
          method: 'PATCH',
          headers: { ...webHeaders(vuCookie), 'X-Request-Id': 'corr-file-deny' },
          body: JSON.stringify({ name: 'ShouldNotRenameFile.txt', expectedVersion: 1 }),
        })
      );
      expect(mixedFileRes.status).toBe(403);
      expect(await mixedFileRes.text()).not.toContain('ShouldNotRenameFile.txt');

      const mixedPolicyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/tenant-policy`, {
          method: 'PATCH',
          headers: { ...testHeaders(tenantId, sysAdminId), 'X-Request-Id': 'corr-pol-siem' },
          body: JSON.stringify({
            expectedVersion: 1,
            advancedRolesEnabled: true,
            siemHmacKeyEncrypted: secretVal,
          }),
        })
      );
      expect(mixedPolicyRes.status).toBe(422);
      expect(await mixedPolicyRes.text()).not.toContain(secretVal);

      const mixedTenantIdRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/tenant-policy`, {
          method: 'PATCH',
          headers: { ...testHeaders(tenantId, sysAdminId), 'X-Request-Id': 'corr-pol-tid' },
          body: JSON.stringify({
            expectedVersion: 1,
            advancedRolesEnabled: true,
            tenantId: 'other-tenant',
          }),
        })
      );
      expect(mixedTenantIdRes.status).toBe(422);
      expect(await mixedTenantIdRes.text()).not.toContain('other-tenant');

      const mixedDlpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/dlp-rules/${dlpRuleId}`, {
          method: 'PATCH',
          headers: { ...testHeaders(tenantId, secAdminId), 'X-Request-Id': 'corr-dlp-wh' },
          body: JSON.stringify({ name: 'ShouldNotRename', webhookSecretHash: secretVal }),
        })
      );
      expect(mixedDlpRes.status).toBe(422);
      expect(await mixedDlpRes.text()).not.toContain(secretVal);

      const mixedDlpSystemManagedRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/dlp-rules/${dlpRuleId}`, {
          method: 'PATCH',
          headers: { ...testHeaders(tenantId, secAdminId), 'X-Request-Id': 'corr-dlp-sys' },
          body: JSON.stringify({ name: 'Blocked', systemManaged: true }),
        })
      );
      expect(mixedDlpSystemManagedRes.status).toBe(422);
      expect(await mixedDlpSystemManagedRes.text()).not.toContain('Blocked');

      const sysDlpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/dlp-rules/${dlpRuleId}`, {
          method: 'PATCH',
          headers: { ...testHeaders(tenantId, sysAdminId), 'X-Request-Id': 'corr-dlp-role' },
          body: JSON.stringify({ name: 'BlockedForSysAdmin' }),
        })
      );
      expect(sysDlpRes.status).toBe(403);
      expect(await sysDlpRes.text()).not.toContain('BlockedForSysAdmin');

      const memberFolderAiPolicyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/admin/folder-ai-policies/${folderId}`, {
          method: 'PUT',
          headers: { ...webHeaders(memberCookie), 'X-Request-Id': 'corr-fai-bff' },
          body: JSON.stringify({ aiMode: 'disabled' }),
        })
      );
      expect(memberFolderAiPolicyRes.status).toBe(403);

      const memberFolderAiPolicyOltpRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/folder-ai-policies/${folderId}`, {
          method: 'PUT',
          headers: { ...testHeaders(tenantId, memberId), 'X-Request-Id': 'corr-fai-oltp' },
          body: JSON.stringify({ aiMode: 'disabled' }),
        })
      );
      expect(memberFolderAiPolicyOltpRes.status).toBe(403);

      // P2-02: Input validation failures (INVALID_VALUE / INVALID_INPUT) must NOT be logged as field_write_denied!
      const invalidValuePolicyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/tenant-policy`, {
          method: 'PATCH',
          headers: testHeaders(tenantId, sysAdminId),
          body: JSON.stringify({ advancedRolesEnabled: 'not-a-bool' }),
        })
      );
      expect(invalidValuePolicyRes.status).toBe(422);
      expect(await invalidValuePolicyRes.json()).toMatchObject({ code: 'INVALID_VALUE' });

      const emptyPolicyRes = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/governance/tenant-policy`, {
          method: 'PATCH',
          headers: testHeaders(tenantId, sysAdminId),
          body: JSON.stringify({}),
        })
      );
      expect(emptyPolicyRes.status).toBe(422);
      expect(await emptyPolicyRes.json()).toMatchObject({ code: 'INVALID_INPUT' });

      // Verify state & versions completely unchanged AFTER all refused/mixed writes.
      const folderAfterMixed = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('folders')
          .select(['name', 'classification', 'is_pinned', 'version'])
          .where('id', '=', folderId)
          .executeTakeFirstOrThrow()
      );
      expect(folderAfterMixed.name).toBe('Contracts');
      expect(folderAfterMixed.classification).toBe('internal');
      expect(folderAfterMixed.is_pinned).toBe(false);
      expect(String(folderAfterMixed.version)).toBe('1');

      const fileAfterMixed = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('files')
          .select(['name', 'version', 'deleted_at'])
          .where('id', '=', fileId)
          .executeTakeFirstOrThrow()
      );
      expect(fileAfterMixed.name).toBe('policy.txt');
      expect(String(fileAfterMixed.version)).toBe('1');
      expect(fileAfterMixed.deleted_at).toBeNull();

      const policyRow = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('tenant_policies')
          .select(['advanced_roles_enabled', 'version'])
          .where('tenant_id', '=', tenantId)
          .executeTakeFirstOrThrow()
      );
      expect(policyRow.advanced_roles_enabled).toBe(false);
      expect(String(policyRow.version)).toBe('1');

      const ruleRow = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('dlp_rules')
          .select(['name', 'version'])
          .where('id', '=', dlpRuleId)
          .executeTakeFirstOrThrow()
      );
      expect(ruleRow.name).toBe('Original Rule');
      expect(String(ruleRow.version)).toBe('1');

      const aiPoliciesAfterMixed = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('folder_ai_policies')
          .select('folder_id')
          .where('folder_id', '=', folderId)
          .execute()
      );
      expect(aiPoliciesAfterMixed).toHaveLength(0);

      const auditAfterMixed = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx.selectFrom('audit_logs').select('id').where('status', '=', 'allowed').execute()
      );
      expect(auditAfterMixed).toHaveLength(auditBefore.length);

      const blockedAudits = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['actor_id', 'action', 'target_type', 'target_id', 'status', 'correlation_id', 'metadata_json'])
          .where('status', '=', 'blocked')
          .execute()
      );
      expect(JSON.stringify(blockedAudits)).not.toContain(secretVal);

      const expectedCorrIds = [
        mixedCorrFolder,
        'corr-file-deny',
        'corr-pol-siem',
        'corr-pol-tid',
        'corr-dlp-wh',
        'corr-dlp-sys',
        'corr-dlp-role',
        'corr-fai-bff',
        'corr-fai-oltp',
      ] as const;
      expect(blockedAudits).toHaveLength(expectedCorrIds.length);
      const auditsByCorr = new Map<string, typeof blockedAudits>();
      for (const auditRow of blockedAudits) {
        const key = auditRow.correlation_id ?? '';
        const list = auditsByCorr.get(key) ?? [];
        list.push(auditRow);
        auditsByCorr.set(key, list);
      }
      const getSingleBlockedAudit = (corrId: string) => {
        const rows = auditsByCorr.get(corrId) ?? [];
        expect(rows, `exact blocked audit cardinality for ${corrId}`).toHaveLength(1);
        return rows[0]!;
      };
      expect(getSingleBlockedAudit(mixedCorrFolder)).toMatchObject({
        actor_id: viewerUploaderId,
        action: 'folder.field_write_denied',
        target_type: 'folder',
        target_id: folderId,
        status: 'blocked',
        metadata_json: expect.objectContaining({
          deniedFields: ['name', 'classification', 'isPinned'],
          requestedFields: ['name', 'classification', 'isPinned'],
        }),
      });
      expect(getSingleBlockedAudit('corr-file-deny')).toMatchObject({
        actor_id: viewerUploaderId,
        action: 'file.field_write_denied',
        target_type: 'file',
        target_id: fileId,
        status: 'blocked',
        metadata_json: expect.objectContaining({
          deniedFields: ['name'],
        }),
      });
      expect(getSingleBlockedAudit('corr-pol-siem')).toMatchObject({
        actor_id: sysAdminId,
        action: 'governance.tenant_policy.field_write_denied',
        target_type: 'tenant_policy',
        target_id: tenantId,
        metadata_json: expect.objectContaining({
          deniedFields: ['siemHmacKeyEncrypted'],
          requestedFields: ['advancedRolesEnabled', 'siemHmacKeyEncrypted'],
        }),
      });
      expect(getSingleBlockedAudit('corr-pol-tid')).toMatchObject({
        actor_id: sysAdminId,
        action: 'governance.tenant_policy.field_write_denied',
        metadata_json: expect.objectContaining({
          deniedFields: ['tenantId'],
        }),
      });
      expect(getSingleBlockedAudit('corr-dlp-wh')).toMatchObject({
        actor_id: secAdminId,
        action: 'governance.dlp_rule.field_write_denied',
        target_type: 'dlp_rule',
        target_id: dlpRuleId,
        metadata_json: expect.objectContaining({
          deniedFields: ['webhookSecretHash'],
        }),
      });
      expect(getSingleBlockedAudit('corr-dlp-sys')).toMatchObject({
        actor_id: secAdminId,
        action: 'governance.dlp_rule.field_write_denied',
        metadata_json: expect.objectContaining({
          deniedFields: ['systemManaged'],
        }),
      });
      expect(getSingleBlockedAudit('corr-dlp-role')).toMatchObject({
        actor_id: sysAdminId,
        action: 'governance.dlp_rule.field_write_denied',
        metadata_json: expect.objectContaining({
          deniedFields: ['name'],
        }),
      });
      expect(getSingleBlockedAudit('corr-fai-bff')).toMatchObject({
        actor_id: memberId,
        action: 'folder_ai_policy.field_write_denied',
        target_type: 'folder_ai_policy',
        target_id: folderId,
      });
      expect(getSingleBlockedAudit('corr-fai-oltp')).toMatchObject({
        actor_id: memberId,
        action: 'folder_ai_policy.field_write_denied',
        target_type: 'folder_ai_policy',
        target_id: folderId,
      });
      // Exact count proves INVALID_VALUE and INVALID_INPUT created ZERO field_write_denied rows.
      expect(
        blockedAudits.filter((a) => a.action === 'governance.tenant_policy.field_write_denied')
      ).toHaveLength(2);

      // 4. Valid defined fields, Trash query params, ownerId/tag search filters, and auth /me checks work cleanly.
      const trashRes = await app.fetch(
        new Request(`${APP_ORIGIN}/api/folders/trash?limit=50&sort=deletedAt_desc`, {
          headers: webHeaders(sysCookie),
        })
      );
      expect(trashRes.status).toBe(200);

      const authMeBad = await app.fetch(
        new Request(`${APP_ORIGIN}/api/auth/me?bogus=1`, { headers: webHeaders(sysCookie) })
      );
      expect(authMeBad.status).toBe(422);
      const oltpMeBad = await app.fetch(
        new Request(`${APP_ORIGIN}/v1/oltp/auth/me?bogus=1`, {
          headers: testHeaders(tenantId, sysAdminId),
        })
      );
      expect(oltpMeBad.status).toBe(422);
      expect(
        (await app.fetch(new Request(`${APP_ORIGIN}/api/auth/me`, { headers: webHeaders(sysCookie) }))).status
      ).toBe(200);
      // P3-01: /api/auth/tos is also strictly validated without echoing unknown query values.
      expect(
        (await app.fetch(new Request(`${APP_ORIGIN}/api/auth/tos`, { headers: webHeaders(sysCookie) }))).status
      ).toBe(200);
      const tosBad = await app.fetch(
        new Request(`${APP_ORIGIN}/api/auth/tos?bogus=${secretVal}`, { headers: webHeaders(sysCookie) })
      );
      expect(tosBad.status).toBe(422);
      expect(await tosBad.text()).not.toContain(secretVal);

      const tagSearch = await app.fetch(
        new Request(`${APP_ORIGIN}/api/search?tag=quarterly`, { headers: webHeaders(sysCookie) })
      );
      expect(tagSearch.status).toBe(200);
      const tagJson = (await tagSearch.json()) as { results: Array<{ id: string }>; folders: unknown[] };
      expect(tagJson.results.map((r) => r.id)).toEqual([memberFileId]);
      expect(tagJson.folders).toEqual([]);

      const ownerSearch = await app.fetch(
        new Request(`${APP_ORIGIN}/api/search?ownerId=${encodeURIComponent(memberId)}`, {
          headers: webHeaders(sysCookie),
        })
      );
      expect(ownerSearch.status).toBe(200);
      const ownerJson = (await ownerSearch.json()) as { results: Array<{ id: string }>; folders: unknown[] };
      expect(ownerJson.results.map((r) => r.id)).toEqual([memberFileId]);
      expect(ownerJson.folders).toEqual([]);

      const validSearch = await app.fetch(
        new Request(`${APP_ORIGIN}/api/search?q=policy&classification=internal`, {
          headers: webHeaders(sysCookie),
        })
      );
      expect(validSearch.status).toBe(200);

      const validRename = await app.fetch(
        new Request(`${APP_ORIGIN}/api/files/${fileId}`, {
          method: 'PATCH',
          headers: webHeaders(sysCookie),
          body: JSON.stringify({ name: 'policy-v2.txt', expectedVersion: 1 }),
        })
      );
      expect(validRename.status).toBe(200);

      // P2-01: Legacy pre-deployment cursor compatibility & filtered multi-page pagination.
      const memberFile2Id = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: memberFile2Id,
            tenant_id: tenantId,
            folder_id: folderId,
            name: 'member-tagged-2.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '25',
            classification: 'internal',
            upload_state: 'active',
            created_by: memberId,
            updated_by: memberId,
          })
          .execute();
        await tx
          .insertInto('file_tags')
          .values({
            tenant_id: tenantId,
            file_id: memberFile2Id,
            tag: 'Quarterly',
            applied_by: memberId,
          })
          .execute();
      });

      const sysActor: OltpAuthUser = {
        id: sysAdminId,
        tenantId,
        email: 'sys@example.test',
        role: 'sys_admin',
        userType: 'member',
        status: 'active',
      };

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        const firstUnfiltered = await listAndSearchAuthorizedFiles(tx, sysActor, {
          limit: 1,
          includeTotalCount: false,
        });
        expect(firstUnfiltered.items).toHaveLength(1);
        expect(firstUnfiltered.nextCursor).toBeTruthy();

        // Build a legacy cursor using the exact pre-Issue-#49 scope key (no ownerId / tag fields).
        const legacyScopeKey = JSON.stringify({
          sortBy: 'name',
          sortDir: 'asc',
          folderId: '__any__',
          subtreeAncestorId: null,
          classification: null,
          query: '',
          queryTerms: [],
          extension: null,
          updatedFrom: null,
          updatedTo: null,
          minSize: null,
          maxSize: null,
        });
        const decoded = decodeKeysetCursor(firstUnfiltered.nextCursor);
        expect(decoded).not.toBeNull();
        const legacyPrincipalHash = computeKeysetPrincipalHash(
          tenantId,
          sysAdminId,
          null,
          legacyScopeKey
        );
        expect(decoded!.principalHash).toBe(legacyPrincipalHash);

        const legacyCursor = encodeKeysetCursor({
          sortVal: decoded!.sortVal,
          id: decoded!.id,
          authzEpoch: decoded!.authzEpoch,
          sortBy: 'name',
          sortDir: 'asc',
          principalHash: legacyPrincipalHash,
        });
        const legacyDecoded = decodeKeysetCursor(legacyCursor);
        expect(legacyDecoded).not.toBeNull();

        // Unfiltered pagination accepts the legacy cursor without STALE_CURSOR.
        const secondUnfiltered = await listAndSearchAuthorizedFiles(tx, sysActor, {
          limit: 2,
          cursor: legacyDecoded,
          includeTotalCount: false,
        });
        expect(secondUnfiltered.items).toHaveLength(2);
        expect(secondUnfiltered.items.map((i) => i.id)).not.toContain(firstUnfiltered.items[0]!.id);
        expect(
          new Set([firstUnfiltered.items[0]!.id, ...secondUnfiltered.items.map((i) => i.id)])
        ).toEqual(new Set([fileId, memberFileId, memberFile2Id]));

        // Passing a legacy unfiltered cursor with ownerId or tag must fail with StaleCursorError.
        await expect(
          listAndSearchAuthorizedFiles(tx, sysActor, {
            ownerId: memberId,
            limit: 1,
            cursor: legacyDecoded,
            includeTotalCount: false,
          })
        ).rejects.toThrow(StaleCursorError);
        await expect(
          listAndSearchAuthorizedFiles(tx, sysActor, {
            tag: 'quarterly',
            limit: 1,
            cursor: legacyDecoded,
            includeTotalCount: false,
          })
        ).rejects.toThrow(StaleCursorError);

        // Filtered multi-page pagination for ownerId.
        const ownerPage1 = await listAndSearchAuthorizedFiles(tx, sysActor, {
          ownerId: memberId,
          limit: 1,
          includeTotalCount: false,
        });
        expect(ownerPage1.items).toHaveLength(1);
        expect(ownerPage1.nextCursor).toBeTruthy();
        const ownerCursor1 = decodeKeysetCursor(ownerPage1.nextCursor);
        expect(ownerCursor1).not.toBeNull();

        const ownerPage2 = await listAndSearchAuthorizedFiles(tx, sysActor, {
          ownerId: memberId,
          limit: 1,
          cursor: ownerCursor1,
          includeTotalCount: false,
        });
        expect(ownerPage2.items).toHaveLength(1);
        expect(ownerPage2.items[0]!.id).not.toBe(ownerPage1.items[0]!.id);
        expect(ownerPage2.nextCursor).toBeNull();
        expect(new Set([ownerPage1.items[0]!.id, ownerPage2.items[0]!.id])).toEqual(
          new Set([memberFileId, memberFile2Id])
        );

        // Filtered multi-page pagination for tag (case-insensitive & trimmed).
        const tagPage1 = await listAndSearchAuthorizedFiles(tx, sysActor, {
          tag: '  QUARTERLY  ',
          limit: 1,
          includeTotalCount: false,
        });
        expect(tagPage1.items).toHaveLength(1);
        expect(tagPage1.nextCursor).toBeTruthy();
        const tagCursor1 = decodeKeysetCursor(tagPage1.nextCursor);
        expect(tagCursor1).not.toBeNull();

        const tagPage2 = await listAndSearchAuthorizedFiles(tx, sysActor, {
          tag: 'quarterly',
          limit: 1,
          cursor: tagCursor1,
          includeTotalCount: false,
        });
        expect(tagPage2.items).toHaveLength(1);
        expect(tagPage2.items[0]!.id).not.toBe(tagPage1.items[0]!.id);
        expect(tagPage2.nextCursor).toBeNull();
        expect(new Set([tagPage1.items[0]!.id, tagPage2.items[0]!.id])).toEqual(
          new Set([memberFileId, memberFile2Id])
        );

        // Reusing an ownerId cursor on a tag query must fail with StaleCursorError.
        await expect(
          listAndSearchAuthorizedFiles(tx, sysActor, {
            tag: 'quarterly',
            limit: 1,
            cursor: ownerCursor1,
            includeTotalCount: false,
          })
        ).rejects.toThrow(StaleCursorError);
      });
    });
  }
);
