import crypto from 'node:crypto';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import {
  bumpUserPermissionEpoch,
  enforceDlpRuleRead,
  enforceDlpRuleUpdate,
  enforceFileGovernanceRead,
  enforceTenantPolicyRead,
  enforceTenantPolicyUpdate,
} from '../../src/repositories/governance-repository.js';
import { createApiToken } from '../../src/repositories/api-token-repository.js';
import type { OltpAuthUser } from '../../src/repositories/authorization-repository.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_governance';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function headersFor(tenantId: string, userId: string, extra?: Record<string, string>) {
  return {
    'Content-Type': 'application/json',
    'X-Oltp-Tenant-Id': tenantId,
    'X-Oltp-User-Id': userId,
    ...extra,
  };
}

describe.skipIf(!ADMIN_URL)(
  'Phase 2 Issue 2.3: AccessKit PG Integration, AND Composition, Projection, & Epoch/TOCTOU',
  () => {
    let adminPool: Pool;
    let appDbHandle: OltpDbHandle;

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
    });

    afterAll(async () => {
      await appDbHandle?.close();
      await adminPool?.end();
    });

    it('AC-05 / AC-11 / AC-21: enforces flat admin authz, allow-list DTO projection, masking, and FORCE RLS isolation on tenant_policies & dlp_rules', async () => {
      const tenantA = `tenant-gova-${crypto.randomUUID().slice(0, 8)}`;
      const tenantB = `tenant-govb-${crypto.randomUUID().slice(0, 8)}`;
      const sysAdminId = 'u-sysadmin';
      const secAdminId = 'u-secadmin';
      const memberId = 'u-member';
      const guestId = 'u-guest';
      const otherTenantSecId = 'u-other-sec';
      const customRuleId = crypto.randomUUID();
      const systemRuleId = crypto.randomUUID();

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantA, name: 'Gov Org A', slug: tenantA })
          .execute();
        await tx
          .insertInto('tenant_policies')
          .values({
            tenant_id: tenantA,
            advanced_roles_enabled: true,
            enforce_company_only_links: false,
            require_watermark_confidential: true,
            max_link_expiration_days: 30,
            trash_retention_days: 30,
            siem_hmac_key_encrypted: 'cipher-secret-do-not-expose',
          })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: sysAdminId,
              tenant_id: tenantA,
              email: 'sys@gova.test',
              display_name: 'Sys Admin',
              role: 'sys_admin',
              user_type: 'member',
            },
            {
              id: secAdminId,
              tenant_id: tenantA,
              email: 'sec@gova.test',
              display_name: 'Sec Admin',
              role: 'sec_admin',
              user_type: 'member',
            },
            {
              id: memberId,
              tenant_id: tenantA,
              email: 'member@gova.test',
              display_name: 'Member',
              role: 'member',
              user_type: 'member',
            },
            {
              id: guestId,
              tenant_id: tenantA,
              email: 'guest@gova.test',
              display_name: 'Guest',
              role: 'member',
              user_type: 'guest',
            },
          ])
          .execute();

        await tx
          .insertInto('dlp_rules')
          .values([
            {
              id: customRuleId,
              tenant_id: tenantA,
              name: 'Custom Token Rule',
              pattern: 'tok_[A-Za-z0-9]{24}',
              action: 'block',
              severity: 'high',
              enabled: true,
              system_managed: false,
              owner_id: secAdminId,
              diagnostic_hint: 'internal-bucket-77',
              webhook_secret_hash: 'sha256:hidden-webhook-secret',
            },
            {
              id: systemRuleId,
              tenant_id: tenantA,
              name: 'System MyNumber Rule',
              pattern: '\\d{12}',
              action: 'quarantine',
              severity: 'high',
              enabled: true,
              system_managed: true,
              owner_id: 'system',
              diagnostic_hint: 'system-preset-hint',
              webhook_secret_hash: 'sha256:system-secret',
            },
          ])
          .execute();
      });

      await withTenantTransaction(appDbHandle.db, tenantB, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantB, name: 'Gov Org B', slug: tenantB })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: otherTenantSecId,
            tenant_id: tenantB,
            email: 'sec@govb.test',
            display_name: 'Other Sec',
            role: 'sec_admin',
            user_type: 'member',
          })
          .execute();
      });

      // Missing app.tenant_id fails closed under FORCE RLS on dlp_rules
      const noCtxRules = await appDbHandle.db.selectFrom('dlp_rules').selectAll().execute();
      expect(noCtxRules).toHaveLength(0);

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });

      // 1. sys_admin reads & updates tenant_policy; sealed DTO omits siemHmacKeyEncrypted
      const sysPolicyRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          headers: headersFor(tenantA, sysAdminId),
        })
      );
      expect(sysPolicyRes.status).toBe(200);
      const sysPolicyBody = (await sysPolicyRes.json()) as Record<string, unknown>;
      expect(sysPolicyBody.tenantId).toBe(tenantA);
      expect(sysPolicyBody.maxLinkExpirationDays).toBe(30);
      expect(sysPolicyBody).not.toHaveProperty('siemHmacKeyEncrypted');
      expect(JSON.stringify(sysPolicyBody)).not.toContain('cipher-secret-do-not-expose');

      // sec_admin can read tenant_policy but CANNOT update it
      const secPolicyRead = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          headers: headersFor(tenantA, secAdminId),
        })
      );
      expect(secPolicyRead.status).toBe(200);

      const secPolicyWrite = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          method: 'PATCH',
          headers: headersFor(tenantA, secAdminId),
          body: JSON.stringify({ maxLinkExpirationDays: 7 }),
        })
      );
      expect(secPolicyWrite.status).toBe(403);

      // member & guest cannot read tenant_policy
      for (const uid of [memberId, guestId]) {
        const res = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
            headers: headersFor(tenantA, uid),
          })
        );
        expect(res.status).toBe(403);
      }

      // sys_admin valid update succeeds and writes atomic audit + outbox
      const sysPolicyPatch = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          method: 'PATCH',
          headers: headersFor(tenantA, sysAdminId),
          body: JSON.stringify({
            expectedVersion: 1,
            maxLinkExpirationDays: 14,
            enforceCompanyOnlyLinks: true,
          }),
        })
      );
      expect(sysPolicyPatch.status).toBe(200);
      const patchedPolicy = (await sysPolicyPatch.json()) as Record<string, unknown>;
      expect(patchedPolicy.maxLinkExpirationDays).toBe(14);
      expect(patchedPolicy.enforceCompanyOnlyLinks).toBe(true);
      expect(patchedPolicy.version).toBe(2);

      const policyAuditRows = await withTenantTransaction(appDbHandle.db, tenantA, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'actor_id', 'target_id', 'status'])
          .where('tenant_id', '=', tenantA)
          .where('action', '=', 'governance.tenant_policy.update')
          .where('target_id', '=', tenantA)
          .execute()
      );
      expect(policyAuditRows).toHaveLength(1);
      expect(policyAuditRows[0]).toMatchObject({
        actor_id: sysAdminId,
        status: 'allowed',
      });

      // Unknown, non-writable, and hard-prohibited write fields rejected (422)
      for (const badBody of [
        { unknownField: 1 },
        { tenantId: 'evil-tenant' },
        { siemHmacKeyEncrypted: 'overwrite' },
      ]) {
        const badRes = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
            method: 'PATCH',
            headers: headersFor(tenantA, sysAdminId),
            body: JSON.stringify(badBody),
          })
        );
        expect(badRes.status).toBe(422);
      }

      // Out-of-range CHECK domain value rejected cleanly without 500 or DB mutation
      const outOfRangePolicy = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          method: 'PATCH',
          headers: headersFor(tenantA, sysAdminId),
          body: JSON.stringify({ expectedVersion: 2, maxLinkExpirationDays: 0 }),
        })
      );
      expect(outOfRangePolicy.status).toBe(409);

      // 2. DLP rules: sys_admin omits `pattern`, sec_admin sees `pattern`, both get masked `diagnosticHint` and zero `webhookSecretHash`
      const sysRuleRead = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${customRuleId}`, {
          headers: headersFor(tenantA, sysAdminId),
        })
      );
      expect(sysRuleRead.status).toBe(200);
      const sysRuleJson = (await sysRuleRead.json()) as Record<string, unknown>;
      expect(sysRuleJson.diagnosticHint).toBe('[REDACTED]');
      expect(sysRuleJson).not.toHaveProperty('pattern');
      expect(sysRuleJson).not.toHaveProperty('webhookSecretHash');

      const secRuleRead = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${customRuleId}`, {
          headers: headersFor(tenantA, secAdminId),
        })
      );
      expect(secRuleRead.status).toBe(200);
      const secRuleJson = (await secRuleRead.json()) as Record<string, unknown>;
      expect(secRuleJson.pattern).toBe('tok_[A-Za-z0-9]{24}');
      expect(secRuleJson.diagnosticHint).toBe('[REDACTED]');
      expect(secRuleJson).not.toHaveProperty('webhookSecretHash');

      // sec_admin updates custom rule cleanly, but mandatory deny blocks updating systemManaged rule
      const secRulePatchOk = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${customRuleId}`, {
          method: 'PATCH',
          headers: headersFor(tenantA, secAdminId),
          body: JSON.stringify({ expectedVersion: 1, severity: 'medium', enabled: false }),
        })
      );
      expect(secRulePatchOk.status).toBe(200);
      expect(((await secRulePatchOk.json()) as Record<string, unknown>).severity).toBe('medium');

      const dlpAuditRows = await withTenantTransaction(appDbHandle.db, tenantA, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'actor_id', 'target_id', 'status'])
          .where('tenant_id', '=', tenantA)
          .where('action', '=', 'governance.dlp_rule.update')
          .where('target_id', '=', customRuleId)
          .execute()
      );
      expect(dlpAuditRows).toHaveLength(1);
      expect(dlpAuditRows[0]).toMatchObject({
        actor_id: secAdminId,
        status: 'allowed',
      });

      // Invalid enum values rejected by commit CAS (409); empty payload rejected by validateWrite (422)
      for (const invalidEnumBody of [
        { action: 'invalid_action' },
        { severity: 'critical' },
      ]) {
        const invalidRuleRes = await app.fetch(
          new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${customRuleId}`, {
            method: 'PATCH',
            headers: headersFor(tenantA, secAdminId),
            body: JSON.stringify({ expectedVersion: 2, ...invalidEnumBody }),
          })
        );
        expect(invalidRuleRes.status).toBe(409);
      }

      const emptyRuleRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${customRuleId}`, {
          method: 'PATCH',
          headers: headersFor(tenantA, secAdminId),
          body: JSON.stringify({}),
        })
      );
      expect(emptyRuleRes.status).toBe(422);

      // Verify custom rule remained untouched by invalid enum / empty updates
      const verifyUnchangedRule = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${customRuleId}`, {
          headers: headersFor(tenantA, secAdminId),
        })
      );
      expect(verifyUnchangedRule.status).toBe(200);
      const unchangedJson = (await verifyUnchangedRule.json()) as Record<string, unknown>;
      expect(unchangedJson.action).toBe('block');
      expect(unchangedJson.severity).toBe('medium');
      expect(unchangedJson.version).toBe(2);

      const sysManagedPatch = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${systemRuleId}`, {
          method: 'PATCH',
          headers: headersFor(tenantA, secAdminId),
          body: JSON.stringify({ enabled: false }),
        })
      );
      expect(sysManagedPatch.status).toBe(403);
      expect(((await sysManagedPatch.json()) as { code?: string }).code).toBe('MANDATORY_DENY');

      // Cross-tenant RLS prevents tenant B sec_admin from seeing tenant A's rule
      const crossTenantRule = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${customRuleId}`, {
          headers: headersFor(tenantB, otherTenantSecId),
        })
      );
      expect(crossTenantRule.status).toBe(404);

      // Finding 4956764281: Authorization runs BEFORE DB retrieval, so unauthorized roles
      // receive 403 (not 404 existence oracle) even for nonexistent rule IDs.
      const nonexistentRuleId = crypto.randomUUID();
      for (const uid of [memberId, guestId]) {
        const unauthGet = await app.fetch(
          new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${nonexistentRuleId}`, {
            headers: headersFor(tenantA, uid),
          })
        );
        expect(unauthGet.status).toBe(403);

        const unauthPatch = await app.fetch(
          new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${nonexistentRuleId}`, {
            method: 'PATCH',
            headers: headersFor(tenantA, uid),
            body: JSON.stringify({ enabled: false }),
          })
        );
        expect(unauthPatch.status).toBe(403);
      }

      const sysAdminPatchDlp = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${nonexistentRuleId}`, {
          method: 'PATCH',
          headers: headersFor(tenantA, sysAdminId),
          body: JSON.stringify({ enabled: false }),
        })
      );
      expect(sysAdminPatchDlp.status).toBe(403);

      // Authorized sec_admin still gets normal 404 for nonexistent rule ID.
      const secAdminNotFound = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${nonexistentRuleId}`, {
          headers: headersFor(tenantA, secAdminId),
        })
      );
      expect(secAdminNotFound.status).toBe(404);
    });

    it('AND composition + AC-12 / AC-13: enforces Files Closure ACL AND AccessKit, epoch retry/revocation, finalCheck race, and transactional write CAS', async () => {
      const tenantId = `tenant-and-${crypto.randomUUID().slice(0, 8)}`;
      const ownerId = 'u-and-owner';
      const sysAdminNoGrantId = 'u-and-sysadmin';
      const guestId = 'u-and-guest';
      const memberId = 'u-and-member';

      const publicFileId = crypto.randomUUID();
      const confidentialFileId = crypto.randomUUID();
      const pendingFileId = crypto.randomUUID();
      const failedFileId = crypto.randomUUID();

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'AND Org', slug: tenantId }).execute();
        await tx
          .insertInto('tenant_policies')
          .values({ tenant_id: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: ownerId,
              tenant_id: tenantId,
              email: 'owner@and.test',
              display_name: 'Owner',
              role: 'member',
              user_type: 'member',
            },
            {
              id: sysAdminNoGrantId,
              tenant_id: tenantId,
              email: 'sysadmin@and.test',
              display_name: 'SysAdmin NoGrant',
              role: 'sys_admin',
              user_type: 'member',
            },
            {
              id: guestId,
              tenant_id: tenantId,
              email: 'guest@and.test',
              display_name: 'Guest',
              role: 'member',
              user_type: 'guest',
            },
            {
              id: memberId,
              tenant_id: tenantId,
              email: 'member@and.test',
              display_name: 'Member',
              role: 'member',
              user_type: 'member',
            },
          ])
          .execute();

        const folder = await createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@and.test',
          parentId: null,
          name: 'GovFolder',
        });

        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: folder.folderId,
              grantee_type: 'user',
              grantee_id: guestId,
              role: 'viewer',
              granted_by: ownerId,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: folder.folderId,
              grantee_type: 'user',
              grantee_id: memberId,
              role: 'viewer',
              granted_by: ownerId,
            },
          ])
          .execute();

        await tx
          .insertInto('files')
          .values([
            {
              id: publicFileId,
              tenant_id: tenantId,
              folder_id: folder.folderId,
              name: 'PublicGuide.pdf',
              mime_type: 'application/pdf',
              size_bytes: '2048',
              upload_state: 'active',
              classification: 'public',
              created_by: ownerId,
              updated_by: ownerId,
            },
            {
              id: confidentialFileId,
              tenant_id: tenantId,
              folder_id: folder.folderId,
              name: 'BoardSecrets.pdf',
              mime_type: 'application/pdf',
              size_bytes: '4096',
              upload_state: 'active',
              classification: 'confidential',
              created_by: ownerId,
              updated_by: ownerId,
            },
            {
              id: pendingFileId,
              tenant_id: tenantId,
              folder_id: folder.folderId,
              name: 'Uploading.pdf',
              mime_type: 'application/pdf',
              size_bytes: '0',
              upload_state: 'pending',
              classification: 'internal',
              created_by: ownerId,
              updated_by: ownerId,
            },
            {
              id: failedFileId,
              tenant_id: tenantId,
              folder_id: folder.folderId,
              name: 'BrokenUpload.pdf',
              mime_type: 'application/pdf',
              size_bytes: '0',
              upload_state: 'failed',
              classification: 'internal',
              created_by: ownerId,
              updated_by: ownerId,
            },
          ])
          .execute();
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });

      // 1. Both allow: member reads confidential file governance record; prohibited internal keys stripped
      const memberOk = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/files/${confidentialFileId}/governance`, {
          headers: headersFor(tenantId, memberId),
        })
      );
      expect(memberOk.status).toBe(200);
      const memberDto = (await memberOk.json()) as Record<string, unknown>;
      expect(memberDto.name).toBe('BoardSecrets.pdf');
      expect(memberDto.effectiveRole).toBe('viewer');
      expect(memberDto).not.toHaveProperty('r2ObjectKey');
      expect(memberDto).not.toHaveProperty('internalSha256');

      // 2. Files ACL denies -> 403 even though AccessKit policy allows sys_admin
      const sysAdminDenied = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/files/${publicFileId}/governance`, {
          headers: headersFor(tenantId, sysAdminNoGrantId),
        })
      );
      expect(sysAdminDenied.status).toBe(403);
      expect(((await sysAdminDenied.json()) as { code?: string }).code).toBe('FILES_ACL_DENIED');

      const govReadDeniedAudits = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'actor_id', 'target_id', 'status'])
          .where('tenant_id', '=', tenantId)
          .where('action', '=', 'file.governance.read')
          .where('target_id', '=', publicFileId)
          .where('actor_id', '=', sysAdminNoGrantId)
          .execute()
      );
      expect(govReadDeniedAudits).toHaveLength(1);
      expect(govReadDeniedAudits[0]?.status).toBe('blocked');

      // 3. AccessKit mandatory deny blocks guest on confidential file even though Files Closure ACL allows viewer!
      const guestPublicOk = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/files/${publicFileId}/governance`, {
          headers: headersFor(tenantId, guestId),
        })
      );
      expect(guestPublicOk.status).toBe(200);

      const guestConfidentialDenied = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/files/${confidentialFileId}/governance`, {
          headers: headersFor(tenantId, guestId),
        })
      );
      expect(guestConfidentialDenied.status).toBe(403);
      expect(((await guestConfidentialDenied.json()) as { code?: string }).code).toBe(
        'MANDATORY_DENY'
      );

      // Finding 4956764285: Inactive uploads (`pending` / `failed`) are withheld with 404 even for valid viewers.
      for (const inactiveId of [pendingFileId, failedFileId]) {
        const inactiveRes = await app.fetch(
          new Request(`http://127.0.0.1/v1/oltp/files/${inactiveId}/governance`, {
            headers: headersFor(tenantId, memberId),
          })
        );
        expect(inactiveRes.status).toBe(404);
      }

      // 4. Stale expectedAccessEpoch ('0:0' vs current '1:1') fails closed with 409 STALE_CONTEXT (no silent bypass);
      // matching epoch ('1:1') succeeds.
      const staleEpochRejected = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          headers: headersFor(tenantId, sysAdminNoGrantId, {
            'X-AccessKit-Expected-Epoch': '0:0',
          }),
        })
      );
      expect(staleEpochRejected.status).toBe(409);
      expect(((await staleEpochRejected.json()) as { code?: string }).code).toBe('STALE_CONTEXT');

      const matchingEpochOk = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          headers: headersFor(tenantId, sysAdminNoGrantId, {
            'X-AccessKit-Expected-Epoch': '1:1',
          }),
        })
      );
      expect(matchingEpochOk.status).toBe(200);

      // Race test: demote sys_adminNoGrantId -> member and bump permission_epoch between load and finalCheck
      const staleSysAdminSnapshot: OltpAuthUser = {
        id: sysAdminNoGrantId,
        tenantId,
        email: 'sysadmin@and.test',
        role: 'sys_admin',
        userType: 'member',
        status: 'active',
      };

      const finalCheckRefused = await enforceTenantPolicyRead(appDbHandle.db, {
        user: staleSysAdminSnapshot,
        hooks: {
          onBeforeFinalCheck: async () => {
            await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
              await tx
                .updateTable('users')
                .set({ role: 'member' })
                .where('tenant_id', '=', tenantId)
                .where('id', '=', sysAdminNoGrantId)
                .execute();
              await bumpUserPermissionEpoch(tx, tenantId, sysAdminNoGrantId);
            });
          },
        },
      });
      // finalCheck returned 'stale' -> retried once with refreshed principal (`role: 'member'`) -> refused!
      expect(finalCheckRefused.status).toBe('refused');
      expect(finalCheckRefused.staleRetry).toBe(true);

      // Promote a second admin for write CAS race test (`AC-13`)
      const writerAdminId = 'u-writer-admin';
      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('users')
          .values({
            id: writerAdminId,
            tenant_id: tenantId,
            email: 'writer@and.test',
            display_name: 'Writer Admin',
            role: 'sys_admin',
            user_type: 'member',
          })
          .execute();
      });

      const writerUser: OltpAuthUser = {
        id: writerAdminId,
        tenantId,
        email: 'writer@and.test',
        role: 'sys_admin',
        userType: 'member',
        status: 'active',
      };

      let bumped = false;
      const writeCasRejected = await enforceTenantPolicyUpdate(appDbHandle.db, {
        user: writerUser,
        input: { maxLinkExpirationDays: 5 },
        hooks: {
          onBeforeFinalCheck: async () => {
            if (bumped) return;
            bumped = true;
            await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
              await bumpUserPermissionEpoch(tx, tenantId, writerAdminId);
            });
          },
        },
      });
      expect(writeCasRejected.status).toBe('rejected');

      // Confirm DB value stayed at default 30 (zero mutation on CAS rejection).
      const afterRejectedRead = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          headers: headersFor(tenantId, writerAdminId),
        })
      );
      expect(afterRejectedRead.status).toBe(200);
      expect(((await afterRejectedRead.json()) as { maxLinkExpirationDays: number }).maxLinkExpirationDays).toBe(
        30
      );
    });

    it('H-1 regression: stale X-AccessKit-Expected-Epoch returns 409 STALE_CONTEXT and deleted principals fail closed pre-retrieval', async () => {
      const tenantId = `tenant-h1-${crypto.randomUUID().slice(0, 8)}`;
      const secAdminId = 'u-h1-sec';
      const sysAdminId = 'u-h1-sys';
      const dlpRuleId = crypto.randomUUID();
      const fileId = crypto.randomUUID();

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'H1 Org', slug: tenantId })
          .execute();
        await tx.insertInto('tenant_policies').values({ tenant_id: tenantId }).execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: secAdminId,
              tenant_id: tenantId,
              email: 'sec@h1.test',
              display_name: 'Sec Admin',
              role: 'sec_admin',
              user_type: 'member',
            },
            {
              id: sysAdminId,
              tenant_id: tenantId,
              email: 'sys@h1.test',
              display_name: 'Sys Admin',
              role: 'sys_admin',
              user_type: 'member',
            },
          ])
          .execute();

        const folder = await createFolder(tx, {
          tenantId,
          actorId: secAdminId,
          actorEmail: 'sec@h1.test',
          parentId: null,
          name: 'H1Folder',
        });

        await tx
          .insertInto('dlp_rules')
          .values({
            id: dlpRuleId,
            tenant_id: tenantId,
            name: 'Custom Rule',
            pattern: 'secret-[0-9]{4}',
            action: 'block',
            severity: 'high',
            enabled: true,
            system_managed: false,
            owner_id: secAdminId,
            diagnostic_hint: 'mask-hint',
          })
          .execute();

        await tx
          .insertInto('files')
          .values({
            id: fileId,
            tenant_id: tenantId,
            folder_id: folder.folderId,
            name: 'EpochTest.pdf',
            mime_type: 'application/pdf',
            size_bytes: '1024',
            upload_state: 'active',
            classification: 'internal',
            created_by: secAdminId,
            updated_by: secAdminId,
          })
          .execute();

        // Bump permission epoch after initial creation so '0:0' is genuinely stale ('0:1' current).
        await bumpUserPermissionEpoch(tx, tenantId, secAdminId);
        await bumpUserPermissionEpoch(tx, tenantId, sysAdminId);
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });

      const staleTenantRead = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          headers: headersFor(tenantId, sysAdminId, {
            'X-AccessKit-Expected-Epoch': '0:0',
          }),
        })
      );
      expect(staleTenantRead.status).toBe(409);
      expect(((await staleTenantRead.json()) as { code?: string }).code).toBe('STALE_CONTEXT');

      const staleTenantWrite = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          method: 'PATCH',
          headers: headersFor(tenantId, sysAdminId, {
            'X-AccessKit-Expected-Epoch': '0:0',
          }),
          body: JSON.stringify({ maxLinkExpirationDays: 12 }),
        })
      );
      expect(staleTenantWrite.status).toBe(409);
      expect(((await staleTenantWrite.json()) as { code?: string }).code).toBe('STALE_CONTEXT');

      const staleDlpRead = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/dlp-rules/${dlpRuleId}`, {
          headers: headersFor(tenantId, secAdminId, {
            'X-AccessKit-Expected-Epoch': '0:0',
          }),
        })
      );
      expect(staleDlpRead.status).toBe(409);
      expect(((await staleDlpRead.json()) as { code?: string }).code).toBe('STALE_CONTEXT');

      const staleFileGov = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/files/${fileId}/governance`, {
          headers: headersFor(tenantId, secAdminId, {
            'X-AccessKit-Expected-Epoch': '0:0',
          }),
        })
      );
      expect(staleFileGov.status).toBe(409);
      expect(((await staleFileGov.json()) as { code?: string }).code).toBe('STALE_CONTEXT');

      // Previously valid initial epoch ('1:1') is now stale after permission_epoch bump ('1:2').
      const previousEpochRejected = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          headers: headersFor(tenantId, sysAdminId, {
            'X-AccessKit-Expected-Epoch': '1:1',
          }),
        })
      );
      expect(previousEpochRejected.status).toBe(409);
      expect(((await previousEpochRejected.json()) as { code?: string }).code).toBe(
        'STALE_CONTEXT'
      );

      // Matching bumped epoch ('1:2') succeeds.
      const freshRead = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/tenant-policy', {
          headers: headersFor(tenantId, sysAdminId, {
            'X-AccessKit-Expected-Epoch': '1:2',
          }),
        })
      );
      expect(freshRead.status).toBe(200);

      // Deleted / non-existent principal snapshot MUST fail closed before DB retrieval.
      const deletedPrincipal: OltpAuthUser = {
        id: 'u-deleted-not-in-db',
        tenantId,
        email: 'deleted@h1.test',
        role: 'sec_admin',
        userType: 'member',
        status: 'active',
      };
      const deletedPolicyRefusal = await enforceTenantPolicyRead(appDbHandle.db, {
        user: deletedPrincipal,
      });
      expect(deletedPolicyRefusal.status).toBe('refused');
      if (deletedPolicyRefusal.status === 'refused') {
        expect(deletedPolicyRefusal.reasonCode).toBe('INACTIVE');
      }

      const deletedDlpRefusal = await enforceDlpRuleRead(appDbHandle.db, {
        user: deletedPrincipal,
        ruleId: dlpRuleId,
      });
      expect(deletedDlpRefusal.status).toBe('refused');
      if (deletedDlpRefusal.status === 'refused') {
        expect(deletedDlpRefusal.reasonCode).toBe('INACTIVE');
      }

      const deletedFileGov = await enforceFileGovernanceRead(appDbHandle.db, {
        user: deletedPrincipal,
        fileId,
      });
      expect(deletedFileGov.status).toBe('acl_denied');
    });

    it('Issue #51 Batch B-1: finalCheck refuses suspended user, revoked file ACL, and revoked API token without epoch bump', async () => {
      const tenantId = `t-gov-b1-${crypto.randomUUID().slice(0, 8)}`;
      const adminId = `u-gov-adm-${crypto.randomUUID().slice(0, 6)}`;
      const secAdminId = `u-gov-sec-${crypto.randomUUID().slice(0, 6)}`;
      const viewerId = `u-gov-vw-${crypto.randomUUID().slice(0, 6)}`;
      const fileId = crypto.randomUUID();
      const ruleId = crypto.randomUUID();
      let folderId = '';
      let permId = '';

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'Gov B1', slug: tenantId }).execute();
        await tx
          .insertInto('tenant_policies')
          .values({
            tenant_id: tenantId,
            advanced_roles_enabled: true,
            enforce_company_only_links: false,
            require_watermark_confidential: true,
            max_link_expiration_days: 30,
            trash_retention_days: 30,
            version: '1',
          })
          .execute();
        await tx
          .insertInto('users')
          .values([
            { id: adminId, tenant_id: tenantId, email: 'adm@govb1.test', display_name: 'Admin', role: 'sys_admin', status: 'active' },
            { id: secAdminId, tenant_id: tenantId, email: 'sec@govb1.test', display_name: 'SecAdmin', role: 'sec_admin', status: 'active' },
            { id: viewerId, tenant_id: tenantId, email: 'vw@govb1.test', display_name: 'Viewer', role: 'member', status: 'active' },
          ])
          .execute();
        const folder = await createFolder(tx, {
          tenantId,
          actorId: adminId,
          actorEmail: 'adm@govb1.test',
          parentId: null,
          name: 'GovB1',
        });
        folderId = folder.folderId;
        permId = crypto.randomUUID();
        await tx
          .insertInto('permissions')
          .values({
            id: permId,
            tenant_id: tenantId,
            target_type: 'folder',
            target_id: folderId,
            grantee_type: 'user',
            grantee_id: viewerId,
            role: 'viewer',
            granted_by: adminId,
          })
          .execute();
        await tx
          .insertInto('files')
          .values({
            id: fileId,
            tenant_id: tenantId,
            folder_id: folderId,
            name: 'gov.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '10',
            classification: 'internal',
            upload_state: 'active',
            version: '1',
            created_by: adminId,
            updated_by: adminId,
          })
          .execute();
        await tx
          .insertInto('dlp_rules')
          .values({
            id: ruleId,
            tenant_id: tenantId,
            name: 'b1-rule',
            pattern: 'SECRET',
            action: 'alert',
            severity: 'low',
            owner_id: adminId,
            enabled: true,
          })
          .execute();
      });

      const adminUser: OltpAuthUser = {
        id: adminId,
        tenantId,
        email: 'adm@govb1.test',
        role: 'sys_admin',
        userType: 'member',
        status: 'active',
      };
      const secAdminUser: OltpAuthUser = {
        id: secAdminId,
        tenantId,
        email: 'sec@govb1.test',
        role: 'sec_admin',
        userType: 'member',
        status: 'active',
      };
      const viewerUser: OltpAuthUser = {
        id: viewerId,
        tenantId,
        email: 'vw@govb1.test',
        role: 'member',
        userType: 'member',
        status: 'active',
      };

      const setStatus = async (userId: string, status: 'active' | 'suspended') => {
        await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          tx
            .updateTable('users')
            .set({ status })
            .where('tenant_id', '=', tenantId)
            .where('id', '=', userId)
            .execute()
        );
      };

      const wrapDbSuspendOnRespond = (targetUserId: string) => {
        let sawCommitHook = false;
        let txAfterHookCount = 0;
        let suspendedOnce = false;
        const dbProxy = new Proxy(appDbHandle.db, {
          get(target, prop) {
            if (prop === 'transaction') {
              return () => {
                const builder = target.transaction();
                return new Proxy(builder, {
                  get(bTarget, bProp) {
                    if (bProp === 'execute') {
                      return async (fn: Parameters<typeof builder.execute>[0]) => {
                        if (sawCommitHook && !suspendedOnce) {
                          txAfterHookCount += 1;
                          // 1st tx after commit hook is commit itself; 2nd tx is respond.finalCheck
                          if (txAfterHookCount === 2) {
                            suspendedOnce = true;
                            await setStatus(targetUserId, 'suspended');
                          }
                        }
                        return bTarget.execute(fn);
                      };
                    }
                    const val = Reflect.get(bTarget, bProp, bTarget);
                    return typeof val === 'function' ? val.bind(bTarget) : val;
                  },
                });
              };
            }
            const val = Reflect.get(target, prop, target);
            return typeof val === 'function' ? val.bind(target) : val;
          },
        });
        return {
          dbProxy,
          markCommitHook: () => {
            sawCommitHook = true;
          },
          wasSuspended: () => suspendedOnce,
        };
      };

      // governance-repository.ts:401, 726, 1188 — suspended in onBeforeFinalCheck (no epoch bump)
      try {
        const tpRead = await enforceTenantPolicyRead(appDbHandle.db, {
          user: adminUser,
          hooks: { onBeforeFinalCheck: () => setStatus(adminId, 'suspended') },
        });
        expect(tpRead.status).toBe('refused');
      } finally {
        await setStatus(adminId, 'active');
      }
      // governance-repository.ts:637 — suspended right before respond.finalCheck (after commit)
      try {
        const { dbProxy, markCommitHook, wasSuspended } = wrapDbSuspendOnRespond(adminId);
        const tpUpd = await enforceTenantPolicyUpdate(dbProxy, {
          user: adminUser,
          input: { maxLinkExpirationDays: 14 },
          hooks: { onBeforeFinalCheck: markCommitHook },
        });
        expect(wasSuspended()).toBe(true);
        expect(tpUpd.status).toBe('committed');
        if (tpUpd.status === 'committed') {
          expect(tpUpd.response).toBeUndefined();
          expect(tpUpd.responseRefused).toBeDefined();
        }
      } finally {
        await setStatus(adminId, 'active');
      }
      try {
        const dlpRead = await enforceDlpRuleRead(appDbHandle.db, {
          user: adminUser,
          ruleId,
          hooks: { onBeforeFinalCheck: () => setStatus(adminId, 'suspended') },
        });
        expect(dlpRead.status).toBe('refused');
      } finally {
        await setStatus(adminId, 'active');
      }
      // governance-repository.ts:1000 — sec_admin suspended right before respond.finalCheck (after commit)
      try {
        const { dbProxy, markCommitHook, wasSuspended } = wrapDbSuspendOnRespond(secAdminId);
        const dlpUpd = await enforceDlpRuleUpdate(dbProxy, {
          user: secAdminUser,
          ruleId,
          input: { enabled: false },
          hooks: { onBeforeFinalCheck: markCommitHook },
        });
        expect(wasSuspended()).toBe(true);
        expect(dlpUpd.status).toBe('committed');
        if (dlpUpd.status === 'committed') {
          expect(dlpUpd.response).toBeUndefined();
          expect(dlpUpd.responseRefused).toBeDefined();
        }
      } finally {
        await setStatus(secAdminId, 'active');
      }
      try {
        const fgRead = await enforceFileGovernanceRead(appDbHandle.db, {
          user: viewerUser,
          fileId,
          hooks: { onBeforeFinalCheck: () => setStatus(viewerId, 'suspended') },
        });
        expect(fgRead.status).toBe('accesskit');
        if (fgRead.status === 'accesskit') expect(fgRead.enforcement.status).toBe('refused');
      } finally {
        await setStatus(viewerId, 'active');
      }

      // governance-repository.ts:1196 — permission removed in onBeforeFinalCheck (no epoch bump)
      try {
        const fgAclRevoked = await enforceFileGovernanceRead(appDbHandle.db, {
          user: viewerUser,
          fileId,
          hooks: {
            onBeforeFinalCheck: async () => {
              await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
                tx.deleteFrom('permissions').where('tenant_id', '=', tenantId).where('id', '=', permId).execute()
              );
            },
          },
        });
        expect(fgAclRevoked.status).toBe('accesskit');
        if (fgAclRevoked.status === 'accesskit') expect(fgAclRevoked.enforcement.status).toBe('refused');
      } finally {
        await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          tx
            .insertInto('permissions')
            .values({
              id: permId,
              tenant_id: tenantId,
              target_type: 'folder',
              target_id: folderId,
              grantee_type: 'user',
              grantee_id: viewerId,
              role: 'viewer',
              granted_by: adminId,
            })
            .execute()
        );
      }

      // governance-repository.ts:1225 — API token revoked in onBeforeFinalCheck (no epoch bump)
      const tok = await createApiToken(appDbHandle.db, viewerUser, {
        name: 'Gov B1 Token',
        scopes: ['files:metadata:read'],
        folderIds: [folderId],
        includeSubfolders: false,
        expiresInDays: 7,
      }, {});
      const viewerTokUser: OltpAuthUser = {
        ...viewerUser,
        apiToken: {
          id: tok.apiToken.id,
          tokenPrefix: tok.token.slice(0, 12),
          scopes: ['files:metadata:read'],
          folderIds: [folderId],
          includeSubfolders: false,
          expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
        },
      };
      const fgTokRevoked = await enforceFileGovernanceRead(appDbHandle.db, {
        user: viewerTokUser,
        fileId,
        hooks: {
          onBeforeFinalCheck: async () => {
            await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
              tx
                .updateTable('api_tokens')
                .set({ revoked_at: new Date() })
                .where('tenant_id', '=', tenantId)
                .where('id', '=', tok.apiToken.id)
                .execute()
            );
          },
        },
      });
      expect(fgTokRevoked.status).toBe('accesskit');
      if (fgTokRevoked.status === 'accesskit') expect(fgTokRevoked.enforcement.status).toBe('refused');
    });
  }
);
